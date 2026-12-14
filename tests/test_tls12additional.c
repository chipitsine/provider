/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * TLS 1.2 TLS_GOSTR341112_256_WITH_{MAGMA,KUZNYECHIK}_CTR_OMAC
 * (RFC 9189, R 1323565.1.020-2018) record protection, driven at
 * the EVP level the way the stock libssl record layer drives the
 * provider (tls1_set_crypto_state(), tls1_mac(), tls1_cipher()):
 *   - record MAC: the legacy "MAC as signature" form --
 *     EVP_PKEY_new_mac_key(NID_{magma,kuznyechik}_mac) +
 *     EVP_DigestSign*() with "magma-mac"/"kuznyechik-mac"
 *     (macs/mac_legacy.c); each record in a fresh copy of the
 *     context, rekeyed with EVP_MD_CTRL_TLSTREE(seqnum);
 *   - record encryption: "magma-ctr-acpkm"/"kuznyechik-ctr-acpkm",
 *     one context per connection, EVP_CTRL_TLSTREE before each
 *     record (key and IV of the record); on encryption the
 *     sequence number has already been bumped by the MAC, so the
 *     ctrl gets it with arg 1 and libcrypto steps it back; on
 *     decryption the cipher removes the MAC itself and returns it
 *     as OSSL_CIPHER_PARAM_TLS_MAC.
 * Checked against the official record examples of RFC 9189
 * Appendix A.1.2 (the IETF publication of R 1323565.1.020-2020
 * Appendix B), plus round trip and tamper detection. A live
 * handshake with these suites is in tests/test_tls.c.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>

#define T(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        fprintf(stderr, "Fatal error at %s:%d: %s\n", __FILE__, __LINE__, #e); \
        exit(1); \
    }

#define cRED	"\033[1;31m"
#define cDRED	"\033[0;31m"
#define cGREEN	"\033[1;32m"
#define cDGREEN	"\033[0;32m"
#define cBLUE	"\033[1;34m"
#define cNORM	"\033[m"
#define TEST_ASSERT(e) {if ((test = (e))) \
			 printf(cRED "  Test FAILED" cNORM "\n"); \
		     else \
			 printf(cGREEN "  Test passed" cNORM "\n");}

#define MAX_MAC_LEN 16

/* Arbitrary fixed test key material for the round-trip/tamper checks
 * (the official vectors, with their own keys, are further down in
 * test_kat()): the GOST R 34.12-2015 example keys reused as K_ENC/K_MAC
 * and connection IV, for reproducibility rather than any normative
 * meaning. */
static const unsigned char k_enc_root[32] = {
    0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
    0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10,0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
};

static const unsigned char k_mac_root[32] = {
    0xff,0xee,0xdd,0xcc,0xbb,0xaa,0x99,0x88,0x77,0x66,0x55,0x44,0x33,0x22,0x11,0x00,
    0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,0xff,
};

static const unsigned char base_iv[8] = {
    0x67, 0xbe, 0xd6, 0x54, 0x12, 0xde, 0xf0, 0x6b
};

static const unsigned char plaintext[] =
    "GOST TLS 1.2 additional cipher suite round-trip test record.--"; /* 64 bytes */

/* Record-layer keys from the key block: K_ENC, K_MAC (TLSTREE derives the
 * per-record keys from them) and the connection IV (iv_len bytes). */
struct record_keys {
    const unsigned char *enc;
    const unsigned char *mac;
    const unsigned char *iv;
};

static const struct record_keys test_keys = { k_enc_root, k_mac_root, base_iv };

struct alg_info {
    const char *cipher;
    const char *mac;
    int mac_nid;
    size_t iv_len;   /* 4 (magma) / 8 (kuznyechik) */
    size_t mac_len;  /* 8 (magma) / 16 (kuznyechik) */
};

static const struct alg_info algs[] = {
    { SN_magma_ctr_acpkm, SN_magma_mac, NID_magma_mac, 4, 8 },
    { SN_kuznyechik_ctr_acpkm, SN_kuznyechik_mac, NID_kuznyechik_mac, 8, 16 },
    { NULL, NULL, 0, 0, 0 }
};

/* One direction of a connection, as tls1_set_crypto_state() sets it up */
struct conn {
    const struct alg_info *alg;
    EVP_CIPHER_CTX *cctx;
    EVP_MD_CTX *mctx;
    unsigned char seq[8];
};

static void seq_bytes(unsigned char seq[8], unsigned long n)
{
    int i;

    for (i = 7; i >= 0; i--, n >>= 8)
        seq[i] = (unsigned char)n;
}

static void seq_inc(unsigned char seq[8])
{
    int i;

    for (i = 7; i >= 0; i--)
        if (++seq[i] != 0)
            break;
}

static void conn_init(struct conn *c, const struct alg_info *alg,
                      const struct record_keys *keys, int enc)
{
    EVP_PKEY *pkey;
    EVP_CIPHER *ciph;
    OSSL_PARAM params[3];
    int version = 0x0303;
    size_t mac_size = alg->mac_len;

    memset(c, 0, sizeof(*c));
    c->alg = alg;

    T(pkey = EVP_PKEY_new_mac_key(alg->mac_nid, NULL, keys->mac, 32));
    T(c->mctx = EVP_MD_CTX_new());
    T(EVP_DigestSignInit_ex(c->mctx, NULL, alg->mac, NULL, NULL, pkey,
                            NULL) > 0);
    EVP_PKEY_free(pkey);
    T(EVP_MD_CTX_get_size(c->mctx) == (int)alg->mac_len);

    T(ciph = EVP_CIPHER_fetch(NULL, alg->cipher, NULL));
    T(c->cctx = EVP_CIPHER_CTX_new());
    T(EVP_CipherInit_ex(c->cctx, ciph, NULL, keys->enc, keys->iv, enc));
    EVP_CIPHER_free(ciph);
    /* ossl_set_tls_provider_parameters() */
    params[0] = OSSL_PARAM_construct_int(OSSL_CIPHER_PARAM_TLS_VERSION, &version);
    params[1] = OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_TLS_MAC_SIZE,
                                            &mac_size);
    params[2] = OSSL_PARAM_construct_end();
    T(EVP_CIPHER_CTX_set_params(c->cctx, params));
}

static void conn_free(struct conn *c)
{
    EVP_CIPHER_CTX_free(c->cctx);
    EVP_MD_CTX_free(c->mctx);
}

/* tls1_mac(): MAC of seq || type || version || length || data under
 * TLSTREE(K_MAC, seq), in a copy of the connection's MAC context, then
 * the sequence number is incremented. */
static void record_mac(struct conn *c, const unsigned char *data, size_t len,
                       unsigned char *mac)
{
    EVP_MD_CTX *hmac;
    unsigned char hdr[13];
    size_t maclen = MAX_MAC_LEN;

    memcpy(hdr, c->seq, 8);
    hdr[8] = 0x17; /* application_data */
    hdr[9] = 0x03;
    hdr[10] = 0x03;
    hdr[11] = (unsigned char)(len >> 8);
    hdr[12] = (unsigned char)len;

    T(hmac = EVP_MD_CTX_new());
    T(EVP_MD_CTX_copy(hmac, c->mctx));
    T(EVP_MD_CTX_ctrl(hmac, EVP_MD_CTRL_TLSTREE, 0, c->seq) > 0);
    T(EVP_DigestSignUpdate(hmac, hdr, sizeof(hdr)) > 0);
    T(EVP_DigestSignUpdate(hmac, data, len) > 0);
    T(EVP_DigestSignFinal(hmac, mac, &maclen) > 0);
    T(maclen == c->alg->mac_len);
    EVP_MD_CTX_free(hmac);
    seq_inc(c->seq);
}

/* Write side: out = E(pt || MAC), ptlen + mac_len bytes */
static void seal_record(struct conn *c, const unsigned char *pt, size_t ptlen,
                        unsigned char *out)
{
    size_t len = ptlen + c->alg->mac_len;
    int outl = 0;

    memmove(out, pt, ptlen);
    record_mac(c, out, ptlen, out + ptlen);
    /* tls1_cipher(): MAC-then-encrypt, seq already bumped -> arg 1 */
    T(EVP_CIPHER_CTX_ctrl(c->cctx, EVP_CTRL_TLSTREE, 1, c->seq) > 0);
    T(EVP_CipherUpdate(c->cctx, out, &outl, out, (int)len));
    T((size_t)outl == len);
}

/* Read side: 1 and the plaintext in out (*ptlen bytes) if the MAC
 * verifies, 0 otherwise. out must hold ctlen bytes. */
static int open_record(struct conn *c, const unsigned char *ct, size_t ctlen,
                       unsigned char *out, size_t *ptlen)
{
    unsigned char mac[MAX_MAC_LEN];
    unsigned char *recv_mac = NULL;
    OSSL_PARAM params[2];
    int outl = 0;

    T(EVP_CIPHER_CTX_ctrl(c->cctx, EVP_CTRL_TLSTREE, 0, c->seq) > 0);
    T(EVP_CipherUpdate(c->cctx, out, &outl, ct, (int)ctlen));
    T((size_t)outl == ctlen - c->alg->mac_len);
    params[0] = OSSL_PARAM_construct_octet_ptr(OSSL_CIPHER_PARAM_TLS_MAC,
                                               (void **)&recv_mac,
                                               c->alg->mac_len);
    params[1] = OSSL_PARAM_construct_end();
    T(EVP_CIPHER_CTX_get_params(c->cctx, params));
    T(recv_mac == out + outl);

    record_mac(c, out, (size_t)outl, mac);
    *ptlen = (size_t)outl;
    return memcmp(mac, recv_mac, c->alg->mac_len) == 0;
}

static int test_roundtrip(const struct alg_info *alg)
{
    struct conn w, r;
    size_t ptlen = sizeof(plaintext) - 1, ctlen = ptlen + alg->mac_len, outl;
    unsigned char ct0[sizeof(plaintext) - 1 + MAX_MAC_LEN];
    unsigned char ct1[sizeof(plaintext) - 1 + MAX_MAC_LEN];
    unsigned char pt[sizeof(plaintext) - 1 + MAX_MAC_LEN];
    unsigned char tampered[sizeof(plaintext) - 1 + MAX_MAC_LEN];
    int ok, test = 0, fail = 0;

    printf(cBLUE "Test %s + %s" cNORM "\n", alg->cipher, alg->mac);

    conn_init(&w, alg, &test_keys, 1);
    conn_init(&r, alg, &test_keys, 0);
    seal_record(&w, plaintext, ptlen, ct0);
    seal_record(&w, plaintext, ptlen, ct1);

    printf("  Encrypt/decrypt round trip (seq 0): ");
    ok = open_record(&r, ct0, ctlen, pt, &outl);
    TEST_ASSERT(!ok || outl != ptlen || memcmp(pt, plaintext, ptlen));
    fail |= test;

    /* Same plaintext, next record: the record IV (and, at TLSTREE
     * boundaries, the keys) move on with the sequence number */
    printf("  Same plaintext at seq 1 gives a different record: ");
    TEST_ASSERT(memcmp(ct0, ct1, ctlen) == 0);
    fail |= test;

    printf("  Encrypt/decrypt round trip (seq 1): ");
    memset(pt, 0, sizeof(pt));
    ok = open_record(&r, ct1, ctlen, pt, &outl);
    TEST_ASSERT(!ok || outl != ptlen || memcmp(pt, plaintext, ptlen));
    fail |= test;
    conn_free(&r);

    /* A record opened under the wrong sequence number must not verify */
    printf("  Record 1 opened as record 0 is rejected: ");
    conn_init(&r, alg, &test_keys, 0);
    ok = open_record(&r, ct1, ctlen, pt, &outl);
    TEST_ASSERT(ok);
    fail |= test;
    conn_free(&r);

    /* Tamper detection: a ciphertext byte and a byte of the encrypted MAC */
    printf("  Tamper detection (flip first ciphertext byte): ");
    conn_init(&r, alg, &test_keys, 0);
    memcpy(tampered, ct0, ctlen);
    tampered[0] ^= 0x01;
    ok = open_record(&r, tampered, ctlen, pt, &outl);
    TEST_ASSERT(ok);
    fail |= test;
    conn_free(&r);

    printf("  Tamper detection (flip last (encrypted-MAC) byte): ");
    conn_init(&r, alg, &test_keys, 0);
    memcpy(tampered, ct0, ctlen);
    tampered[ctlen - 1] ^= 0x01;
    ok = open_record(&r, tampered, ctlen, pt, &outl);
    TEST_ASSERT(ok);
    fail |= test;
    conn_free(&r);

    conn_free(&w);
    return fail;
}

/* ====================================================================
 * Official record-protocol test examples: RFC 9189 Appendix A.1.2
 * ("Record Examples"), the IETF publication of R 1323565.1.020-2020
 * Appendix B. Fixed K_ENC/K_MAC roots and IV, all-zero application data,
 * three records per suite chosen to straddle a TLSTREE key change
 * (Magma: 0/4095/4096, Kuznyechik: 0/63/64). Long records are given in
 * the RFC only by their beginning and end ("..." in between); those are
 * the parts compared here -- the end holds the encrypted MAC.
 * The arrays below are generated from the RFC text, offsets are within
 * TLSCiphertext (5-byte record header included).
 * ==================================================================== */
struct kat_chunk {
    size_t off;
    const unsigned char *data;
    size_t len;
};

/* RFC 9189 A.1.2, TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC */
static const unsigned char magma_kat_mac_key[32] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xEE, 0xFF, 0x0A, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xEE, 0xFF, 0x0A, 0x00 };
static const unsigned char magma_kat_enc_key[32] = { 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xEE, 0xFF, 0x0A, 0x00, 0x11, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xEE, 0xFF, 0x0A, 0x00, 0x11, 0x22 };
static const unsigned char magma_kat_iv[4] = { 0x00, 0x00, 0x00, 0x00 };
static const unsigned char magma_kat_ct_0_0[] = { 0x17, 0x03, 0x03, 0x00, 0x0F, 0x9B, 0x42, 0x0D, 0xA8, 0x6F, 0xAF, 0x36, 0x7F, 0x05, 0x14, 0x43, 0xCE, 0x9C, 0x10, 0x72 };
/* seqnum 0: 7-byte all-zero payload, TLSCiphertext length 15 */
static const struct kat_chunk magma_kat_chunks_0[] = { { 0, magma_kat_ct_0_0, sizeof(magma_kat_ct_0_0) } };
static const unsigned char magma_kat_ct_4095_0[] = { 0x17, 0x03, 0x03, 0x04, 0x08, 0xB7, 0x11, 0x43, 0x8B, 0x16, 0x20, 0x1F, 0x3C, 0x49, 0x33, 0x95, 0x21, 0xC9, 0xC8, 0xCA, 0x75, 0x66, 0xD4, 0xC2, 0x0F, 0xD3, 0x3E, 0x58, 0x1F, 0x80, 0x07, 0xDC, 0x76, 0x04, 0x3E, 0x2B, 0x35, 0xC8, 0xE8, 0x4B, 0xB2, 0x55, 0x08, 0x27, 0x66, 0x13, 0x59, 0x6F };
static const unsigned char magma_kat_ct_4095_1[] = { 0xE7, 0x77, 0x70, 0xBF, 0x45, 0x17, 0xE1, 0xF8, 0xDD, 0x1B, 0x2C, 0x05, 0x64, 0xAD, 0x68, 0xFC, 0x4A, 0x88, 0x9A, 0x48, 0xB8, 0xB1, 0xFF, 0x0E, 0xA4, 0xE1, 0xBB, 0x70, 0x4D, 0x56, 0xA4, 0x75, 0x2F, 0x51, 0xA5, 0x82, 0xCC, 0x54, 0x1A, 0x80, 0x8F, 0x8C, 0x8B, 0x62, 0x97, 0x68, 0x88, 0xC8, 0x10, 0x59, 0xDE, 0x41, 0x27, 0x63, 0xA3, 0xE0, 0x99, 0x9A, 0xCD, 0xDA, 0x77 };
/* seqnum 4095: 1024-byte all-zero payload, TLSCiphertext length 1032 */
static const struct kat_chunk magma_kat_chunks_4095[] = { { 0, magma_kat_ct_4095_0, sizeof(magma_kat_ct_4095_0) }, { 976, magma_kat_ct_4095_1, sizeof(magma_kat_ct_4095_1) } };
static const unsigned char magma_kat_ct_4096_0[] = { 0x17, 0x03, 0x03, 0x08, 0x08, 0x99, 0x95, 0x26, 0x07, 0x03, 0x47, 0x1D, 0xED, 0xA2, 0xE6, 0x55, 0xB6, 0xB3, 0x93, 0x83, 0x5E, 0x33, 0x8B, 0x1E, 0xD0, 0x0E, 0xDD, 0x22, 0x47, 0xA2, 0xFB, 0x88, 0xFB, 0xB7, 0xA8, 0x94, 0x80, 0x62, 0x08, 0x8A, 0xF3, 0x2C, 0xAE, 0xB6, 0xAA, 0x2C, 0x4F, 0x2A };
static const unsigned char magma_kat_ct_4096_1[] = { 0x7F, 0x0B, 0x24, 0x61, 0xE7, 0x5F, 0xE1, 0x06, 0x34, 0xB8, 0x4D, 0xC5, 0x70, 0x35, 0x72, 0x5A, 0xCA, 0x4F, 0x0C, 0xBC, 0xA9, 0xB0, 0x6C, 0xB9, 0xF7, 0x6F, 0xBD, 0x2F, 0x80, 0x46, 0x2B, 0x8D, 0x77, 0x5E, 0xBD, 0x41, 0x6F, 0x63, 0x41, 0x39, 0xAC, 0x89, 0xC2, 0xED, 0x3D, 0xF1, 0x9F, 0xE2, 0x4E, 0xF8, 0xC0, 0x5A, 0xA8, 0x90, 0x93, 0x1B, 0x01, 0x86, 0xFD, 0x7D, 0xDF };
/* seqnum 4096: 2048-byte all-zero payload, TLSCiphertext length 2056 */
static const struct kat_chunk magma_kat_chunks_4096[] = { { 0, magma_kat_ct_4096_0, sizeof(magma_kat_ct_4096_0) }, { 2000, magma_kat_ct_4096_1, sizeof(magma_kat_ct_4096_1) } };
/* RFC 9189 A.1.2, TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC */
static const unsigned char kuznyechik_kat_mac_key[32] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xEE, 0xFF, 0x0A, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xEE, 0xFF, 0x0A, 0x00 };
static const unsigned char kuznyechik_kat_enc_key[32] = { 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xEE, 0xFF, 0x0A, 0x00, 0x11, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xEE, 0xFF, 0x0A, 0x00, 0x11, 0x22 };
static const unsigned char kuznyechik_kat_iv[8] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
static const unsigned char kuznyechik_kat_ct_0_0[] = { 0x17, 0x03, 0x03, 0x00, 0x1F, 0x4D, 0x1A, 0x30, 0x52, 0x36, 0x57, 0x3B, 0xFF, 0xC1, 0x4E, 0x46, 0xDC, 0xBE, 0x74, 0x6D, 0xB6, 0xC9, 0x9A, 0x17, 0x5A, 0x81, 0xC4, 0x71, 0x1E, 0x2F, 0x84, 0xC3, 0x92, 0xC5, 0x40, 0x7C };
/* seqnum 0: 15-byte all-zero payload, TLSCiphertext length 31 */
static const struct kat_chunk kuznyechik_kat_chunks_0[] = { { 0, kuznyechik_kat_ct_0_0, sizeof(kuznyechik_kat_ct_0_0) } };
static const unsigned char kuznyechik_kat_ct_63_0[] = { 0x17, 0x03, 0x03, 0x10, 0x10, 0x12, 0x93, 0x51, 0xD2, 0x6E, 0x14, 0x07, 0x13, 0xA2, 0x1B, 0x37, 0x68, 0x24, 0xA2, 0x23, 0x17, 0xCD, 0xC0, 0xD8, 0x8E, 0x01, 0xCF, 0xA3, 0xFE, 0x21, 0x41, 0x5F, 0x5C, 0x5E, 0x05, 0x86, 0x9C, 0xCF, 0x38, 0xA5, 0x1B, 0xC2, 0xE0, 0xED, 0x68, 0x94, 0x46, 0xA8 };
static const unsigned char kuznyechik_kat_ct_63_1[] = { 0x19, 0xAD, 0x99, 0x8C, 0x06, 0x25, 0x21, 0xE6, 0x7B, 0x63, 0x59, 0xA4, 0xF5, 0xC8, 0x16, 0xF9, 0x47, 0x6B, 0xA7, 0x13, 0x26, 0x82, 0xBB, 0xA8, 0xCE, 0x0B, 0xED, 0xAD, 0x65, 0xE4, 0x20, 0xA2, 0x97, 0xB6, 0xE2, 0xC6, 0x1F, 0xA4, 0x06, 0xD9, 0xB8, 0xCA, 0x36, 0xFD, 0x9F, 0xCD, 0x3A, 0xEE, 0x24, 0x78, 0xF4, 0xD1, 0x96 };
/* seqnum 63: 4096-byte all-zero payload, TLSCiphertext length 4112 */
static const struct kat_chunk kuznyechik_kat_chunks_63[] = { { 0, kuznyechik_kat_ct_63_0, sizeof(kuznyechik_kat_ct_63_0) }, { 4064, kuznyechik_kat_ct_63_1, sizeof(kuznyechik_kat_ct_63_1) } };
static const unsigned char kuznyechik_kat_ct_64_0[] = { 0x17, 0x03, 0x03, 0x20, 0x10, 0xE6, 0x66, 0xBB, 0x98, 0xAC, 0x5B, 0x0F, 0x39, 0x31, 0xD8, 0x55, 0x1B, 0x93, 0x36, 0x85, 0x96, 0xEE, 0xF0, 0xEB, 0xA8, 0x26, 0x9C, 0xB8, 0xBD, 0xAA, 0xE7, 0xEB, 0x80, 0xC8, 0x30, 0xD7, 0x5A, 0xB7, 0xD4, 0x6C, 0x25, 0x06, 0xDC, 0x8B, 0x83, 0xE1, 0xF2, 0xD3 };
static const unsigned char kuznyechik_kat_ct_64_1[] = { 0xB3, 0x02, 0x67, 0x2C, 0xCB, 0x02, 0x86, 0xCD, 0x40, 0x48, 0xFB, 0xD5, 0x38, 0x1A, 0x65, 0x55, 0x26, 0x11, 0x25, 0x51, 0x01, 0x4F, 0xA8, 0xED, 0xF5, 0xC2, 0x1B, 0x7D, 0x1D, 0xB3, 0x9D, 0x6B, 0xAD, 0xEC, 0x0D, 0x7C, 0x07, 0x05, 0x34, 0x8B, 0x5C, 0x55, 0x6C, 0x4D, 0x50, 0x81, 0x69, 0x1A, 0xA9, 0xEC, 0x36, 0xF8, 0xB5 };
/* seqnum 64: 8192-byte all-zero payload, TLSCiphertext length 8208 */
static const struct kat_chunk kuznyechik_kat_chunks_64[] = { { 0, kuznyechik_kat_ct_64_0, sizeof(kuznyechik_kat_ct_64_0) }, { 8160, kuznyechik_kat_ct_64_1, sizeof(kuznyechik_kat_ct_64_1) } };


struct kat_record {
    unsigned long seq;
    size_t ptlen;                   /* all-zero payload */
    const struct kat_chunk *chunks;
    size_t nchunks;
};

#define KAT_REC(alg, seq, ptlen) \
    { seq, ptlen, alg##_kat_chunks_##seq, \
      sizeof(alg##_kat_chunks_##seq) / sizeof(alg##_kat_chunks_##seq[0]) }

static const struct kat_record magma_kat_records[] = {
    KAT_REC(magma, 0, 7), KAT_REC(magma, 4095, 1024), KAT_REC(magma, 4096, 2048)
};
static const struct kat_record kuznyechik_kat_records[] = {
    KAT_REC(kuznyechik, 0, 15), KAT_REC(kuznyechik, 63, 4096),
    KAT_REC(kuznyechik, 64, 8192)
};

/*
 * The records of one suite in order, through one write and one read
 * context each (as one connection would, the cipher state carried over
 * from record to record), the sequence number set to each example's.
 */
static int test_kat(const struct alg_info *alg, const struct record_keys *keys,
                    const struct kat_record *recs, size_t nrecs)
{
    struct conn w, r;
    size_t i, j;
    int test = 0, fail = 0;

    printf(cBLUE "Test %s + %s against RFC 9189 A.1.2 (R 1323565.1.020 App. B)"
           cNORM "\n", alg->cipher, alg->mac);
    conn_init(&w, alg, keys, 1);
    conn_init(&r, alg, keys, 0);

    for (i = 0; i < nrecs; i++) {
        const struct kat_record *rec = &recs[i];
        size_t ctlen = rec->ptlen + alg->mac_len;
        unsigned char *pt, *buf;

        T(pt = OPENSSL_zalloc(ctlen));
        T(buf = OPENSSL_malloc(5 + ctlen));

        /* TLSCiphertext = header || E(fragment || MAC) */
        buf[0] = 0x17;
        buf[1] = 0x03;
        buf[2] = 0x03;
        buf[3] = (unsigned char)(ctlen >> 8);
        buf[4] = (unsigned char)ctlen;
        seq_bytes(w.seq, rec->seq);
        seal_record(&w, pt, rec->ptlen, buf + 5);

        printf("  Encrypt, seqnum %lu (%zu bytes): ", rec->seq, rec->ptlen);
        test = 0;
        for (j = 0; j < rec->nchunks; j++) {
            const struct kat_chunk *c = &rec->chunks[j];

            if (c->off + c->len > 5 + ctlen
                || memcmp(buf + c->off, c->data, c->len) != 0)
                test = 1;
        }
        TEST_ASSERT(test);
        fail |= test;

        /* A record given in full: decrypting the official ciphertext
         * must verify its MAC and give back the all-zero payload */
        if (rec->nchunks == 1 && rec->chunks[0].off == 0
            && rec->chunks[0].len == 5 + ctlen) {
            unsigned char *out;
            size_t outl = 0;
            int ok;

            T(out = OPENSSL_malloc(ctlen));
            seq_bytes(r.seq, rec->seq);
            ok = open_record(&r, rec->chunks[0].data + 5, ctlen, out, &outl);
            printf("  Decrypt official record, seqnum %lu: ", rec->seq);
            TEST_ASSERT(!ok || outl != rec->ptlen
                        || memcmp(out, pt, rec->ptlen) != 0);
            fail |= test;
            OPENSSL_free(out);
        }

        /* And our own record decrypts back */
        {
            unsigned char *out;
            size_t outl = 0;
            int ok;

            T(out = OPENSSL_malloc(ctlen));
            seq_bytes(r.seq, rec->seq);
            ok = open_record(&r, buf + 5, ctlen, out, &outl);
            printf("  Decrypt, seqnum %lu: ", rec->seq);
            TEST_ASSERT(!ok || outl != rec->ptlen
                        || memcmp(out, pt, rec->ptlen) != 0);
            fail |= test;
            OPENSSL_free(out);
        }
        OPENSSL_free(pt);
        OPENSSL_free(buf);
    }

    conn_free(&w);
    conn_free(&r);
    return fail;
}

int main(void)
{
    int ret = 0;
    const struct alg_info *alg;

    for (alg = algs; alg->cipher != NULL; alg++)
        ret |= test_roundtrip(alg);

    {
        static const struct record_keys magma_kat_keys = {
            magma_kat_enc_key, magma_kat_mac_key, magma_kat_iv
        };
        static const struct record_keys kuznyechik_kat_keys = {
            kuznyechik_kat_enc_key, kuznyechik_kat_mac_key, kuznyechik_kat_iv
        };

        ret |= test_kat(&algs[0], &magma_kat_keys, magma_kat_records,
                        sizeof(magma_kat_records) / sizeof(magma_kat_records[0]));
        ret |= test_kat(&algs[1], &kuznyechik_kat_keys, kuznyechik_kat_records,
                        sizeof(kuznyechik_kat_records)
                        / sizeof(kuznyechik_kat_records[0]));
    }

    if (ret)
	printf(cDRED "= Some tests FAILED!" cNORM "\n");
    else
	printf(cDGREEN "= All tests passed!" cNORM "\n");
    return ret;
}

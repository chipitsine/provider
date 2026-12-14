/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * TLS 1.2 TLS_GOSTR341112_256_WITH_28147_CNT_IMIT (RFC 9189),
 * official examples of RFC 9189 Appendix A.2, driven at the EVP
 * level the way the patched libssl drives the provider:
 *   - record MAC (gostIMIT28147): the legacy "MAC as signature"
 *     form -- EVP_PKEY_new_mac_key(NID_gost_mac_12) +
 *     EVP_DigestSign*() with "gost-mac-12", the MAC state running
 *     across records (TLS1_STREAM_MAC), macs/mac_legacy.c;
 *   - record encryption: "gost89-cnt-12" (CNT, TC26 param Z, key
 *     meshing), the keystream running across records; on
 *     decryption the cipher removes the MAC itself and returns it
 *     as OSSL_CIPHER_PARAM_TLS_MAC (ciphers/cipher.c);
 *   - ClientKeyExchange (KEG_28147 + KExp28147): the server's
 *     EVP_PKEY_decrypt() of the GostR3410-KeyTransport inside
 *     TLSGostKeyTransportBlob (asymciphers/a_cipher.c).
 * A live handshake with this suite is in tests/test_tls.c.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/x509.h>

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

#define MAC_LEN 4

static int check(const char *what, int ok)
{
    printf("\t%-58s%s" cNORM "\n", what, ok ? cGREEN "ok" : cRED "FAILED");
    return !ok;
}

/* ---------------- RFC 9189 A.2.1 record examples ---------------- */

static const unsigned char rec0_mac[MAC_LEN] = { 0x30, 0x01, 0x34, 0xA1 };
static const unsigned char rec0_ct[] = { /* whole record */
    0x17, 0x03, 0x03, 0x00, 0x0B, 0x86, 0x71, 0xCD, 0xBF, 0x3C, 0x1A, 0xAE,
    0x0F, 0x62, 0x4B, 0x04,
};
static const unsigned char rec1_mac[MAC_LEN] = { 0xF7, 0xC3, 0x8B, 0x8A };
/* Only the first two and last two lines of the record are given */
static const unsigned char rec1_head[] = { /* record offset 0x000 */
    0x17, 0x03, 0x03, 0x08, 0x04, 0xCF, 0xAA, 0x0C, 0xB4, 0x2F, 0xA5, 0xA4,
    0x7A, 0x13, 0x3D, 0x73, 0xB9, 0xF2, 0xC0, 0xB0, 0x4F, 0x8C, 0xA2, 0x55,
    0x52, 0xF8, 0x56, 0xBC, 0xBE, 0x6A, 0x58, 0xFA,
};
static const unsigned char rec1_tail[] = { /* record offset 0x7F0 */
    0x3E, 0xE2, 0xC7, 0x6F, 0xA2, 0x30, 0xA0, 0x44, 0xBE, 0x21, 0xDC, 0x8E,
    0x1A, 0x96, 0xF9, 0xA8, 0x88, 0x1F, 0xAD, 0x83, 0x45, 0x96, 0x96, 0x84,
    0x47,
};

struct record {
    size_t len;                     /* application data, all zeros */
    const unsigned char *mac;
    const unsigned char *head;      /* expected record bytes from offset 0 */
    size_t head_len;
    const unsigned char *tail;      /* expected record bytes up to the end */
    size_t tail_len;
};

static const struct record records[] = {
    { 7, rec0_mac, rec0_ct, sizeof(rec0_ct), NULL, 0 },
    { 2048, rec1_mac, rec1_head, sizeof(rec1_head), rec1_tail, sizeof(rec1_tail) },
};
#define NRECORDS (sizeof(records) / sizeof(records[0]))

/* The connection's MAC context, as libssl sets it up (tls1_meth.c) */
static EVP_MD_CTX *mac_ctx_new(const unsigned char *key)
{
    EVP_PKEY *pkey;
    EVP_MD_CTX *md;

    T(pkey = EVP_PKEY_new_mac_key(NID_gost_mac_12, NULL, key, 32));
    T(md = EVP_MD_CTX_new());
    T(EVP_DigestSignInit_ex(md, NULL, SN_gost_mac_12, NULL, NULL, pkey,
                            NULL) > 0);
    EVP_PKEY_free(pkey);
    T(EVP_MD_CTX_get_size(md) == MAC_LEN);
    return md;
}

/* Stream MAC over seq_num || type || version || length || fragment */
static void record_mac(EVP_MD_CTX *md, unsigned long seq,
                       const unsigned char *data, size_t len,
                       unsigned char mac[MAC_LEN])
{
    unsigned char hdr[13] = { 0 };
    size_t maclen = MAC_LEN;
    int i;

    for (i = 7; i >= 0; i--, seq >>= 8)
        hdr[i] = (unsigned char)seq;
    hdr[8] = 0x17;
    hdr[9] = 0x03;
    hdr[10] = 0x03;
    hdr[11] = (unsigned char)(len >> 8);
    hdr[12] = (unsigned char)len;
    T(EVP_DigestSignUpdate(md, hdr, sizeof(hdr)) > 0);
    T(EVP_DigestSignUpdate(md, data, len) > 0);
    /* No EVP_MD_CTX_FLAG_FINALISE: finalises a copy, the stream goes on */
    T(EVP_DigestSignFinal(md, mac, &maclen) > 0 && maclen == MAC_LEN);
}

static int test_records(void)
{
    static const unsigned char iv[8] = { 0 };
    static unsigned char zeros[2048], rec[5 + 2048 + MAC_LEN], pt[2048 + MAC_LEN];
    unsigned char mac_key[32], enc_key[32] = { 0 }, mac[MAC_LEN];
    EVP_MD_CTX *send_mac, *recv_mac;
    EVP_CIPHER *ciph;
    EVP_CIPHER_CTX *enc, *dec;
    int tlsversion = 0x0303, ret = 0;
    size_t macsize = MAC_LEN, i;
    OSSL_PARAM params[3];

    printf(cBLUE "RFC 9189 A.2.1: CNT_IMIT records" cNORM "\n");
    memset(mac_key, 0xFF, sizeof(mac_key));

    send_mac = mac_ctx_new(mac_key);
    recv_mac = mac_ctx_new(mac_key);
    T(ciph = EVP_CIPHER_fetch(NULL, SN_gost89_cnt_12, NULL));
    T(enc = EVP_CIPHER_CTX_new());
    T(dec = EVP_CIPHER_CTX_new());
    T(EVP_EncryptInit_ex(enc, ciph, NULL, enc_key, iv));
    T(EVP_DecryptInit_ex(dec, ciph, NULL, enc_key, iv));
    /* What libssl's ossl_set_tls_provider_parameters() sets */
    params[0] = OSSL_PARAM_construct_int(OSSL_CIPHER_PARAM_TLS_VERSION,
                                         &tlsversion);
    params[1] = OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_TLS_MAC_SIZE,
                                            &macsize);
    params[2] = OSSL_PARAM_construct_end();
    T(EVP_CIPHER_CTX_set_params(dec, params));

    for (i = 0; i < NRECORDS; i++) {
        const struct record *r = &records[i];
        size_t reclen = 5 + r->len + MAC_LEN;
        unsigned char *tlsmac = NULL;
        char what[64];
        int outl;

        printf("  seqnum = %zu, %zu bytes\n", i, r->len);

        /* Sender: MAC-then-encrypt */
        record_mac(send_mac, i, zeros, r->len, mac);
        ret |= check("MAC", memcmp(mac, r->mac, MAC_LEN) == 0);
        rec[0] = 0x17;
        rec[1] = 0x03;
        rec[2] = 0x03;
        rec[3] = (unsigned char)((r->len + MAC_LEN) >> 8);
        rec[4] = (unsigned char)(r->len + MAC_LEN);
        memcpy(rec + 5, zeros, r->len);
        memcpy(rec + 5 + r->len, mac, MAC_LEN);
        T(EVP_EncryptUpdate(enc, rec + 5, &outl, rec + 5,
                            (int)(r->len + MAC_LEN)));
        T((size_t)outl == r->len + MAC_LEN);
        ret |= check("ciphertext (start)",
                     memcmp(rec, r->head, r->head_len) == 0);
        if (r->tail != NULL)
            ret |= check("ciphertext (end)",
                         memcmp(rec + reclen - r->tail_len, r->tail,
                                r->tail_len) == 0);

        /* Receiver: the cipher strips the MAC, libssl compares it */
        T(EVP_DecryptUpdate(dec, pt, &outl, rec + 5, (int)(r->len + MAC_LEN)));
        params[0] = OSSL_PARAM_construct_octet_ptr(OSSL_CIPHER_PARAM_TLS_MAC,
                                                   (void **)&tlsmac, MAC_LEN);
        params[1] = OSSL_PARAM_construct_end();
        T(EVP_CIPHER_CTX_get_params(dec, params));
        snprintf(what, sizeof(what), "decrypted: %zu data bytes, MAC split off",
                 r->len);
        ret |= check(what, (size_t)outl == r->len
                     && memcmp(pt, zeros, r->len) == 0
                     && tlsmac != NULL && memcmp(tlsmac, r->mac, MAC_LEN) == 0);
        record_mac(recv_mac, i, pt, r->len, mac);
        ret |= check("receiver MAC matches", memcmp(mac, tlsmac, MAC_LEN) == 0);
    }

    /* A changed ciphertext byte must break the MAC */
    {
        EVP_MD_CTX *m = mac_ctx_new(mac_key);
        EVP_CIPHER_CTX *d = EVP_CIPHER_CTX_new();
        unsigned char *tlsmac = NULL;
        unsigned char bad[sizeof(rec0_ct)];
        int outl;

        memcpy(bad, rec0_ct, sizeof(bad));
        bad[5] ^= 0x01;
        T(d != NULL && EVP_DecryptInit_ex(d, ciph, NULL, enc_key, iv));
        params[0] = OSSL_PARAM_construct_int(OSSL_CIPHER_PARAM_TLS_VERSION,
                                             &tlsversion);
        params[1] = OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_TLS_MAC_SIZE,
                                                &macsize);
        params[2] = OSSL_PARAM_construct_end();
        T(EVP_CIPHER_CTX_set_params(d, params));
        T(EVP_DecryptUpdate(d, pt, &outl, bad + 5, (int)sizeof(bad) - 5));
        params[0] = OSSL_PARAM_construct_octet_ptr(OSSL_CIPHER_PARAM_TLS_MAC,
                                                   (void **)&tlsmac, MAC_LEN);
        params[1] = OSSL_PARAM_construct_end();
        T(EVP_CIPHER_CTX_get_params(d, params) && tlsmac != NULL);
        record_mac(m, 0, pt, (size_t)outl, mac);
        ret |= check("changed ciphertext rejected by the MAC",
                     memcmp(mac, tlsmac, MAC_LEN) != 0);
        EVP_CIPHER_CTX_free(d);
        EVP_MD_CTX_free(m);
    }

    EVP_CIPHER_CTX_free(enc);
    EVP_CIPHER_CTX_free(dec);
    EVP_CIPHER_free(ciph);
    EVP_MD_CTX_free(send_mac);
    EVP_MD_CTX_free(recv_mac);
    return ret;
}

/* The keyed-digest form of "gost-mac-12" that libssl looks up at load time */
static int test_keyed_digest(void)
{
    static const unsigned char in[] = { /* seq 0 header || 7 zero bytes */
        0, 0, 0, 0, 0, 0, 0, 0, 0x17, 0x03, 0x03, 0x00, 0x07,
        0, 0, 0, 0, 0, 0, 0,
    };
    unsigned char key[32], out[EVP_MAX_MD_SIZE];
    unsigned int outlen = 0;
    EVP_MD *md;
    EVP_MD_CTX *ctx;
    OSSL_PARAM params[2];
    int ret = 0;

    printf(cBLUE "gost-mac-12 as a keyed digest" cNORM "\n");
    memset(key, 0xFF, sizeof(key));
    T(md = EVP_MD_fetch(NULL, SN_gost_mac_12, NULL));
    ret |= check("size 4", EVP_MD_get_size(md) == MAC_LEN);
    T(ctx = EVP_MD_CTX_new());

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY, key,
                                                  sizeof(key));
    params[1] = OSSL_PARAM_construct_end();
    T(EVP_DigestInit_ex2(ctx, md, params));
    T(EVP_DigestUpdate(ctx, in, sizeof(in)));
    T(EVP_DigestFinal_ex(ctx, out, &outlen));
    ret |= check("keyed: RFC 9189 A.2.1 record 0 MAC",
                 outlen == MAC_LEN && memcmp(out, rec0_mac, MAC_LEN) == 0);

    /* Re-initialisation keeps the key, like EVP_MAC_init() without one */
    T(EVP_DigestInit_ex2(ctx, md, NULL));
    T(EVP_DigestUpdate(ctx, in, sizeof(in)));
    T(EVP_DigestFinal_ex(ctx, out, &outlen));
    ret |= check("re-initialised: same key kept",
                 outlen == MAC_LEN && memcmp(out, rec0_mac, MAC_LEN) == 0);
    EVP_MD_CTX_free(ctx);

    T(ctx = EVP_MD_CTX_new());
    T(EVP_DigestInit_ex2(ctx, md, NULL));
    ERR_set_mark();
    ret |= check("without a key: update refused",
                 EVP_DigestUpdate(ctx, in, sizeof(in)) <= 0);
    ERR_pop_to_mark();

    EVP_MD_CTX_free(ctx);
    EVP_MD_free(md);
    return ret;
}

/* ---------------- RFC 9189 A.2.2 ClientKeyExchange ---------------- */

/* GostR3410-KeyTransport from TLSGostKeyTransportBlob (CKE body minus the
 * outer SEQUENCE header, which libssl strips) */
static const unsigned char cke_key_transport[] = {
    0x30, 0x81, 0xEF, 0x30, 0x28, 0x04, 0x20, 0xD6, 0x22, 0xD1, 0x67, 0xA5,
    0x64, 0x2E, 0x29, 0x52, 0x5A, 0x29, 0x5C, 0xB9, 0xF2, 0x8F, 0x96, 0xF2,
    0x8B, 0x0E, 0xFA, 0xA7, 0xD3, 0xA2, 0xBE, 0xE1, 0x49, 0xB0, 0x11, 0x78,
    0xC2, 0xDF, 0xD5, 0x04, 0x04, 0x4C, 0x93, 0x36, 0x57, 0xA0, 0x81, 0xC2,
    0x06, 0x09, 0x2A, 0x85, 0x03, 0x07, 0x01, 0x02, 0x05, 0x01, 0x01, 0xA0,
    0x81, 0xAA, 0x30, 0x21, 0x06, 0x08, 0x2A, 0x85, 0x03, 0x07, 0x01, 0x01,
    0x01, 0x02, 0x30, 0x15, 0x06, 0x09, 0x2A, 0x85, 0x03, 0x07, 0x01, 0x02,
    0x01, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x85, 0x03, 0x07, 0x01, 0x01, 0x02,
    0x03, 0x03, 0x81, 0x84, 0x00, 0x04, 0x81, 0x80, 0xFB, 0x4B, 0xF8, 0xAB,
    0x9F, 0x71, 0xA7, 0xA6, 0x62, 0x57, 0x0C, 0x77, 0xC3, 0x39, 0x61, 0xDD,
    0x60, 0xFC, 0x3C, 0x15, 0x95, 0x01, 0xB5, 0xD2, 0x23, 0xB3, 0xB3, 0xA1,
    0xB3, 0x15, 0xA8, 0x49, 0xDC, 0x70, 0x81, 0xA0, 0xAD, 0x59, 0xE5, 0xE5,
    0x82, 0x48, 0x22, 0xF6, 0xE8, 0x6B, 0xEF, 0x2A, 0xFE, 0x5B, 0xD9, 0x7F,
    0x2D, 0x3B, 0xE4, 0x93, 0xE4, 0x37, 0xC7, 0xBC, 0x81, 0xB3, 0x9C, 0x4B,
    0xD0, 0xFB, 0x94, 0x01, 0x2E, 0xAF, 0x7A, 0x0D, 0x64, 0xC4, 0x22, 0xF7,
    0xF5, 0x68, 0x2D, 0xCF, 0x72, 0x68, 0x3D, 0xA5, 0x27, 0x54, 0x8A, 0xEB,
    0x2A, 0x5D, 0xF6, 0x73, 0x49, 0xD0, 0xDD, 0x42, 0x6C, 0xAB, 0xC5, 0x13,
    0x00, 0xDA, 0xBF, 0x61, 0x20, 0xD2, 0xEB, 0x85, 0x0D, 0x7D, 0xB7, 0x77,
    0x0A, 0x96, 0xE4, 0x84, 0x1C, 0xB5, 0xFC, 0xEE, 0xA5, 0x46, 0xC8, 0x92,
    0x83, 0xF2, 0xCE, 0x95, 0x04, 0x08, 0xFB, 0xF3, 0x9D, 0x10, 0xE8, 0x00,
    0xAF, 0x70,
};

/* Server key d_s (id-tc26-gost-3410-12-512-paramSetA) as PKCS#8 */
static const unsigned char server_key_pkcs8[] = {
    0x30, 0x68, 0x02, 0x01, 0x00, 0x30, 0x21, 0x06, 0x08, 0x2A, 0x85, 0x03,
    0x07, 0x01, 0x01, 0x01, 0x02, 0x30, 0x15, 0x06, 0x09, 0x2A, 0x85, 0x03,
    0x07, 0x01, 0x02, 0x01, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x85, 0x03, 0x07,
    0x01, 0x01, 0x02, 0x03, 0x04, 0x40, 0x8B, 0x60, 0x41, 0xED, 0x30, 0x59,
    0xBD, 0x03, 0x33, 0x38, 0x3B, 0x66, 0x6F, 0xCE, 0xB9, 0xB3, 0x26, 0x3D,
    0xA9, 0x9D, 0x2D, 0xB6, 0x18, 0xDC, 0xFE, 0x63, 0xFB, 0x23, 0x6D, 0x01,
    0xEB, 0x34, 0xD4, 0x42, 0xB4, 0x14, 0xE9, 0x0C, 0x08, 0x09, 0x07, 0x33,
    0x38, 0xC2, 0xE7, 0x3E, 0x01, 0x4B, 0x37, 0x4E, 0xE8, 0x80, 0x13, 0xC5,
    0x33, 0x56, 0x2C, 0xCB, 0xC4, 0xA2, 0xAF, 0x83, 0x1E, 0x5F,
};

static const unsigned char pms_expected[32] = {
    0xCE, 0x0D, 0xD6, 0xB6, 0x70, 0x42, 0x12, 0x15, 0x2B, 0xE4, 0x69, 0x5A,
    0x7E, 0x89, 0xF6, 0x4C, 0x89, 0x29, 0xA4, 0x0D, 0xBF, 0x0A, 0x5A, 0x55,
    0xC2, 0xCE, 0x00, 0x2B, 0x06, 0xBA, 0xB6, 0x2F,
};

static int decrypt_pms(EVP_PKEY *pkey, const unsigned char *in, size_t inlen,
                       unsigned char *out, size_t *outlen)
{
    EVP_PKEY_CTX *ctx;
    int ok;

    T(ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL));
    T(EVP_PKEY_decrypt_init(ctx) > 0);
    ERR_set_mark();
    ok = EVP_PKEY_decrypt(ctx, out, outlen, in, inlen) > 0;
    ERR_pop_to_mark();
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

static int test_client_key_exchange(void)
{
    const unsigned char *p = server_key_pkcs8;
    unsigned char pms[64], bad[sizeof(cke_key_transport)];
    size_t pmslen = sizeof(pms);
    EVP_PKEY *pkey;
    int ret = 0;

    printf(cBLUE "RFC 9189 A.2.2: ClientKeyExchange (KEG_28147 + KExp28147)"
           cNORM "\n");
    T(pkey = d2i_AutoPrivateKey(NULL, &p, sizeof(server_key_pkcs8)));

    ret |= check("PMS recovered by the server key (512 bit)",
                 decrypt_pms(pkey, cke_key_transport,
                             sizeof(cke_key_transport), pms, &pmslen)
                 && pmslen == sizeof(pms_expected)
                 && memcmp(pms, pms_expected, pmslen) == 0);

    /* CEK_ENC starts at offset 7 (SEQUENCE { SEQUENCE { OCTET STRING } }) */
    memcpy(bad, cke_key_transport, sizeof(bad));
    bad[7] ^= 0x01;
    pmslen = sizeof(pms);
    ret |= check("changed CEK_ENC rejected (CEK_MAC)",
                 !decrypt_pms(pkey, bad, sizeof(bad), pms, &pmslen));

    EVP_PKEY_free(pkey);
    return ret;
}

int main(void)
{
    int ret = 0;

    ret |= test_records();
    ret |= test_keyed_digest();
    ret |= test_client_key_exchange();

    if (ret)
	printf(cDRED "= Some tests FAILED!" cNORM "\n");
    else
	printf(cDGREEN "= All tests passed!" cNORM "\n");
    return ret;
}

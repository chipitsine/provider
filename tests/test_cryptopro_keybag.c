/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Decode-only unit test for the CryptoPro proprietary PKCS#12
 * shrouded-keybag PBE (OID 1.2.840.113549.1.12.1.80), implemented
 * in source/cryptopro/keybag.c.
 *
 * There is no RFC and no publicly published known-answer vector for
 * this proprietary CryptoPro format (unlike RFC 9337, see
 * test_pkcs12.c), and no real CryptoPro CSP-exported .pfx sample is
 * available in this environment to decode. Instead, this file plays
 * the role of an independent encoder: it re-implements the same
 * four-stage pipeline documented in cryptopro/keybag.c (legacy
 * PBE KDF -> GOST89-CFB wrap of a CPBlob -> KDF_GOSTR3411_2012_256
 * CEK-unwrap key -> GOST89-ECB-wrapped CEK) from scratch, using only
 * the low-level gost89.c primitives and the shared ASN.1 templates
 * from cryptopro/keybag_asn1.c (schema only, no decode logic
 * reused). It then drives the real registered EVP_PBE entry point
 * (EVP_PBE_CipherInit(), the same function PKCS12_parse() calls
 * internally for a shrouded key bag) against the synthetic blob and
 * checks that the recovered PKCS#8 key is identical to the original.
 *
 * Covers both magic-byte branches (payload[4:6] == 46 AA / 42 AA)
 * by running the matrix for both GOST 2012-256 and GOST 2012-512.
 *
 * References: cryptopro/keybag.c (pipeline docstring, mirrors
 * gostpfx.py); Р 50.1.113-2016 (KDF_GOSTR3411_2012_256, single
 * block, i=1, L=256).
 */

#include <openssl/asn1.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/pkcs12.h>
#include <openssl/provider.h>
#include <openssl/x509.h>

#include <stdio.h>
#include <string.h>

#include <gost/crypto.h>
#include <gost/cryptopro.h>
#include "keybag_asn1.h"

#define cRED   "\033[1;31m"
#define cGREEN "\033[1;32m"
#define cNORM  "\033[m"

static int failures = 0;

#define ASSERT(expr) do {                                                  \
    if (!(expr)) {                                                         \
        fprintf(stderr, cRED "FAIL %s:%d: %s" cNORM "\n",                  \
                __FILE__, __LINE__, #expr);                                \
        ERR_print_errors_fp(stderr);                                       \
        failures++;                                                        \
        return 0;                                                          \
    }                                                                      \
} while (0)

/* ====================================================================
 * Independent encode-side primitives (deliberately not shared with
 * cryptopro/keybag.c's decode implementation).
 * ==================================================================== */

/* ASCII-only UTF-8 -> UTF-16LE, mirrors CSP's password encoding. */
static unsigned char *ascii_to_utf16le(const char *pass, int passlen, size_t *outlen)
{
    unsigned char *buf = OPENSSL_malloc((size_t)passlen * 2);
    int i;

    if (buf == NULL)
        return NULL;
    for (i = 0; i < passlen; i++) {
        buf[2 * i] = (unsigned char)pass[i];
        buf[2 * i + 1] = 0;
    }
    *outlen = (size_t)passlen * 2;
    return buf;
}

/* Iterated GOST R 34.11-94 over K_{i-1} || salt || BE u16 counter. */
static int test_legacy_pbe_kdf(const char *pass, int passlen,
                               const unsigned char *salt, size_t saltlen,
                               int iters, unsigned char out_K[32])
{
    EVP_MD *md;
    EVP_MD_CTX *mdctx;
    unsigned char *pwd16 = NULL;
    size_t pwd16len = 0;
    unsigned char K[32];
    const unsigned char *cur;
    size_t curlen;
    int c, ok = 0;

    md = EVP_MD_fetch(NULL, "md_gost94", NULL);
    ASSERT(md != NULL);

    pwd16 = ascii_to_utf16le(pass, passlen, &pwd16len);
    ASSERT(pwd16 != NULL);

    mdctx = EVP_MD_CTX_new();
    ASSERT(mdctx != NULL);

    cur = pwd16;
    curlen = pwd16len;
    for (c = 1; c <= iters; c++) {
        unsigned char ctr_be[2];
        unsigned int outl = 32;

        ctr_be[0] = (unsigned char)((c >> 8) & 0xff);
        ctr_be[1] = (unsigned char)(c & 0xff);

        if (!EVP_DigestInit_ex(mdctx, md, NULL)
            || !EVP_DigestUpdate(mdctx, cur, curlen)
            || !EVP_DigestUpdate(mdctx, salt, saltlen)
            || !EVP_DigestUpdate(mdctx, ctr_be, 2)
            || !EVP_DigestFinal_ex(mdctx, K, &outl)
            || outl != 32)
            goto done;

        cur = K;
        curlen = 32;
    }
    memcpy(out_K, K, 32);
    ok = 1;

done:
    EVP_MD_CTX_free(mdctx);
    OPENSSL_free(pwd16);
    EVP_MD_free(md);
    return ok;
}

/* KDF_GOSTR3411_2012_256 (Р 50.1.113-2016, i=1, L=256):
 * Ke = HMAC-Streebog-256(K, 0x01 || label || 0x00 || seed || 0x01 0x00). */
static int test_kdf_2012_256(const unsigned char K[32],
                             const unsigned char *label, size_t label_len,
                             const unsigned char *seed, size_t seed_len,
                             unsigned char out_Ke[32])
{
    EVP_MAC *mac;
    EVP_MAC_CTX *mctx;
    OSSL_PARAM params[2];
    const unsigned char prefix = 0x01, zero = 0x00;
    const unsigned char suffix[2] = { 0x01, 0x00 };
    size_t outl = 0;
    int ok = 0;

    mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    ASSERT(mac != NULL);
    mctx = EVP_MAC_CTX_new(mac);
    ASSERT(mctx != NULL);

    params[0] = OSSL_PARAM_construct_utf8_string("digest", (char *)"md_gost12_256", 0);
    params[1] = OSSL_PARAM_construct_end();

    if (!EVP_MAC_init(mctx, K, 32, params)
        || !EVP_MAC_update(mctx, &prefix, 1)
        || !EVP_MAC_update(mctx, label, label_len)
        || !EVP_MAC_update(mctx, &zero, 1)
        || !EVP_MAC_update(mctx, seed, seed_len)
        || !EVP_MAC_update(mctx, suffix, 2)
        || !EVP_MAC_final(mctx, out_Ke, &outl, 32)
        || outl != 32)
        goto done;
    ok = 1;

done:
    EVP_MAC_CTX_free(mctx);
    EVP_MAC_free(mac);
    return ok;
}

/* GOST89-CFB encrypt under CryptoPro-A, byte-exact for any length
 * (handles a partial trailing block, same as real CFB keystream XOR). */
static void test_cfb_encrypt(const unsigned char K[32], const unsigned char iv[8],
                             const unsigned char *in, unsigned char *out, size_t inl)
{
    gost_ctx ctx;
    unsigned char fb[8], ks[8];
    size_t i;
    int j;

    gost_init(&ctx, &Gost28147_CryptoProParamSetA);
    gost_key_nomask(&ctx, K);
    memcpy(fb, iv, 8);

    for (i = 0; i + 8 <= inl; i += 8) {
        gostcrypt(&ctx, fb, ks);
        for (j = 0; j < 8; j++)
            out[i + j] = in[i + j] ^ ks[j];
        memcpy(fb, out + i, 8);
    }
    if (i < inl) {
        size_t rem = inl - i, k;
        gostcrypt(&ctx, fb, ks);
        for (k = 0; k < rem; k++)
            out[i + k] = in[i + k] ^ ks[k];
    }
    gost_destroy(&ctx);
}

/* GOST89-ECB encrypt under CryptoPro-A. len must be a multiple of 8. */
static void test_ecb_encrypt(const unsigned char Ke[32],
                             const unsigned char *in, unsigned char *out, size_t len)
{
    gost_ctx ctx;

    gost_init(&ctx, &Gost28147_CryptoProParamSetA);
    gost_key_nomask(&ctx, Ke);
    gost_enc(&ctx, in, out, (int)(len / 8));
    gost_destroy(&ctx);
}

/* ====================================================================
 * Synthetic keybag construction + decode round-trip.
 * ==================================================================== */

static int build_and_decode(const char *label,
                            const char *keytype, const char *paramset, int is_512,
                            int curve_nid, int digest_nid)
{
    static const char kPassword[] = "cryptopro-keybag-test-password";
    static const unsigned char kSalt[16] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10
    };
    static const unsigned char kUkm[8] = {
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22
    };
    static const unsigned char kdf_label[4] = { 0x26, 0xbd, 0xb8, 0x78 };
    const int iters = 10; /* CSP default is 2000; any count exercises the code path */
    const int raw_len = is_512 ? 64 : 32;

    EVP_PKEY_CTX *kctx = NULL;
    EVP_PKEY *pkey = NULL;
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    const unsigned char *praw = NULL;
    int prawlen = 0;
    const ASN1_OBJECT *dummy_algobj = NULL;
    const X509_ALGOR *dummy_alg = NULL;

    unsigned char K[32], Ke[32];
    unsigned char cek_enc[64];

    CPExportBlobCek *cek = NULL;
    CPPrivateKeyParameters *pkparams = NULL;
    CPPrivateKeyAlgorithm *palg = NULL;
    CPPrivateKeyInfo *pinfo = NULL;
    CPExportBlob2 *eb2 = NULL;
    CPExportBlob *eb = NULL;
    unsigned char *eb_der = NULL;
    int eb_der_len;

    unsigned char *payload = NULL;
    int payload_len;

    CPBlob *cpb = NULL;
    ASN1_TYPE *notused = NULL;
    unsigned char *cpb_der = NULL;
    int cpb_der_len;

    unsigned char *ciphertext = NULL;

    CPParamsValue *pv = NULL;
    ASN1_TYPE *param = NULL;
    ASN1_OBJECT *pbe_obj = NULL;
    EVP_CIPHER_CTX *cctx = NULL;
    unsigned char outbuf[4096];
    int outl = 0, tmplen = 0;
    const unsigned char *p;
    PKCS8_PRIV_KEY_INFO *p8r = NULL;
    EVP_PKEY *pkey2 = NULL;

    int ret = 0;

    printf("CryptoPro keybag decode: %-24s ", label);
    fflush(stdout);

    /* 1. Real GOST key pair -- source of truth for the recovered key. */
    kctx = EVP_PKEY_CTX_new_from_name(NULL, keytype, NULL);
    ASSERT(kctx != NULL);
    if (EVP_PKEY_keygen_init(kctx) <= 0
        || EVP_PKEY_CTX_ctrl_str(kctx, "paramset", paramset) <= 0
        || EVP_PKEY_keygen(kctx, &pkey) <= 0)
        ASSERT(0 && "keygen failed");

    /* Raw little-endian private key bytes, same layout encode/codecs.c's
     * internal_priv_encode() emits and cryptopro/keybag.c's
     * build_gost_pkcs8() assumes -- fetched via the public EVP_PKEY2PKCS8()
     * + PKCS8_pkey_get0() API, no internal struct access needed. */
    p8 = EVP_PKEY2PKCS8(pkey);
    ASSERT(p8 != NULL);
    ASSERT(PKCS8_pkey_get0(&dummy_algobj, &praw, &prawlen, &dummy_alg, p8));
    ASSERT(prawlen == raw_len);

    /* 2. K = legacy_pbe_kdf(password, salt, iters). */
    ASSERT(test_legacy_pbe_kdf(kPassword, (int)strlen(kPassword),
                               kSalt, sizeof(kSalt), iters, K));

    /* 3. Ke = KDF_GOSTR3411_2012_256(K, label, ukm); CEK = ECB-encrypt(raw key). */
    ASSERT(test_kdf_2012_256(K, kdf_label, sizeof(kdf_label), kUkm, sizeof(kUkm), Ke));
    test_ecb_encrypt(Ke, praw, cek_enc, (size_t)raw_len);

    /* 4. Build CPExportBlob bottom-up. */
    pkparams = CPPrivateKeyParameters_new();
    ASSERT(pkparams != NULL);
    ASN1_OBJECT_free(pkparams->curve);
    ASN1_OBJECT_free(pkparams->digest);
    pkparams->curve = OBJ_nid2obj(curve_nid);
    pkparams->digest = OBJ_nid2obj(digest_nid);
    ASSERT(pkparams->curve != NULL && pkparams->digest != NULL);

    palg = CPPrivateKeyAlgorithm_new();
    ASSERT(palg != NULL);
    ASN1_OBJECT_free(palg->algorithm);
    palg->algorithm = OBJ_nid2obj(NID_id_Gost28147_89); /* arbitrary, unused by decoder */
    CPPrivateKeyParameters_free(palg->params);
    palg->params = pkparams;
    pkparams = NULL;

    pinfo = CPPrivateKeyInfo_new();
    ASSERT(pinfo != NULL);
    ASSERT(ASN1_BIT_STRING_set1(pinfo->version, (const uint8_t *)"\x00", 1, 0));
    CPPrivateKeyAlgorithm_free(pinfo->privateKeyAlgorithm);
    pinfo->privateKeyAlgorithm = palg;
    palg = NULL;

    cek = CPExportBlobCek_new();
    ASSERT(cek != NULL);
    ASSERT(ASN1_OCTET_STRING_set(cek->enc, cek_enc, raw_len));
    {
        unsigned char dummy_mac[32] = { 0 };
        ASSERT(ASN1_OCTET_STRING_set(cek->mac, dummy_mac, (int)sizeof(dummy_mac)));
    }

    eb2 = CPExportBlob2_new();
    ASSERT(eb2 != NULL);
    ASSERT(ASN1_OCTET_STRING_set(eb2->ukm, kUkm, (int)sizeof(kUkm)));
    CPExportBlobCek_free(eb2->cek);
    eb2->cek = cek;
    cek = NULL;
    CPPrivateKeyInfo_free(eb2->oids);
    eb2->oids = pinfo;
    pinfo = NULL;

    eb = CPExportBlob_new();
    ASSERT(eb != NULL);
    CPExportBlob2_free(eb->value);
    eb->value = eb2;
    eb2 = NULL;
    ASSERT(ASN1_OCTET_STRING_set(eb->notused, (const unsigned char *)"", 0));

    eb_der_len = i2d_CPExportBlob(eb, &eb_der);
    ASSERT(eb_der_len > 0);

    /* 5. payload = 16-byte header (magic at [4:6]) || DER(CPExportBlob). */
    payload_len = 16 + eb_der_len;
    payload = OPENSSL_malloc((size_t)payload_len);
    ASSERT(payload != NULL);
    memset(payload, 0, 16);
    payload[4] = is_512 ? 0x42 : 0x46;
    payload[5] = 0xAA;
    memcpy(payload + 16, eb_der, (size_t)eb_der_len);

    /* 6. CPBlob wraps the payload; DER(CPBlob) is what gets CFB-encrypted. */
    cpb = CPBlob_new();
    ASSERT(cpb != NULL);
    ASSERT(ASN1_INTEGER_set(cpb->version, 0));
    notused = ASN1_TYPE_new();
    ASSERT(notused != NULL);
    ASN1_TYPE_set(notused, V_ASN1_NULL, NULL);
    ASN1_TYPE_free(cpb->notused);
    cpb->notused = notused;
    notused = NULL;
    ASSERT(ASN1_OCTET_STRING_set(cpb->value, payload, payload_len));

    cpb_der_len = i2d_CPBlob(cpb, &cpb_der);
    ASSERT(cpb_der_len > 0);

    ciphertext = OPENSSL_malloc((size_t)cpb_der_len);
    ASSERT(ciphertext != NULL);
    test_cfb_encrypt(K, kSalt, cpb_der, ciphertext, (size_t)cpb_der_len);

    /* 7. bagParams.parameters = CPParamsValue{ salt, iters }, packed as the
     * SEQUENCE-typed ASN1_TYPE EVP_PBE_CipherInit() hands to the keygen
     * callback (mirrors what a real SafeBag's AlgorithmIdentifier carries). */
    pv = CPParamsValue_new();
    ASSERT(pv != NULL);
    ASSERT(ASN1_OCTET_STRING_set(pv->salt, kSalt, sizeof(kSalt)));
    ASSERT(ASN1_INTEGER_set(pv->iters, iters));
    param = ASN1_TYPE_pack_sequence(ASN1_ITEM_rptr(CPParamsValue), pv, NULL);
    ASSERT(param != NULL);

    /* 8. Drive the real registered EVP_PBE entry point -- the same function
     * PKCS12_parse() calls internally for a shrouded key bag. */
    pbe_obj = OBJ_txt2obj(OID_PBE_CRYPTOPRO_KEYBAG, 1);
    ASSERT(pbe_obj != NULL);
    cctx = EVP_CIPHER_CTX_new();
    ASSERT(cctx != NULL);
    ASSERT(EVP_PBE_CipherInit(pbe_obj, kPassword, (int)strlen(kPassword),
                              param, cctx, /*en_de=*/0));

    ASSERT(EVP_DecryptUpdate(cctx, outbuf, &outl, ciphertext, cpb_der_len));
    ASSERT(EVP_DecryptFinal_ex(cctx, outbuf + outl, &tmplen));
    outl += tmplen;

    /* 9. Recovered PKCS#8 DER must decode to the same key. */
    p = outbuf;
    p8r = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, outl);
    ASSERT(p8r != NULL);
    pkey2 = EVP_PKCS82PKEY(p8r);
    ASSERT(pkey2 != NULL);
    ASSERT(EVP_PKEY_eq(pkey, pkey2) == 1);

    printf(cGREEN "ok" cNORM "\n");
    ret = 1;

    ASN1_OBJECT_free(pbe_obj);
    EVP_CIPHER_CTX_free(cctx);
    ASN1_TYPE_free(param);
    CPParamsValue_free(pv);
    OPENSSL_free(ciphertext);
    CPBlob_free(cpb);
    OPENSSL_free(cpb_der);
    OPENSSL_free(payload);
    CPExportBlob_free(eb);
    OPENSSL_free(eb_der);
    CPExportBlobCek_free(cek);
    CPExportBlob2_free(eb2);
    CPPrivateKeyInfo_free(pinfo);
    CPPrivateKeyAlgorithm_free(palg);
    CPPrivateKeyParameters_free(pkparams);
    ASN1_TYPE_free(notused);
    PKCS8_PRIV_KEY_INFO_free(p8);
    PKCS8_PRIV_KEY_INFO_free(p8r);
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(pkey2);
    EVP_PKEY_CTX_free(kctx);
    return ret;
}

int main(void)
{
    OSSL_PROVIDER *gost;

    gost = OSSL_PROVIDER_load(NULL, "gost");
    if (gost == NULL) {
        fprintf(stderr, "Could not load the gost provider\n");
        return 1;
    }

    /* Note: ec/params.c's single-letter paramset shorthand is NOT
     * consistent between key types -- "A" means the legacy GOST 2001
     * CryptoPro-A paramset for gost2012_256 (need "TCA" for the TC26
     * 2012-256 paramSetA used here), but means TC26 2012-512 paramSetA
     * directly for gost2012_512. */
    if (!build_and_decode("gost2012_256 (46 AA)", "gost2012_256", "TCA", 0,
                          NID_id_tc26_gost_3410_2012_256_paramSetA,
                          NID_id_GostR3411_2012_256))
        failures++;
    if (!build_and_decode("gost2012_512 (42 AA)", "gost2012_512", "A", 1,
                          NID_id_tc26_gost_3410_2012_512_paramSetA,
                          NID_id_GostR3411_2012_512))
        failures++;

    OSSL_PROVIDER_unload(gost);

    if (failures) {
        printf(cRED "%d failure(s)" cNORM "\n", failures);
        return 1;
    }
    printf(cGREEN "All tests passed!" cNORM "\n");
    return 0;
}

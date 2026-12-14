/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * AlgorithmIdentifier parameters of GOST 28147-89:
 *
 *   Gost28147-89-Parameters ::= SEQUENCE {
 *       iv                   OCTET STRING (SIZE (8)),
 *       encryptionParamSet   OBJECT IDENTIFIER }
 *
 * RFC 4357 section 10.1, RFC 4490 section 5.1, TK26CMS section 7.1.
 * The "gost89" cipher exposes them as OSSL_CIPHER_PARAM_ALGORITHM_-
 * ID_PARAMS, which libcrypto uses for EVP_CIPHER_param_to_asn1()/
 * asn1_to_param() (CMS contentEncryptionAlgorithm, PBES2
 * encryptionScheme) instead of a bare IV OCTET STRING.
 *
 * Checks (stock libcrypto code paths only, no patch needed):
 *   - param_to_asn1 emits exactly that SEQUENCE: the IV set on the
 *     context and the S-box OID in effect (TC26 Z by default,
 *     CryptoPro-A when selected via the "sbox" param);
 *   - asn1_to_param on a fresh context takes both IV and S-box from
 *     the parameters: ciphertext made under CryptoPro-A decrypts
 *     correctly only because the S-box came from the ASN.1;
 *   - malformed parameters are rejected (unknown S-box OID, wrong
 *     IV length, bare OCTET STRING, trailing garbage);
 *   - PBES2 (PKCS5_pbe2_set_iv_ex + PKCS12_pbe_crypt_ex) with
 *     gost89 writes Gost28147-89-Parameters in encryptionScheme and
 *     round-trips.
 *
 * The CMS EnvelopedData round-trip with gost89 content encryption
 * is in test_cms.c (needs the patched libcrypto).
 */

#include <openssl/asn1.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/pkcs12.h>
#include <openssl/provider.h>
#include <openssl/x509.h>
#include <gost/asn1.h>
#include <gost/compat.h>

#include <stdio.h>
#include <string.h>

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
        goto end;                                                          \
    }                                                                      \
} while (0)

static const unsigned char kKey[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
};
static const unsigned char kIv[8] = {
    0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8
};
static const unsigned char kPlaintext[] =
    "gost-provider Gost28147-89-Parameters test message";

/* Checks that |type| is SEQUENCE { iv, paramset } with the given values. */
static int check_params(const ASN1_TYPE *type, const unsigned char *iv,
                        int paramset_nid)
{
    GOST_CIPHER_PARAMS *gcp = NULL;
    const unsigned char *p;
    int ok = 0;

    ASSERT(type != NULL && ASN1_TYPE_get(type) == V_ASN1_SEQUENCE);
    p = ASN1_STRING_get0_data(type->value.sequence);
    gcp = d2i_GOST_CIPHER_PARAMS(NULL, &p,
                                 ASN1_STRING_get_length(type->value.sequence));
    ASSERT(gcp != NULL);
    ASSERT(ASN1_STRING_get_length(gcp->iv) == 8);
    ASSERT(memcmp(ASN1_STRING_get0_data(gcp->iv), iv, 8) == 0);
    ASSERT(OBJ_obj2nid(gcp->enc_param_set) == paramset_nid);
    ok = 1;
end:
    GOST_CIPHER_PARAMS_free(gcp);
    return ok;
}

static int encrypt_with_sbox(const EVP_CIPHER *cipher, const char *sbox,
                             ASN1_TYPE *type, unsigned char *out, int *outlen)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    OSSL_PARAM params[2] = { OSSL_PARAM_END, OSSL_PARAM_END };
    int len, ok = 0;

    ASSERT(ctx != NULL);
    if (sbox != NULL)
        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_CIPHER_PARAM_SBOX,
                                                     (char *)sbox, 0);
    ASSERT(EVP_CipherInit_ex2(ctx, cipher, kKey, kIv, 1, params));
    ASSERT(EVP_CIPHER_param_to_asn1(ctx, type) > 0);
    ASSERT(EVP_CipherUpdate(ctx, out, &len, kPlaintext, sizeof(kPlaintext)));
    *outlen = len;
    ASSERT(EVP_CipherFinal_ex(ctx, out + len, &len));
    *outlen += len;
    ok = 1;
end:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

/* The CMS/PBES2 decrypt order: cipher, then parameters, then key. */
static int decrypt_with_params(const EVP_CIPHER *cipher, ASN1_TYPE *type,
                               const unsigned char *in, int inlen,
                               unsigned char *out, int *outlen)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len, ok = 0;

    ASSERT(ctx != NULL);
    ASSERT(EVP_CipherInit_ex(ctx, cipher, NULL, NULL, NULL, 0));
    ASSERT(EVP_CIPHER_asn1_to_param(ctx, type) > 0);
    ASSERT(EVP_CipherInit_ex(ctx, NULL, NULL, kKey, NULL, 0));
    ASSERT(EVP_CipherUpdate(ctx, out, &len, in, inlen));
    *outlen = len;
    ASSERT(EVP_CipherFinal_ex(ctx, out + len, &len));
    *outlen += len;
    ok = 1;
end:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static int test_param_roundtrip(void)
{
    EVP_CIPHER *cipher = NULL;
    ASN1_TYPE *type_z = ASN1_TYPE_new(), *type_a = ASN1_TYPE_new();
    unsigned char ct[128], pt[128], ct_z[128];
    int ctlen, ptlen, ctlen_z;
    int ok = 0;

    printf("  gost89 param_to_asn1/asn1_to_param: ");
    fflush(stdout);

    cipher = EVP_CIPHER_fetch(NULL, "gost89", NULL);
    ASSERT(cipher != NULL);
    ASSERT(type_z != NULL && type_a != NULL);
    ASSERT(EVP_CIPHER_get_flags(cipher) & EVP_CIPH_FLAG_CUSTOM_ASN1);

    /* default S-box is TC26 Z (id-tc26-gost-28147-param-Z) */
    ASSERT(encrypt_with_sbox(cipher, NULL, type_z, ct_z, &ctlen_z));
    ASSERT(check_params(type_z, kIv, NID_id_tc26_gost_28147_param_Z));

    ASSERT(encrypt_with_sbox(cipher, SN_id_Gost28147_89_CryptoPro_A_ParamSet,
                             type_a, ct, &ctlen));
    ASSERT(check_params(type_a, kIv, NID_id_Gost28147_89_CryptoPro_A_ParamSet));
    /* same key and IV, different S-box: must differ */
    ASSERT(ctlen == ctlen_z && memcmp(ct, ct_z, ctlen) != 0);

    /* S-box and IV both come from the parameters */
    ASSERT(decrypt_with_params(cipher, type_a, ct, ctlen, pt, &ptlen));
    ASSERT(ptlen == (int)sizeof(kPlaintext)
           && memcmp(pt, kPlaintext, ptlen) == 0);

    printf(cGREEN "ok" cNORM "\n");
    ok = 1;
end:
    ASN1_TYPE_free(type_z);
    ASN1_TYPE_free(type_a);
    EVP_CIPHER_free(cipher);
    return ok;
}

/* asn1_to_param must fail for |der| wrapped as ASN1_TYPE */
static int expect_rejected(const EVP_CIPHER *cipher, const char *label,
                           const unsigned char *der, long derlen)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    ASN1_TYPE *type = NULL;
    const unsigned char *p = der;
    int ok = 0;

    ASSERT(ctx != NULL);
    type = d2i_ASN1_TYPE(NULL, &p, derlen);
    ASSERT(type != NULL);
    ASSERT(EVP_CipherInit_ex(ctx, cipher, NULL, NULL, NULL, 0));
    if (EVP_CIPHER_asn1_to_param(ctx, type) > 0) {
        fprintf(stderr, cRED "FAIL: %s accepted" cNORM "\n", label);
        failures++;
        goto end;
    }
    ERR_clear_error();
    ok = 1;
end:
    ASN1_TYPE_free(type);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static int test_param_rejects(void)
{
    /* SEQUENCE { OCTET STRING (8), OID 1.2.643.2.2.31.99 } -- unknown S-box */
    static const unsigned char bad_oid[] = {
        0x30, 0x13, 0x04, 0x08, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8,
        0x06, 0x07, 0x2a, 0x85, 0x03, 0x02, 0x02, 0x1f, 0x63,
    };
    /* SEQUENCE { OCTET STRING (7), OID id-tc26-gost-28147-param-Z } */
    static const unsigned char bad_iv[] = {
        0x30, 0x14, 0x04, 0x07, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
        0x06, 0x09, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x02, 0x05, 0x01, 0x01,
    };
    /* bare IV, the stock (non-GOST) encoding */
    static const unsigned char bare_iv[] = {
        0x04, 0x08, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8,
    };
    /* valid SEQUENCE with an extra NULL inside it */
    static const unsigned char trailing[] = {
        0x30, 0x17, 0x04, 0x08, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8,
        0x06, 0x09, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x02, 0x05, 0x01, 0x01,
        0x05, 0x00,
    };
    EVP_CIPHER *cipher = NULL;
    int ok = 0;

    printf("  gost89 malformed parameters rejected: ");
    fflush(stdout);

    cipher = EVP_CIPHER_fetch(NULL, "gost89", NULL);
    ASSERT(cipher != NULL);
    ASSERT(expect_rejected(cipher, "unknown S-box OID", bad_oid, sizeof(bad_oid)));
    ASSERT(expect_rejected(cipher, "7-byte IV", bad_iv, sizeof(bad_iv)));
    ASSERT(expect_rejected(cipher, "bare OCTET STRING", bare_iv, sizeof(bare_iv)));
    ASSERT(expect_rejected(cipher, "trailing data", trailing, sizeof(trailing)));

    printf(cGREEN "ok" cNORM "\n");
    ok = 1;
end:
    EVP_CIPHER_free(cipher);
    return ok;
}

static int test_pbes2(void)
{
    static const unsigned char salt[16] = {
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    };
    static const char pass[] = "Пароль для PBES2";
    EVP_CIPHER *cipher = NULL;
    X509_ALGOR *algor = NULL;
    PBE2PARAM *pbe2 = NULL;
    const unsigned char *p;
    unsigned char *ct = NULL, *pt = NULL;
    int ctlen = 0, ptlen = 0;
    int ok = 0;

    printf("  gost89 in PBES2 encryptionScheme: ");
    fflush(stdout);

    cipher = EVP_CIPHER_fetch(NULL, "gost89", NULL);
    ASSERT(cipher != NULL);
    algor = PKCS5_pbe2_set_iv_ex(cipher, 2048, (unsigned char *)salt, sizeof(salt),
                                 (unsigned char *)kIv,
                                 NID_id_tc26_hmac_gost_3411_2012_512, NULL);
    ASSERT(algor != NULL);
    ASSERT(OBJ_obj2nid(algor->algorithm) == NID_pbes2);

    p = ASN1_STRING_get0_data(algor->parameter->value.sequence);
    pbe2 = d2i_PBE2PARAM(NULL, &p,
                         ASN1_STRING_get_length(algor->parameter->value.sequence));
    ASSERT(pbe2 != NULL);
    ASSERT(OBJ_obj2nid(pbe2->encryption->algorithm) == NID_id_Gost28147_89);
    ASSERT(check_params(pbe2->encryption->parameter, kIv,
                        NID_id_tc26_gost_28147_param_Z));

    ASSERT(PKCS12_pbe_crypt_ex(algor, pass, (int)strlen(pass),
                               kPlaintext, (int)sizeof(kPlaintext),
                               &ct, &ctlen, 1, NULL, NULL) != NULL);
    ASSERT(PKCS12_pbe_crypt_ex(algor, pass, (int)strlen(pass),
                               ct, ctlen, &pt, &ptlen, 0, NULL, NULL) != NULL);
    ASSERT(ptlen == (int)sizeof(kPlaintext)
           && memcmp(pt, kPlaintext, ptlen) == 0);

    printf(cGREEN "ok" cNORM "\n");
    ok = 1;
end:
    OPENSSL_free(ct);
    OPENSSL_free(pt);
    PBE2PARAM_free(pbe2);
    X509_ALGOR_free(algor);
    EVP_CIPHER_free(cipher);
    return ok;
}

int main(void)
{
    OSSL_PROVIDER *gost;

    gost = OSSL_PROVIDER_load(NULL, "gost");
    if (gost == NULL) {
        fprintf(stderr, "Could not load the gost provider\n");
        return 1;
    }

    printf("Gost28147-89-Parameters (RFC 4357 section 10.1):\n");
    test_param_roundtrip();
    test_param_rejects();
    test_pbes2();

    OSSL_PROVIDER_unload(gost);

    if (failures) {
        printf(cRED "%d failure(s)" cNORM "\n", failures);
        return 1;
    }
    printf(cGREEN "All tests passed!" cNORM "\n");
    return 0;
}

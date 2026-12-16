/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * EVP/"-with-provider" test: a GOST private key written as an encrypted
 * PKCS#8 (PEM "ENCRYPTED PRIVATE KEY", PBES2) and read back -- what
 * `openssl pkey -<cipher> -passout ...` does.
 *
 * The provider's encoder fetches the cipher the application chose in
 * the provider's library context. That context must see the
 * application's providers (OSSL_LIB_CTX_new_child, source/provider.c):
 * with a context of its own the GOST ciphers were not found at all and
 * only ciphers of an automatically loaded "default" worked.
 *
 * Checked for GOST R 34.10-2012 256 and 512 bit keys:
 *   - GOST ciphers with an OID (CTR-ACPKM, CTR-ACPKM-OMAC, GOST 28147-89)
 *     and aes-256-cbc from "default": written, the PBES2 cipher OID and
 *     PRF are as expected (HMAC-Streebog-512 for the GOST ciphers, asked
 *     through OSSL_CIPHER_PARAM_PBE_PRF), read back equal to the key;
 *     a wrong pass phrase is refused;
 *   - kuznyechik-cbc / magma-cbc have no OID and cannot appear in PBES2:
 *     refused;
 *   - the cipher properties reach the fetch: "provider=gost" works,
 *     "provider=default" finds no GOST cipher.
 */

#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/encoder.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/obj_mac.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#define T(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        fprintf(stderr, "Fatal error at %s:%d: %s\n", __FILE__, __LINE__, #e); \
        exit(1); \
    }

#define cRED    "\033[1;31m"
#define cGREEN  "\033[1;32m"
#define cNORM   "\033[m"

#define PASS "test pass phrase"

static const struct {
    const char *alg;
    const char *paramset;
} keys[] = {
    { "gost2012_256", "A" },
    { "gost2012_512", "A" },
};

static const struct {
    const char *cipher;
    int prf_nid;            /* expected PBKDF2 PRF */
} ciphers[] = {
    { "kuznyechik-ctr-acpkm", NID_id_tc26_hmac_gost_3411_2012_512 },
    { "magma-ctr-acpkm", NID_id_tc26_hmac_gost_3411_2012_512 },
    { "kuznyechik-ctr-acpkm-omac", NID_id_tc26_hmac_gost_3411_2012_512 },
    { "magma-ctr-acpkm-omac", NID_id_tc26_hmac_gost_3411_2012_512 },
    { "gost89", NID_id_tc26_hmac_gost_3411_2012_512 },
    { "aes-256-cbc", NID_hmacWithSHA256 },
};

/* No OID: not usable in PBES2 */
static const char *const no_oid_ciphers[] = { "kuznyechik-cbc", "magma-cbc" };

static EVP_PKEY *keygen(const char *alg, const char *paramset)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    EVP_PKEY *pkey = NULL;

    T(ctx != NULL);
    T(EVP_PKEY_keygen_init(ctx) == 1);
    T(EVP_PKEY_CTX_ctrl_str(ctx, "paramset", paramset) > 0);
    T(EVP_PKEY_keygen(ctx, &pkey) == 1);
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

/* Encrypted PEM of pkey in a memory BIO, or NULL if the encoder fails */
static BIO *encode(EVP_PKEY *pkey, const char *cipher, const char *props)
{
    OSSL_ENCODER_CTX *ectx;
    BIO *out = BIO_new(BIO_s_mem());
    int ok;

    T(out != NULL);
    ectx = OSSL_ENCODER_CTX_new_for_pkey(pkey, EVP_PKEY_KEYPAIR, "PEM",
                                         "PrivateKeyInfo", NULL);
    T(ectx != NULL);
    T(OSSL_ENCODER_CTX_get_num_encoders(ectx) > 0);
    T(OSSL_ENCODER_CTX_set_passphrase(ectx, (const unsigned char *)PASS,
                                      strlen(PASS)) == 1);
    ok = OSSL_ENCODER_CTX_set_cipher(ectx, cipher, props) == 1
         && OSSL_ENCODER_to_bio(ectx, out) == 1;
    OSSL_ENCODER_CTX_free(ectx);
    if (!ok) {
        BIO_free(out);
        return NULL;
    }
    return out;
}

/* A read-only BIO over what the encoder wrote (reading does not consume it) */
static BIO *reader(BIO *out)
{
    char *data;
    long len = BIO_get_mem_data(out, &data);
    BIO *in;

    T(len > 0);
    T(in = BIO_new_mem_buf(data, (int)len));
    return in;
}

/* PBES2 parameters of the written key: cipher OID and PBKDF2 PRF */
static void check_pbes2(BIO *out, const char *cipher, int prf_nid)
{
    BIO *pem = reader(out);
    X509_SIG *p8 = PEM_read_bio_PKCS8(pem, NULL, NULL, NULL);
    const X509_ALGOR *alg = NULL;
    const ASN1_OBJECT *aobj = NULL;
    const void *pval = NULL;
    int ptype = 0, nid;
    PBE2PARAM *pbe2;
    PBKDF2PARAM *kdf;
    EVP_CIPHER *c;

    T(p8 != NULL);
    X509_SIG_get0(p8, &alg, NULL);
    X509_ALGOR_get0(&aobj, &ptype, &pval, alg);
    T(OBJ_obj2nid(aobj) == NID_pbes2);
    T(ptype == V_ASN1_SEQUENCE);
    pbe2 = ASN1_TYPE_unpack_sequence(ASN1_ITEM_rptr(PBE2PARAM),
                                     alg->parameter);
    T(pbe2 != NULL);

    T(c = EVP_CIPHER_fetch(NULL, cipher, NULL));
    T(OBJ_obj2nid(pbe2->encryption->algorithm) == EVP_CIPHER_get_type(c));
    EVP_CIPHER_free(c);

    T(OBJ_obj2nid(pbe2->keyfunc->algorithm) == NID_id_pbkdf2);
    kdf = ASN1_TYPE_unpack_sequence(ASN1_ITEM_rptr(PBKDF2PARAM),
                                    pbe2->keyfunc->parameter);
    T(kdf != NULL);
    nid = kdf->prf != NULL ? OBJ_obj2nid(kdf->prf->algorithm)
                           : NID_hmacWithSHA1;
    if (nid != prf_nid) {
        fprintf(stderr, "PRF %s, expected %s\n", OBJ_nid2sn(nid),
                OBJ_nid2sn(prf_nid));
        T(nid == prf_nid);
    }

    PBKDF2PARAM_free(kdf);
    PBE2PARAM_free(pbe2);
    X509_SIG_free(p8);
    BIO_free(pem);
}

static EVP_PKEY *decode(BIO *out, const char *pass)
{
    BIO *pem = reader(out);
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(pem, NULL, NULL, (void *)pass);

    BIO_free(pem);
    return pkey;
}

static int test_cipher(EVP_PKEY *key, const char *cipher, int prf_nid)
{
    BIO *pem;
    EVP_PKEY *back;
    char *data;
    long len;
    int ok;

    printf("  %-26s ", cipher);
    T(pem = encode(key, cipher, NULL));
    len = BIO_get_mem_data(pem, &data);
    T(len > 0);
    T(strstr(data, "-----BEGIN ENCRYPTED PRIVATE KEY-----") == data);

    check_pbes2(pem, cipher, prf_nid);

    T(back = decode(pem, PASS));
    ok = EVP_PKEY_eq(key, back) == 1;
    EVP_PKEY_free(back);

    back = decode(pem, "wrong " PASS);
    ok = ok && back == NULL;
    ERR_clear_error();
    EVP_PKEY_free(back);
    BIO_free(pem);

    printf("%s\n", ok ? cGREEN "ok" cNORM : cRED "FAIL" cNORM);
    return ok;
}

static int test_refused(EVP_PKEY *key, const char *cipher, const char *props,
                        const char *why)
{
    BIO *pem = encode(key, cipher, props);
    int ok = pem == NULL;

    ERR_clear_error();
    BIO_free(pem);
    printf("  %-26s %s %s\n", cipher, why,
           ok ? cGREEN "refused, ok" cNORM : cRED "accepted, FAIL" cNORM);
    return ok;
}

static int test_props(EVP_PKEY *key)
{
    BIO *pem = encode(key, "kuznyechik-ctr-acpkm", "provider=gost");
    int ok = pem != NULL;

    if (ok)
        check_pbes2(pem, "kuznyechik-ctr-acpkm",
                    NID_id_tc26_hmac_gost_3411_2012_512);
    BIO_free(pem);
    printf("  %-26s provider=gost %s\n", "kuznyechik-ctr-acpkm",
           ok ? cGREEN "ok" cNORM : cRED "FAIL" cNORM);

    return test_refused(key, "kuznyechik-ctr-acpkm", "provider=default",
                        "provider=default") && ok;
}

int main(void)
{
    int ok = 1;
    size_t i, j;

    for (i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        EVP_PKEY *key = keygen(keys[i].alg, keys[i].paramset);

        printf("%s, paramset %s:\n", keys[i].alg, keys[i].paramset);
        for (j = 0; j < sizeof(ciphers) / sizeof(ciphers[0]); j++)
            ok &= test_cipher(key, ciphers[j].cipher, ciphers[j].prf_nid);
        for (j = 0; j < sizeof(no_oid_ciphers) / sizeof(no_oid_ciphers[0]); j++)
            ok &= test_refused(key, no_oid_ciphers[j], NULL, "no OID");
        ok &= test_props(key);
        EVP_PKEY_free(key);
    }

    if (!ok) {
        fprintf(stderr, cRED "PEM encryption test failed" cNORM "\n");
        return 1;
    }
    printf(cGREEN "PEM encryption test passed" cNORM "\n");
    return 0;
}

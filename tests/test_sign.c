/*
 * Copyright (C) 2019 vt@altlinux.org. All Rights Reserved.
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on test_sign.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * EVP/"-with-provider" test: GOST R 34.10-2001/2012 sign/verify,
 * keygen and key (de)serialization, through the public EVP_PKEY
 * API against the real "gost" provider -- the same code path any
 * application uses.
 *
 * Ported from gost-engine's test_sign.c. That version used ENGINE-
 * era APIs not applicable to a pure OpenSSL 3.x provider:
 *   - EVP_PKEY_CTX_ctrl(ctx, type, -1, EVP_PKEY_CTRL_GOST_PARAMSET,
 *     nid, NULL) -> replaced with EVP_PKEY_CTX_ctrl_str(ctx,
 *     "paramset", name), which gost-provider's keymgmt actually
 *     implements (keymgmt/keymgmt.c: keymgmt_gen_set_params() accepts
 *     the "paramset" OSSL_PARAM string), so the *_str form works
 *     for both string- and nid-driven keygen paths -- there's no
 *     nid-taking generic ctrl any more.
 *   - EVP_PKEY_get0() to a raw EC_KEY* + EC_KEY_get0_group() to read
 *     the curve name -> replaced with EVP_PKEY_get_group_name(),
 *     the provider-agnostic OpenSSL 3.0 accessor (routes to
 *     OSSL_PKEY_PARAM_GROUP_NAME, which keymgmt_get_params() in
 *     keymgmt/keymgmt.c does implement).
 *   - EVP_PKEY_get_raw_public_key()/get_raw_private_key() -> DROPPED.
 *     These require the keymgmt to export "pub"/"priv" OSSL_PARAMs,
 *     and keymgmt/keymgmt.c explicitly does NOT implement
 *     OSSL_FUNC_KEYMGMT_EXPORT (see the comment there: "import and
 *     export functions are not implemented, as they are not
 *     required for the basic functionality of the provider"), so
 *     these calls cannot succeed against gost-provider -- this is a
 *     real, intentional provider limitation, not a test bug.
 *   get1_encoded_public_key()/set1_encoded_public_key() ARE kept:
 *     they map to OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, which
 *     keymgmt/keymgmt.c *does* implement (via ec/key.c's
 *     gost_get_raw_pub_key()/gost_set_raw_pub_key()).
 *
 * Reference: GOST R 34.10-2001 signature -- RFC 4357 ("Additional
 * Cryptographic Algorithms for Use with GOST 28147-89, GOST R
 * 34.10-94, GOST R 34.10-2001, and GOST R 34.11-94 Algorithms") and
 * RFC 4491 ("Using the GOST R 34.10-94, GOST R 34.10-2001, and GOST
 * R 34.11-94 Algorithms with the Internet X.509 PKI"). GOST R
 * 34.10-2012 signature -- RFC 7091 ("GOST R 34.10-2012: Digital
 * Signature Algorithm").
 */

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/asn1.h>
#include <openssl/obj_mac.h>
#include <openssl/bn.h>
#include <openssl/store.h>
#include <openssl/pem.h>
#include <string.h>
#include <stdlib.h>

#define T(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        fprintf(stderr, "Fatal error at %s:%d: %s\n", __FILE__, __LINE__, #e); \
        exit(1); \
    }
#define TE(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        fprintf(stderr, "Error at %s:%d %s\n", __FILE__, __LINE__, #e); \
        return -1; \
    }

#define cRED	"\033[1;31m"
#define cDRED	"\033[0;31m"
#define cGREEN	"\033[1;32m"
#define cDGREEN	"\033[0;32m"
#define cBLUE	"\033[1;34m"
#define cCYAN	"\033[1;36m"
#define cNORM	"\033[m"

struct test_sign {
    const char *name;
    int nid;
    size_t bits;
    const char *paramset;
};

#define D(x,y,z) { .name = #x, .nid = x, .bits = y, .paramset = z }
static struct test_sign test_signs[] = {
    D(NID_id_GostR3410_2001_CryptoPro_A_ParamSet, 256, "A"),
    D(NID_id_GostR3410_2001_CryptoPro_B_ParamSet, 256, "B"),
    D(NID_id_GostR3410_2001_CryptoPro_C_ParamSet, 256, "C"),
    D(NID_id_tc26_gost_3410_2012_256_paramSetA, 256, "TCA"),
    D(NID_id_tc26_gost_3410_2012_256_paramSetB, 256, "TCB"),
    D(NID_id_tc26_gost_3410_2012_256_paramSetC, 256, "TCC"),
    D(NID_id_tc26_gost_3410_2012_256_paramSetD, 256, "TCD"),
    D(NID_id_tc26_gost_3410_2012_512_paramSetA,   512, "A"),
    D(NID_id_tc26_gost_3410_2012_512_paramSetB,   512, "B"),
    D(NID_id_tc26_gost_3410_2012_512_paramSetC,   512, "C"),
    { NULL, 0, 0, NULL }
};
#undef D

static void print_test_tf(int err, int val, const char *t, const char *f)
{
    if (err == 1)
	printf(cGREEN "%s" cNORM "\n", t);
    else
	printf(cRED "%s [%d]" cNORM "\n", f, val);
}

static void print_test_result(int err)
{
    if (err == 1)
	printf(cGREEN "success" cNORM "\n");
    else if (err == 0)
	printf(cRED "failure" cNORM "\n");
    else
	ERR_print_errors_fp(stderr);
}

static int test_sign(struct test_sign *t)
{
    int ret = 0, err;
    size_t len = t->bits / 8;

    printf(cBLUE "Test %s:" cNORM "\n", t->name);

    const char *algname = NULL;
    switch (t->bits) {
    case 256:
	algname = "gost2012_256";
	break;
    case 512:
	algname = "gost2012_512";
	break;
    default:
	return -1;
    }

    /* Keygen, driven by the string "paramset" ctrl (works for any
     * paramset name the algorithm supports, including the tc26 2012
     * sets which don't have a single-letter CryptoPro alias). */
    EVP_PKEY_CTX *ctx;
    T(ctx = EVP_PKEY_CTX_new_from_name(NULL, algname, NULL));
    T(EVP_PKEY_keygen_init(ctx));
    T(EVP_PKEY_CTX_ctrl_str(ctx, "paramset", t->paramset));
    EVP_PKEY *priv_key = NULL;
    err = EVP_PKEY_keygen(ctx, &priv_key);
    printf("\tEVP_PKEY_keygen:\t");
    print_test_result(err);
    EVP_PKEY_CTX_free(ctx);
    if (err != 1)
	return -1;

    /* Convert to PEM and back. */
    BIO *bp;
    EVP_PKEY *pkey;
    T(bp = BIO_new(BIO_s_mem()));
    T(PEM_write_bio_PrivateKey(bp, priv_key, NULL, NULL, 0, NULL, NULL));
    pkey = NULL;
    T(PEM_read_bio_PrivateKey(bp, &pkey, NULL, NULL));
    printf("\tPEM_read_bio_PrivateKey:");
    err = EVP_PKEY_eq(priv_key, pkey);
    print_test_result(err);
    ret |= err != 1;
    EVP_PKEY_free(pkey);

    /* Convert to DER and back, using _PrivateKey_bio API. */
    T(BIO_reset(bp));
    T(i2d_PrivateKey_bio(bp, priv_key));
    pkey = NULL;
    T(d2i_PrivateKey_bio(bp, &pkey));
    printf("\td2i_PrivateKey_bio:\t");
    err = EVP_PKEY_eq(priv_key, pkey);
    print_test_result(err);
    ret |= err != 1;
    EVP_PKEY_free(pkey);
    BIO_free(bp);

    /* Create another key using the string interface (algo by name,
     * then keygen with the same "paramset" ctrl). */
    EVP_PKEY_CTX *ctx1;
    T(ctx1 = EVP_PKEY_CTX_new_from_name(NULL, algname, NULL));
    T(EVP_PKEY_keygen_init(ctx1));
    T(EVP_PKEY_CTX_ctrl_str(ctx1, "paramset", t->paramset));
    EVP_PKEY *key2 = NULL;
    err = EVP_PKEY_keygen(ctx1, &key2);
    printf("\tEVP_PKEY_*_str:\t\t");
    print_test_result(err);
    ret |= err != 1;
    EVP_PKEY_CTX_free(ctx1);

    /* Check key type name matches expected algorithm. */
    err = EVP_PKEY_is_a(key2, algname);
    printf("\tEVP_PKEY_is_a (%s):\t", algname);
    print_test_tf(err, err, "match", "mismatch");
    ret |= !err;

    /* Check curve/group name matches expected paramset. */
    char curve_name[80];
    size_t curve_name_len = 0;
    err = EVP_PKEY_get_group_name(key2, curve_name, sizeof(curve_name),
                                  &curve_name_len);
    err = err && OBJ_sn2nid(curve_name) == t->nid;
    printf("\tcurve_name (%d):\t", t->nid);
    print_test_tf(err, err, "match", "mismatch");
    ret |= !err;

    /* Compare both keys.
     * Parameters should match, public keys should mismatch.
    */
    err = EVP_PKEY_parameters_eq(priv_key, key2);
    printf("\tEVP_PKEY_parameters_eq:");
    print_test_tf(err, err, "success", "failure");
    ret |= err != 1;

    err = EVP_PKEY_eq(priv_key, key2);
    err = (err < 0) ? err : !err;
    printf("\tEVP_PKEY_eq:\t\t");
    print_test_tf(err, err, "differ (good)", "equal (error)");
    ret |= err != 1;

    /*
     * Extract public key in encoded (X||Y little-endian) format and
     * re-import it into a fresh key that shares priv_key's domain
     * parameters. Round-trips OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, the
     * one keymgmt get/set param gost-provider actually implements for
     * raw key material (see ec/key.c).
     */
    unsigned char *pub = NULL;
    size_t publen = EVP_PKEY_get1_encoded_public_key(priv_key, &pub);
    err = publen > 0 && pub != NULL;
    printf("\tEVP_PKEY_get1_encoded_public_key:\t");
    print_test_tf(err, err, "success", "failure");
    ret |= err != 1;

    EVP_PKEY *copy_key = EVP_PKEY_new();
    T(copy_key);
    T(EVP_PKEY_copy_parameters(copy_key, priv_key));
    err = pub != NULL && EVP_PKEY_set1_encoded_public_key(copy_key, pub, publen);
    printf("\tEVP_PKEY_set1_encoded_public_key:\t");
    print_test_tf(err, err, "success", "failure");
    ret |= err != 1;
    EVP_PKEY_free(copy_key);
    OPENSSL_free(pub);

    /* Note: EVP_PKEY_get_raw_public_key()/get_raw_private_key() are
     * intentionally not exercised here -- they require the keymgmt to
     * implement OSSL_FUNC_KEYMGMT_EXPORT, which keymgmt/keymgmt.c
     * explicitly does not (see comment there); calling them against a
     * gost-provider key always fails, which is a provider limitation,
     * not something this test can validate around. */

    /*
     * Prepare for sign testing.
     */
    size_t siglen = EVP_PKEY_size(priv_key);
    unsigned char *sig;
    T(sig = OPENSSL_malloc(siglen));
    unsigned char *hash;
    T(hash = OPENSSL_zalloc(len));
    EVP_PKEY_CTX *sctx;
    T(sctx = EVP_PKEY_CTX_new(priv_key, NULL));

    /* Sign. */
    T(EVP_PKEY_sign_init(sctx));
    err = EVP_PKEY_sign(sctx, sig, &siglen, hash, len);
    printf("\tEVP_PKEY_sign:\t\t");
    print_test_result(err);
    ret |= err != 1;

    /* Non-determinism test.
     * Check that different signatures for the same data
     * are not equal. */
    size_t sig2len = EVP_PKEY_size(priv_key);
    unsigned char *sig2;
    T(sig2 = OPENSSL_malloc(sig2len));
    TE(EVP_PKEY_sign(sctx, sig2, &sig2len, hash, len) == 1);
    printf("\tNon-determinism:\t");
    err = (siglen != sig2len) || !!memcmp(sig, sig2, siglen);
    print_test_result(err);
    ret |= err != 1;
    OPENSSL_free(sig2);

    /* Verify.
     * JFF: bump hash[0] before this first verify too. GOST R 34.10
     * signing/verification maps a zero digest e to e=1 (the "if e=0,
     * take e=1" substitution the standard requires). hash was all
     * zero when signed, so its *effective* e was 1 either way; since
     * hash is interpreted little-endian, hash[0]++ makes the raw
     * value exactly 1 too -- same effective e, so this must still
     * verify successfully despite the bytes differing from what was
     * signed. (The second, real tamper below changes hash[0] again,
     * to little-endian value 2, which must NOT verify.) */
    T(EVP_PKEY_verify_init(sctx));
    hash[0]++;
    err = EVP_PKEY_verify(sctx, sig, siglen, hash, len);
    printf("\tEVP_PKEY_verify:\t");
    print_test_result(err);
    ret |= err != 1;

    /* False positive Verify: tamper with the message again, verify
     * must (correctly) reject -- effective e is now 2, not 1. */
    T(EVP_PKEY_verify_init(sctx));
    hash[0]++;
    err = EVP_PKEY_verify(sctx, sig, siglen, hash, len);
    err = (err < 0) ? err : !err;
    printf("\tFalse positive test:\t");
    print_test_result(err);
    ret |= err != 1;

    EVP_PKEY_CTX_free(sctx);

    /*
     * Prehash sign ("hash, then EVP_PKEY_sign", e.g. Node.js createSign)
     * must be interchangeable with EVP_DigestSign/Verify on the message:
     * same hash byte order, same signature format, in both directions.
     */
    static const unsigned char msg[] = "this is test string";
    const char *mdname = t->bits == 512 ? "md_gost12_512" : "md_gost12_256";
    unsigned int dlen = 0;
    EVP_MD *md;
    EVP_MD_CTX *mctx;
    T(md = EVP_MD_fetch(NULL, mdname, NULL));
    T(mctx = EVP_MD_CTX_new());
    T(EVP_Digest(msg, sizeof(msg) - 1, hash, &dlen, md, NULL));
    T(dlen == len);

    T(sctx = EVP_PKEY_CTX_new(priv_key, NULL));
    T(EVP_PKEY_sign_init(sctx));
    err = EVP_PKEY_CTX_set_signature_md(sctx, md);
    printf("\tEVP_PKEY_CTX_set_signature_md:\t");
    print_test_result(err);
    ret |= err != 1;
    siglen = EVP_PKEY_size(priv_key);
    T(EVP_PKEY_sign(sctx, sig, &siglen, hash, len));
    EVP_PKEY_CTX_free(sctx);
    T(EVP_DigestVerifyInit_ex(mctx, NULL, mdname, NULL, NULL, priv_key, NULL));
    err = EVP_DigestVerify(mctx, sig, siglen, msg, sizeof(msg) - 1);
    printf("\tprehash sign -> DigestVerify:\t");
    print_test_result(err);
    ret |= err != 1;

    T(EVP_MD_CTX_reset(mctx));
    siglen = EVP_PKEY_size(priv_key);
    T(EVP_DigestSignInit_ex(mctx, NULL, mdname, NULL, NULL, priv_key, NULL));
    T(EVP_DigestSign(mctx, sig, &siglen, msg, sizeof(msg) - 1));
    T(sctx = EVP_PKEY_CTX_new(priv_key, NULL));
    T(EVP_PKEY_verify_init(sctx));
    err = EVP_PKEY_verify(sctx, sig, siglen, hash, len);
    printf("\tDigestSign -> prehash verify:\t");
    print_test_result(err);
    ret |= err != 1;
    EVP_PKEY_CTX_free(sctx);
    EVP_MD_CTX_free(mctx);
    EVP_MD_free(md);

    OPENSSL_free(sig);
    OPENSSL_free(hash);
    EVP_PKEY_free(priv_key);
    EVP_PKEY_free(key2);

    return ret;
}

int main(void)
{
    int ret = 0;

    struct test_sign *sp;
    for (sp = test_signs; sp->name; sp++)
	ret |= test_sign(sp);

    if (ret)
	printf(cDRED "= Some tests FAILED!" cNORM "\n");
    else
	printf(cDGREEN "= All tests passed!" cNORM "\n");
    return ret;
}

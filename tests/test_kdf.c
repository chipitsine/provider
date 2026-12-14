/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * EVP/"-with-provider" test: OSSL_OP_KDF (source/kdfs/kdf.c)
 * through the public EVP_KDF API against the real "gost" provider.
 * The KDF_TREE algorithm itself is already checked by a KAT in
 * tests/test_keyexpimp.c (direct gost_kdftree2012_256() call); this
 * test covers the provider wrapper around it: algorithm names,
 * key/label/seed/representation parameters (via set_params and via
 * derive()), the default label, dupctx (before and after the
 * internal HMAC context exists), reset, and rejection of invalid
 * input.
 *
 * Vector: KDF_TREE_GOSTR3411_2012_256, R 50.1.113-2016 Appendix A,
 * L = 512, R = 1 (the same one as in tests/test_keyexpimp.c).
 */

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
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
#define cDRED   "\033[0;31m"
#define cDGREEN "\033[0;32m"
#define cBLUE   "\033[1;34m"
#define cNORM   "\033[m"

/* Provider-specific parameter name, see source/kdfs/kdf.c */
#define KDF_PARAM_REPR "representation"

static const unsigned char kat_key[32] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
    0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
};
static const unsigned char kat_label[] = { 0x26, 0xBD, 0xB8, 0x78 };
static const unsigned char kat_seed[] = {
    0xAF, 0x21, 0x43, 0x41, 0x45, 0x65, 0x63, 0x78
};
/* K1 || K2 */
static const unsigned char kat_out[64] = {
    0x22, 0xB6, 0x83, 0x78, 0x45, 0xC6, 0xBE, 0xF6,
    0x5E, 0xA7, 0x16, 0x72, 0xB2, 0x65, 0x83, 0x10,
    0x86, 0xD3, 0xC7, 0x6A, 0xEB, 0xE6, 0xDA, 0xE9,
    0x1C, 0xAD, 0x51, 0xD8, 0x3F, 0x79, 0xD1, 0x6B,
    0x07, 0x4C, 0x93, 0x30, 0x59, 0x9D, 0x7F, 0x8D,
    0x71, 0x2F, 0xCA, 0x54, 0x39, 0x2F, 0x4D, 0xDD,
    0xE9, 0x37, 0x51, 0x20, 0x6B, 0x35, 0x84, 0xC8,
    0xF4, 0x3F, 0x9E, 0x6D, 0xC5, 0x15, 0x31, 0xF9
};

static int check(const char *what, int ok)
{
    printf("  %-58s %s\n", what,
           ok ? cGREEN "ok" cNORM : cRED "FAILED" cNORM);
    return ok ? 0 : 1;
}

static EVP_KDF_CTX *new_ctx(const char *name)
{
    EVP_KDF *kdf;
    EVP_KDF_CTX *ctx;

    T(kdf = EVP_KDF_fetch(NULL, name, "provider=gost"));
    T(ctx = EVP_KDF_CTX_new(kdf));
    EVP_KDF_free(kdf);
    return ctx;
}

/* key/label/seed as OSSL_PARAMs; label == NULL -> not passed at all */
static void kat_params(OSSL_PARAM p[4], const unsigned char *label,
                       size_t label_len)
{
    size_t i = 0;

    p[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                                               (void *)kat_key,
                                               sizeof(kat_key));
    if (label != NULL)
        p[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_LABEL,
                                                   (void *)label, label_len);
    p[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SEED,
                                               (void *)kat_seed,
                                               sizeof(kat_seed));
    p[i] = OSSL_PARAM_construct_end();
}

/* All three registered names resolve to the provider's KDF */
static int test_names(void)
{
    static const char *names[] = {
        "GOST-KDF", "KDF-GOSTR3411-2012-256", "kdf-tree-gostr3411-2012-256"
    };
    size_t i;
    int ret = 0;

    printf(cBLUE "Algorithm names" cNORM "\n");
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        EVP_KDF *kdf = EVP_KDF_fetch(NULL, names[i], "provider=gost");
        char what[80];

        snprintf(what, sizeof(what), "fetch \"%s\"", names[i]);
        ret |= check(what, kdf != NULL);
        EVP_KDF_free(kdf);
    }
    return ret;
}

/* KAT, with the parameters set via EVP_KDF_CTX_set_params() and via
 * EVP_KDF_derive() itself */
static int test_kat(void)
{
    EVP_KDF_CTX *ctx;
    OSSL_PARAM p[4];
    unsigned char out[64];
    int ret = 0;

    printf(cBLUE "KAT (R 50.1.113-2016 Appendix A, L=512, R=1)" cNORM "\n");

    ctx = new_ctx("KDF-GOSTR3411-2012-256");
    kat_params(p, kat_label, sizeof(kat_label));
    T(EVP_KDF_CTX_set_params(ctx, p) == 1);
    memset(out, 0, sizeof(out));
    ret |= check("params via EVP_KDF_CTX_set_params()",
                 EVP_KDF_derive(ctx, out, sizeof(out), NULL) == 1
                 && memcmp(out, kat_out, sizeof(kat_out)) == 0);

    /* Second derive on the same ctx (HMAC ctx now cached) */
    memset(out, 0, sizeof(out));
    ret |= check("second derive on the same context",
                 EVP_KDF_derive(ctx, out, sizeof(out), NULL) == 1
                 && memcmp(out, kat_out, sizeof(kat_out)) == 0);
    EVP_KDF_CTX_free(ctx);

    ctx = new_ctx("GOST-KDF");
    memset(out, 0, sizeof(out));
    ret |= check("params via EVP_KDF_derive()",
                 EVP_KDF_derive(ctx, out, sizeof(out), p) == 1
                 && memcmp(out, kat_out, sizeof(kat_out)) == 0);
    EVP_KDF_CTX_free(ctx);
    return ret;
}

/* No label (or an empty one) means the default label "kdf tree" */
static int test_default_label(void)
{
    static const unsigned char kdf_tree[] = "kdf tree";
    EVP_KDF_CTX *ctx;
    OSSL_PARAM p[4];
    unsigned char ref[64], out[64];
    int ret = 0;

    printf(cBLUE "Default label" cNORM "\n");

    ctx = new_ctx("GOST-KDF");
    kat_params(p, kdf_tree, sizeof(kdf_tree) - 1);
    T(EVP_KDF_derive(ctx, ref, sizeof(ref), p) == 1);
    EVP_KDF_CTX_free(ctx);

    ctx = new_ctx("GOST-KDF");
    kat_params(p, NULL, 0);
    ret |= check("no label == label \"kdf tree\"",
                 EVP_KDF_derive(ctx, out, sizeof(out), p) == 1
                 && memcmp(out, ref, sizeof(ref)) == 0);
    EVP_KDF_CTX_free(ctx);

    ctx = new_ctx("GOST-KDF");
    kat_params(p, (const unsigned char *)"", 0);
    ret |= check("empty label == label \"kdf tree\"",
                 EVP_KDF_derive(ctx, out, sizeof(out), p) == 1
                 && memcmp(out, ref, sizeof(ref)) == 0);
    EVP_KDF_CTX_free(ctx);

    ret |= check("default label differs from the KAT label",
                 memcmp(ref, kat_out, sizeof(kat_out)) != 0);
    return ret;
}

/* dupctx both before the first derive (no HMAC ctx yet) and after it
 * (HMAC ctx duplicated too); the copies must be independent */
static int test_dup(void)
{
    EVP_KDF_CTX *ctx, *dup1, *dup2;
    OSSL_PARAM p[4];
    unsigned char out[64];
    int ret = 0;

    printf(cBLUE "Duplicate context" cNORM "\n");

    ctx = new_ctx("GOST-KDF");
    kat_params(p, kat_label, sizeof(kat_label));
    T(EVP_KDF_CTX_set_params(ctx, p) == 1);

    T(dup1 = EVP_KDF_CTX_dup(ctx));
    memset(out, 0, sizeof(out));
    ret |= check("dup before first derive",
                 EVP_KDF_derive(dup1, out, sizeof(out), NULL) == 1
                 && memcmp(out, kat_out, sizeof(kat_out)) == 0);

    T(EVP_KDF_derive(ctx, out, sizeof(out), NULL) == 1);
    T(dup2 = EVP_KDF_CTX_dup(ctx));
    memset(out, 0, sizeof(out));
    ret |= check("dup after derive (HMAC context copied)",
                 EVP_KDF_derive(dup2, out, sizeof(out), NULL) == 1
                 && memcmp(out, kat_out, sizeof(kat_out)) == 0);

    /* Freeing the original must not affect the copy */
    EVP_KDF_CTX_free(ctx);
    memset(out, 0, sizeof(out));
    ret |= check("copy still works after the original is freed",
                 EVP_KDF_derive(dup2, out, sizeof(out), NULL) == 1
                 && memcmp(out, kat_out, sizeof(kat_out)) == 0);

    EVP_KDF_CTX_free(dup1);
    EVP_KDF_CTX_free(dup2);
    return ret;
}

/* "representation" (length of the counter, 1..4 bytes): get/set,
 * effect on the output, range check, and reset back to 1 */
static int test_representation(void)
{
    EVP_KDF_CTX *ctx;
    OSSL_PARAM p[4], r[2];
    unsigned char out[64];
    size_t repr = 0;
    int ret = 0;

    printf(cBLUE "Parameter \"" KDF_PARAM_REPR "\"" cNORM "\n");

    ctx = new_ctx("GOST-KDF");
    r[0] = OSSL_PARAM_construct_size_t(KDF_PARAM_REPR, &repr);
    r[1] = OSSL_PARAM_construct_end();
    ret |= check("default is 1",
                 EVP_KDF_CTX_get_params(ctx, r) == 1 && repr == 1);

    repr = 2;
    T(EVP_KDF_CTX_set_params(ctx, r) == 1);
    repr = 0;
    ret |= check("set 2, get 2",
                 EVP_KDF_CTX_get_params(ctx, r) == 1 && repr == 2);

    kat_params(p, kat_label, sizeof(kat_label));
    ret |= check("R=2 gives a different output than the R=1 KAT",
                 EVP_KDF_derive(ctx, out, sizeof(out), p) == 1
                 && memcmp(out, kat_out, sizeof(kat_out)) != 0);

    repr = 0;
    ret |= check("0 rejected", EVP_KDF_CTX_set_params(ctx, r) != 1);
    repr = 5;
    ret |= check("5 rejected", EVP_KDF_CTX_set_params(ctx, r) != 1);

    EVP_KDF_CTX_reset(ctx);
    repr = 0;
    ret |= check("reset restores 1",
                 EVP_KDF_CTX_get_params(ctx, r) == 1 && repr == 1);
    EVP_KDF_CTX_free(ctx);
    return ret;
}

/* reset() drops key/label/seed */
static int test_reset(void)
{
    EVP_KDF_CTX *ctx;
    OSSL_PARAM p[4];
    unsigned char out[64];
    int ret = 0;

    printf(cBLUE "Reset" cNORM "\n");

    ctx = new_ctx("GOST-KDF");
    kat_params(p, kat_label, sizeof(kat_label));
    T(EVP_KDF_CTX_set_params(ctx, p) == 1);
    T(EVP_KDF_derive(ctx, out, sizeof(out), NULL) == 1);

    EVP_KDF_CTX_reset(ctx);
    ERR_set_mark();
    ret |= check("derive after reset fails (no key/seed)",
                 EVP_KDF_derive(ctx, out, sizeof(out), NULL) != 1);
    ERR_pop_to_mark();

    memset(out, 0, sizeof(out));
    ret |= check("parameters set again -> KAT again",
                 EVP_KDF_derive(ctx, out, sizeof(out), p) == 1
                 && memcmp(out, kat_out, sizeof(kat_out)) == 0);
    EVP_KDF_CTX_free(ctx);
    return ret;
}

/* Invalid input is rejected rather than silently accepted */
static int test_invalid(void)
{
    EVP_KDF_CTX *ctx;
    OSSL_PARAM p[4], q[2];
    unsigned char out[64];
    int ret = 0;

    printf(cBLUE "Invalid input" cNORM "\n");
    ERR_set_mark();

    ctx = new_ctx("GOST-KDF");
    q[0] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, out, 0);
    q[1] = OSSL_PARAM_construct_end();
    ret |= check("empty key rejected", EVP_KDF_CTX_set_params(ctx, q) != 1);
    q[0] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SEED, out, 0);
    ret |= check("empty seed rejected", EVP_KDF_CTX_set_params(ctx, q) != 1);

    kat_params(p, kat_label, sizeof(kat_label));
    T(EVP_KDF_CTX_set_params(ctx, p) == 1);
    ret |= check("output length not a multiple of 32 rejected",
                 EVP_KDF_derive(ctx, out, 16, NULL) != 1);
    ret |= check("zero output length rejected",
                 EVP_KDF_derive(ctx, out, 0, NULL) != 1);
    EVP_KDF_CTX_free(ctx);

    ctx = new_ctx("GOST-KDF");
    q[0] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                                             (void *)kat_key, sizeof(kat_key));
    T(EVP_KDF_CTX_set_params(ctx, q) == 1);
    ret |= check("derive without seed fails",
                 EVP_KDF_derive(ctx, out, sizeof(out), NULL) != 1);
    EVP_KDF_CTX_free(ctx);

    ERR_pop_to_mark();
    return ret;
}

int main(void)
{
    int ret = 0;

    ret |= test_names();
    ret |= test_kat();
    ret |= test_default_label();
    ret |= test_dup();
    ret |= test_representation();
    ret |= test_reset();
    ret |= test_invalid();

    if (ret)
        printf(cDRED "= Some tests FAILED!" cNORM "\n");
    else
        printf(cDGREEN "= All tests passed!" cNORM "\n");
    return ret;
}

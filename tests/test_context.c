/*
 * Copyright (C) 2018,2020 Vitaly Chikunov <vt@altlinux.org> All Rights Reserved.
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on test_context.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * EVP context lifecycle testing for the "gost" provider: for a
 * representative set of GOST ciphers/digests/MACs, verify that
 * EVP_CIPHER_CTX_copy() / EVP_MD_CTX_copy_ex() produce a context
 * that keeps processing correctly (cloning mid-stream and letting
 * both the clone and the original continue must reproduce exactly
 * the same result as a plain one-shot run), and that
 * EVP_CIPHER_CTX_reset()/EVP_MD_CTX_reset() can be called multiple
 * times safely. (gost-engine's original test_context.c is *not*
 * about OSSL_LIB_CTX/multi-libctx isolation despite the filename
 * suggesting that -- it is specifically an EVP_*_CTX clone/reset
 * lifecycle test, so that is what this file, ported from it, also
 * tests.)
 *
 * Ported from gost-engine's test_context.c, with the ENGINE-vs-
 * provider branching removed (this repo has no ENGINE component --
 * algorithms are always fetched through the provider machinery),
 * the legacy EVP_MD_CTRL_SET_KEY-based "MAC via EVP_MD" path
 * dropped (gost-provider's MAC algorithms -- gost-mac, gost-mac-12,
 * magma-mac, grasshopper-mac, the ACPKM-OMAC combos -- are always
 * real EVP_MAC provider objects, never an EVP_MD hijacked via a
 * ctrl call, unlike gost-engine's legacy ENGINE-era MACs), and the
 * cipher/digest/MAC name lists rebuilt from gost-provider's actual
 * OSSL_ALGORITHM tables (source/ciphers/cipher.c,
 * source/ciphers/magma/magma_cipher.c,
 * source/ciphers/grasshopper/grasshopper_cipher.c,
 * source/digests/digest.c, source/macs/mac.c)
 * instead of assumed gost-engine parity. AEAD ciphers ("magma-mgm",
 * "kuznyechik-mgm") are intentionally not included here: they need
 * IVLEN/AAD/TAG handling this generic clone-and-stream helper does
 * not attempt, and are out of scope for a context-lifecycle check.
 */

#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <openssl/obj_mac.h>
#include <string.h>

#define T(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        fprintf(stderr, "Fatal error at %s:%d: %s\n", __FILE__, __LINE__, #e); \
        exit(1); \
    }

#define TEST_ASSERT(e) {if ((test = (e))) \
                 printf("  Test FAILED\n"); \
             else \
                 printf("  Test passed\n");}

static void hexdump(const void *ptr, size_t len)
{
    const unsigned char *p = ptr;
    size_t i, j;

    for (i = 0; i < len; i += j) {
        for (j = 0; j < 16 && i + j < len; j++)
            printf("%s%02x", j ? "" : " ", p[i + j]);
    }
    printf("\n");
}

#define TEST_SIZE 256
#define STEP_SIZE 16

/*
 * Encrypt/decrypt TEST_SIZE bytes in one shot to get the base result,
 * then repeat it via STEP_SIZE-byte chunks, cloning the EVP_CIPHER_CTX
 * after each chunk (EVP_CIPHER_CTX_copy) and continuing from the
 * clone -- the final chunked result must match the one-shot result.
 * Also resume the *original* (never-cloned) context afterwards and
 * check that continuing to feed it more input still works.
 */
static int test_contexts_cipher(const char *name, const int enc, int acpkm)
{
    EVP_CIPHER_CTX *ctx, *save;
    unsigned char pt[TEST_SIZE] = { 1 };
    unsigned char b[TEST_SIZE]; /* base output */
    unsigned char c[TEST_SIZE]; /* cloned output */
    unsigned char K[32] = { 1 };
    unsigned char iv[16] = { 1 };
    int outlen, tmplen;
    int ret = 0, test = 0;
    EVP_CIPHER *type;

    T(type = EVP_CIPHER_fetch(NULL, name, NULL));

    printf("%s test for %s\n", enc ? "Encryption" : "Decryption", name);

    /* produce base encryption/decryption */
    T(ctx = EVP_CIPHER_CTX_new());
    T(EVP_CipherInit_ex(ctx, type, NULL, K, iv, enc));
    if (acpkm) {
        OSSL_PARAM params[] = { OSSL_PARAM_END, OSSL_PARAM_END };
        size_t v = (size_t)acpkm;

        params[0] = OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_KEY_MESH, &v);
        T(EVP_CIPHER_CTX_set_params(ctx, params));
    }
    T(EVP_CIPHER_CTX_set_padding(ctx, 0));
    T(EVP_CipherUpdate(ctx, b, &outlen, pt, sizeof(b)));
    T(EVP_CipherFinal_ex(ctx, b + outlen, &tmplen));

    /* and now the clone-chain test */
    EVP_CIPHER_CTX_reset(ctx);
    EVP_CIPHER_CTX_reset(ctx); /* double call is intentional */
    T(EVP_CipherInit_ex(ctx, type, NULL, K, iv, enc));
    T(EVP_CIPHER_CTX_set_padding(ctx, 0));
    if (acpkm) {
        OSSL_PARAM params[] = { OSSL_PARAM_END, OSSL_PARAM_END };
        size_t v = (size_t)acpkm;

        params[0] = OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_KEY_MESH, &v);
        T(EVP_CIPHER_CTX_set_params(ctx, params));
    }
    save = ctx;

    printf(" cloned contexts: ");
    int i;
    memset(c, 0, sizeof(c));
    for (i = 0; i < TEST_SIZE / STEP_SIZE; i++) {
        EVP_CIPHER_CTX *copy = EVP_CIPHER_CTX_new();

        T(copy);
        T(EVP_CIPHER_CTX_copy(copy, ctx));
        if (save != ctx) /* else original context */
            EVP_CIPHER_CTX_free(ctx);
        ctx = copy;

        T(EVP_CipherUpdate(ctx, c + STEP_SIZE * i, &outlen,
                            pt + STEP_SIZE * i, STEP_SIZE));
    }

    outlen = i * STEP_SIZE;
    T(EVP_CipherFinal_ex(ctx, c + outlen, &tmplen));
    TEST_ASSERT(outlen != TEST_SIZE || memcmp(c, b, TEST_SIZE));
    EVP_CIPHER_CTX_free(ctx);
    if (test) {
        printf("  b[%d] = ", outlen);
        hexdump(b, outlen);
        printf("  c[%d] = ", outlen);
        hexdump(c, outlen);
    }
    ret |= test;

    /* resume original (never-cloned) context */
    printf("    base context: ");
    memset(c, 0, sizeof(c));
    T(EVP_CipherUpdate(save, c, &outlen, pt, sizeof(c)));
    T(EVP_CipherFinal_ex(save, c + outlen, &tmplen));
    TEST_ASSERT(outlen != TEST_SIZE || memcmp(c, b, TEST_SIZE));
    EVP_CIPHER_CTX_cleanup(save); /* multiple calls are intentional */
    EVP_CIPHER_CTX_cleanup(save);
    EVP_CIPHER_CTX_free(save);
    EVP_CIPHER_free(type);
    if (test) {
        printf("  b[%d] = ", outlen);
        hexdump(b, outlen);
        printf("  c[%d] = ", outlen);
        hexdump(c, outlen);
    }
    ret |= test;

    return ret;
}

/*
 * Same idea as test_contexts_cipher() but for a plain (unkeyed) digest,
 * via EVP_MD_CTX_copy_ex().
 */
static int test_contexts_digest(const char *name)
{
    EVP_MD *type;
    EVP_MD_CTX *ctx, *save;
    unsigned char pt[TEST_SIZE] = { 1 };
    unsigned char b[EVP_MAX_MD_SIZE] = { 0 };
    unsigned char c[EVP_MAX_MD_SIZE];
    unsigned int outlen, tmplen;
    int ret = 0, test = 0;

    T(type = EVP_MD_fetch(NULL, name, NULL));
    printf("Digest test for %s\n", name);

    /* Simply digest whole input in one shot. */
    T(ctx = EVP_MD_CTX_new());
    T(EVP_DigestInit_ex(ctx, type, NULL));
    T(EVP_DigestUpdate(ctx, pt, sizeof(pt)));
    T(EVP_DigestFinal_ex(ctx, b, &tmplen));
    save = ctx; /* will not be freed while cloning */

    /* cloned digest */
    EVP_MD_CTX_reset(ctx); /* test double reset */
    EVP_MD_CTX_reset(ctx);
    T(EVP_DigestInit_ex(ctx, type, NULL));
    printf(" cloned contexts: ");
    memset(c, 0, sizeof(c));
    int i;
    for (i = 0; i < TEST_SIZE / STEP_SIZE; i++) {
        /* Clone and continue digesting the next part of the input. */
        EVP_MD_CTX *copy;

        T(copy = EVP_MD_CTX_new());
        T(EVP_MD_CTX_copy_ex(copy, ctx));

        if (save != ctx)
            EVP_MD_CTX_free(ctx);
        ctx = copy;

        T(EVP_DigestUpdate(ctx, pt + STEP_SIZE * i, STEP_SIZE));
    }
    outlen = i * STEP_SIZE;
    T(EVP_DigestFinal_ex(ctx, c, &tmplen));
    /* Should be the same as the one-shot digest. */
    TEST_ASSERT(outlen != TEST_SIZE || memcmp(c, b, EVP_MAX_MD_SIZE));
    EVP_MD_CTX_free(ctx);
    if (test) {
        printf("  b[%d] = ", outlen);
        hexdump(b, outlen);
        printf("  c[%d] = ", outlen);
        hexdump(c, outlen);
    }
    ret |= test;

    /* Resume the original (never-cloned) context. */
    printf("    base context: ");
    memset(c, 0, sizeof(c));
    T(EVP_DigestUpdate(save, pt, sizeof(pt)));
    T(EVP_DigestFinal_ex(save, c, &tmplen));
    TEST_ASSERT(outlen != TEST_SIZE || memcmp(c, b, EVP_MAX_MD_SIZE));
    EVP_MD_CTX_free(save);
    if (test) {
        printf("  b[%d] = ", outlen);
        hexdump(b, outlen);
        printf("  c[%d] = ", outlen);
        hexdump(c, outlen);
    }
    ret |= test;

    EVP_MD_free(type);
    return ret;
}

/*
 * gost-provider's GOST MACs (gost-mac, gost-mac-12, magma-mac,
 * grasshopper-mac, the *-ctracpkm-omac combos) are all real EVP_MAC
 * provider objects -- unlike gost-engine, there is no legacy
 * EVP_MD_CTRL_SET_KEY-based MAC to also cover here. EVP_MAC_CTX has no
 * public copy/dup entry point exercised by the upstream test either,
 * so this reproduces the same "one-shot vs STEP_SIZE-chunked rolling
 * update" streaming-consistency check as the cipher/digest tests above,
 * without a mid-stream clone.
 */
static int test_contexts_mac(const char *name)
{
    int ret = 0, test = 0;
    unsigned char K[32] = { 1 };
    EVP_MAC *mac;
    EVP_MAC_CTX *ctx;
    unsigned char pt[TEST_SIZE] = { 1 };
    unsigned char b[EVP_MAX_MD_SIZE] = { 0 };
    unsigned char c[EVP_MAX_MD_SIZE] = { 0 };
    size_t outlen, tmplen;
    int i;

    T(mac = EVP_MAC_fetch(NULL, name, NULL));
    printf("Mac test for %s\n", name);

    /* One-shot MAC of the whole input. */
    T(ctx = EVP_MAC_CTX_new(mac));
    T(EVP_MAC_init(ctx, K, sizeof(K), NULL));
    T(EVP_MAC_update(ctx, pt, sizeof(pt)));
    T(EVP_MAC_final(ctx, b, &tmplen, sizeof(b)));
    EVP_MAC_CTX_free(ctx);

    /* Same MAC, fed in STEP_SIZE-byte chunks. */
    printf(" rolling input: ");
    T(ctx = EVP_MAC_CTX_new(mac));
    T(EVP_MAC_init(ctx, K, sizeof(K), NULL));
    for (i = 0; i < TEST_SIZE / STEP_SIZE; i++)
        T(EVP_MAC_update(ctx, pt + STEP_SIZE * i, STEP_SIZE));
    outlen = i * STEP_SIZE;
    T(EVP_MAC_final(ctx, c, &tmplen, sizeof(c)));
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);

    /* Rolling MAC must give the same result as the one-shot MAC. */
    TEST_ASSERT(outlen != TEST_SIZE || memcmp(c, b, EVP_MAX_MD_SIZE));

    if (test) {
        printf("  b[%d] = ", (int)outlen);
        hexdump(b, outlen);
        printf("  c[%d] = ", (int)outlen);
        hexdump(c, outlen);
    }
    ret |= test;

    return ret;
}

static struct testcase_cipher {
    const char *name;
    int acpkm;
} testcases_ciphers[] = {
    { SN_id_Gost28147_89, 0 },
    { SN_gost89_cnt, 0 },
    { SN_gost89_cnt_12, 0 },
    { SN_gost89_cbc, 0 },
    { SN_grasshopper_ecb, 0 },
    { SN_grasshopper_cbc, 0 },
    { SN_grasshopper_cfb, 0 },
    { SN_grasshopper_ofb, 0 },
    { SN_grasshopper_ctr, 0 },
    { SN_magma_cbc, 0 },
    { SN_magma_ctr, 0 },
    { SN_magma_ecb, 0 },
    { SN_magma_ctr_acpkm, 128 / 8 },
    { SN_kuznyechik_ctr_acpkm, 256 / 8 },
    { NULL, 0 },
};

static const char *testcases_digests[] = {
    SN_id_GostR3411_94,
    SN_id_GostR3411_2012_256,
    SN_id_GostR3411_2012_512,
    NULL,
};

static const char *testcases_macs[] = {
    SN_id_Gost28147_89_MAC,
    SN_gost_mac_12,
    SN_magma_mac,
    SN_grasshopper_mac,
    SN_magma_ctr_acpkm_omac,
    SN_kuznyechik_ctr_acpkm_omac,
    NULL,
};

int main(void)
{
    int ret = 0;
    const struct testcase_cipher *tc;
    const char **tn;

    for (tc = testcases_ciphers; tc->name; tc++) {
        ret |= test_contexts_cipher(tc->name, 1, tc->acpkm);
        ret |= test_contexts_cipher(tc->name, 0, tc->acpkm);
    }
    for (tn = testcases_digests; *tn; tn++)
        ret |= test_contexts_digest(*tn);
    for (tn = testcases_macs; *tn; tn++)
        ret |= test_contexts_mac(*tn);

    if (ret)
        printf("= Some tests FAILED!\n");
    else
        printf("= All tests passed!\n");
    return ret;
}

/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * EVP/"-with-provider" test: error reporting of the "gost"
 * provider (source/errors.c). Errors must go through the core
 * (provider-base(7): core_new_error/core_set_error_debug/
 * core_vset_error), so that they carry the library number the core
 * assigned to the provider and come out as text: library "gost",
 * the reason string, the function, file and line. Checked for a
 * GOST_R_* reason and a common ERR_R_* one, for every GOST_R_* code
 * (the reason codes are consecutive, 100..last), and across the
 * provider's lifecycle: two instances in two library contexts,
 * one of them unloaded while the other keeps reporting errors.
 *
 * "test_errors unload" (errors-unload, run with tests/no-provider.cnf):
 * the provider is not in the default context, so the module itself is
 * unloaded each time its only library context is freed. It is loaded and
 * unloaded several times; every load must report errors with its strings
 * again, and under ASan LeakSanitizer checks that the module leaves
 * nothing behind (source/errors.c used to leak its instance lock).
 */

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <gost/errors.h>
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

/* First and last GOST_R_* codes, see <gost/errors.h> */
#define GOST_R_FIRST GOST_R_BAD_KEY_PARAMETERS_FORMAT
#define GOST_R_LAST  GOST_R_INVALID_PUBLIC_KEY_ENCODING

static int check(const char *what, int ok)
{
    printf("  %-62s %s\n", what, ok ? cGREEN "ok" cNORM : cRED "FAILED" cNORM);
    return ok ? 0 : 1;
}

static int ends_with(const char *s, const char *suffix)
{
    size_t n = strlen(s), m = strlen(suffix);

    return n >= m && strcmp(s + n - m, suffix) == 0;
}

/* gost-mac without a key: gost_mac_ctx_init() raises GOST_R_MAC_KEY_NOT_SET */
static unsigned long raise_mac_key_not_set(OSSL_LIB_CTX *libctx,
                                           const char **file, int *line,
                                           const char **func)
{
    EVP_MAC *mac;
    EVP_MAC_CTX *ctx;
    unsigned long e;

    T(mac = EVP_MAC_fetch(libctx, "gost-mac", "provider=gost"));
    T(ctx = EVP_MAC_CTX_new(mac));
    ERR_clear_error();
    T(EVP_MAC_init(ctx, NULL, 0, NULL) != 1);
    e = ERR_peek_last_error_all(file, line, func, NULL, NULL);
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    return e;
}

/* KDF with an output length that is not a multiple of 32:
 * gost_kdftree2012_256_ctx() raises the common ERR_R_PASSED_INVALID_ARGUMENT */
static unsigned long raise_invalid_argument(OSSL_LIB_CTX *libctx)
{
    static const unsigned char key[32] = { 1 }, seed[8] = { 2 };
    EVP_KDF *kdf;
    EVP_KDF_CTX *ctx;
    OSSL_PARAM p[3];
    unsigned char out[16];
    unsigned long e;

    T(kdf = EVP_KDF_fetch(libctx, "GOST-KDF", "provider=gost"));
    T(ctx = EVP_KDF_CTX_new(kdf));
    p[0] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
                                             (void *)key, sizeof(key));
    p[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SEED,
                                             (void *)seed, sizeof(seed));
    p[2] = OSSL_PARAM_construct_end();
    ERR_clear_error();
    T(EVP_KDF_derive(ctx, out, sizeof(out), p) != 1);
    e = ERR_peek_last_error();
    EVP_KDF_CTX_free(ctx);
    EVP_KDF_free(kdf);
    return e;
}

/* The error is filed under the provider's library and reads as text */
static int check_mac_error(const char *label, OSSL_LIB_CTX *libctx)
{
    const char *file = NULL, *func = NULL, *lib, *reason;
    int line = 0, ret = 0;
    unsigned long e = raise_mac_key_not_set(libctx, &file, &line, &func);
    char what[128];

    lib = ERR_lib_error_string(e);
    reason = ERR_reason_error_string(e);
    snprintf(what, sizeof(what), "%s: library \"gost\"", label);
    ret |= check(what, lib != NULL && strcmp(lib, "gost") == 0);
    snprintf(what, sizeof(what), "%s: reason code GOST_R_MAC_KEY_NOT_SET", label);
    ret |= check(what, ERR_GET_REASON(e) == GOST_R_MAC_KEY_NOT_SET);
    snprintf(what, sizeof(what), "%s: reason text \"mac key not set\"", label);
    ret |= check(what, reason != NULL && strcmp(reason, "mac key not set") == 0);
    snprintf(what, sizeof(what), "%s: function and file recorded", label);
    ret |= check(what, func != NULL && strcmp(func, "gost_mac_ctx_init") == 0
                       && file != NULL && ends_with(file, "mac.c") && line > 0);
    return ret;
}

static int test_reporting(void)
{
    unsigned long e;
    const char *reason;
    int r, lib, missing = 0, ret = 0;

    printf(cBLUE "Errors reported through the core" cNORM "\n");
    ret |= check_mac_error("GOST_R_* reason", NULL);

    e = raise_invalid_argument(NULL);
    reason = ERR_reason_error_string(e);
    ret |= check("common ERR_R_* reason: library \"gost\"",
                 ERR_lib_error_string(e) != NULL
                 && strcmp(ERR_lib_error_string(e), "gost") == 0);
    ret |= check("common ERR_R_* reason: text \"passed invalid argument\"",
                 reason != NULL && strcmp(reason, "passed invalid argument") == 0);

    /* Every GOST_R_* code has a reason string under the provider's library */
    e = raise_mac_key_not_set(NULL, NULL, NULL, NULL);
    lib = ERR_GET_LIB(e);
    for (r = GOST_R_FIRST; r <= GOST_R_LAST; r++) {
        if (ERR_reason_error_string(ERR_PACK(lib, 0, r)) == NULL) {
            printf("    no reason string for code %d\n", r);
            missing++;
        }
    }
    ret |= check("reason strings for all codes 100..last", missing == 0);
    ERR_clear_error();
    return ret;
}

static int test_lifecycle(void)
{
    OSSL_LIB_CTX *a, *b;
    OSSL_PROVIDER *pa, *pb;
    int ret = 0;

    printf(cBLUE "Several provider instances" cNORM "\n");
    T(a = OSSL_LIB_CTX_new());
    T(b = OSSL_LIB_CTX_new());
    T(pa = OSSL_PROVIDER_load(a, "gost"));
    T(pb = OSSL_PROVIDER_load(b, "gost"));
    ret |= check_mac_error("instance A, A and B loaded", a);

    /*
     * Errors go out through the most recently loaded live instance (B).
     * OSSL_PROVIDER_unload() alone only deactivates it; the core tears it
     * down and frees its handle with the library context. After that B's
     * handle must no longer be used: run under ASan with freed memory
     * scribbled (ASAN_OPTIONS=max_free_fill_size=4096) to make a stale
     * handle visible even though the read happens inside libcrypto.
     */
    T(OSSL_PROVIDER_unload(pb));
    OSSL_LIB_CTX_free(b);
    ret |= check_mac_error("instance A after B was torn down", a);

    T(OSSL_PROVIDER_unload(pa));
    OSSL_LIB_CTX_free(a);
    ret |= check_mac_error("default context after A and B were torn down",
                           NULL);
    ERR_clear_error();
    return ret;
}

#define UNLOAD_CYCLES 3

static int test_unload(void)
{
    OSSL_LIB_CTX *libctx;
    OSSL_PROVIDER *prov;
    char label[64];
    int i, ret = 0;

    printf(cBLUE "Module loaded and unloaded %d times" cNORM "\n",
           UNLOAD_CYCLES);
    if (OSSL_PROVIDER_available(NULL, "gost")) {
        printf("  the provider is in the default context: run with "
               "tests/no-provider.cnf\n");
        return 1;
    }
    for (i = 1; i <= UNLOAD_CYCLES; i++) {
        T(libctx = OSSL_LIB_CTX_new());
        T(prov = OSSL_PROVIDER_load(libctx, "gost"));
        snprintf(label, sizeof(label), "load %d", i);
        ret |= check_mac_error(label, libctx);
        T(OSSL_PROVIDER_unload(prov));
        OSSL_LIB_CTX_free(libctx);
    }
    ERR_clear_error();
    return ret;
}

int main(int argc, char **argv)
{
    int ret = 0;

    if (argc > 1 && strcmp(argv[1], "unload") == 0) {
        ret |= test_unload();
    } else {
        ret |= test_reporting();
        ret |= test_lifecycle();
    }

    if (ret)
        printf(cDRED "= Some tests FAILED!" cNORM "\n");
    else
        printf(cDGREEN "= All tests passed!" cNORM "\n");
    return ret;
}

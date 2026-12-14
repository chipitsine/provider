/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <gost/errors.h>
#include <gost/kdf.h>
#include "kdf_local.h"
#include <gost/provider.h>

/* Algorithm name constants for initializing OSSL_ALGORITHM */
#define ALG_NAME_GOST_KDF_TREE \
    "GOST-KDF" ":" \
    "KDF-GOSTR3411-2012-256" ":" \
    "kdf-tree-gostr3411-2012-256"

/* Provider-specific parameter for iteration counter representation length */
#define OSSL_KDF_PARAM_GOST_REPR "representation"

typedef struct gost_kdf_ctx_st {
    PROVIDER_CTX *provctx;  /* provider context */
    EVP_MAC_CTX *mac_ctx;   /* MAC context */
    OCTET_STRING key;
    OCTET_STRING label;
    OCTET_STRING seed;
    size_t representation;
} GOST_KDF_CTX;

/*
 * Forward declarations of all generic OSSL_DISPATCH functions, to make sure
 * they are correctly defined further down.  For the algorithm specific ones
 * MAKE_FUNCTIONS() does it for us.
 */
static OSSL_FUNC_kdf_newctx_fn gost_kdf_newctx;
static OSSL_FUNC_kdf_freectx_fn gost_kdf_freectx;
static OSSL_FUNC_kdf_reset_fn gost_kdf_reset;
static OSSL_FUNC_kdf_dupctx_fn gost_kdf_dupctx;
static OSSL_FUNC_kdf_settable_ctx_params_fn gost_kdf_settable_ctx_params;
static OSSL_FUNC_kdf_set_ctx_params_fn gost_kdf_set_ctx_params;
static OSSL_FUNC_kdf_gettable_ctx_params_fn gost_kdf_gettable_ctx_params;
static OSSL_FUNC_kdf_get_ctx_params_fn gost_kdf_get_ctx_params;
static OSSL_FUNC_kdf_derive_fn gost_kdf_derive;

static void *gost_kdf_newctx(void *provctx)
{
    GOST_KDF_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx == NULL)
        return NULL;

    ctx->provctx = (PROVIDER_CTX *)provctx;
    ctx->representation = 1;
    return ctx;
}

static void gost_kdf_freectx(void *vctx)
{
    GOST_KDF_CTX *ctx = (GOST_KDF_CTX *)vctx;
    if (ctx != NULL) {
        OCTET_STRING_cleanup(&ctx->key);
        OCTET_STRING_cleanup(&ctx->seed);
        OCTET_STRING_cleanup(&ctx->label);
        EVP_MAC_CTX_free(ctx->mac_ctx);
        OPENSSL_free(ctx);
    }
}

static void gost_kdf_reset(void *vctx)
{
    GOST_KDF_CTX *ctx = (GOST_KDF_CTX *)vctx;

    if (ctx != NULL) {
        OCTET_STRING_cleanup(&ctx->key);
        OCTET_STRING_cleanup(&ctx->seed);
        OCTET_STRING_cleanup(&ctx->label);
        ctx->representation = 1;
    }
}

static void *gost_kdf_dupctx(void *vctx)
{
    GOST_KDF_CTX *src = (GOST_KDF_CTX *)vctx;
    GOST_KDF_CTX *dst;

    if (src == NULL)
        return NULL;

    dst = OPENSSL_zalloc(sizeof(*dst));
    if (dst == NULL)
        return NULL;

    dst->provctx = src->provctx;
    dst->representation = src->representation;
    if (src->mac_ctx != NULL) {
        dst->mac_ctx = EVP_MAC_CTX_dup(src->mac_ctx);
        if (dst->mac_ctx == NULL)
            goto err;
    }

    if (!OCTET_STRING_copy(&dst->key, &src->key)
        || !OCTET_STRING_copy(&dst->label, &src->label)
        || !OCTET_STRING_copy(&dst->seed, &src->seed))
        goto err;

    return dst;
err:
    gost_kdf_freectx(dst);
    return NULL;
}

static const OSSL_PARAM *gost_kdf_settable_ctx_params(void *ctx, void *provctx)
{
    static const OSSL_PARAM known_settable_ctx_params[] = {
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_LABEL, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SEED, NULL, 0),
        OSSL_PARAM_size_t(OSSL_KDF_PARAM_GOST_REPR, NULL),
        OSSL_PARAM_END
    };

    (void)ctx;      /* mark as unused */
    (void)provctx;  /* mark as unused */
    return known_settable_ctx_params;
}

static int gost_kdf_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    GOST_KDF_CTX *ctx = (GOST_KDF_CTX *)vctx;
    const OSSL_PARAM *p;

    if (ctx == NULL)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_KEY);
    if (p != NULL) {
        const void *tmp = NULL;
        size_t tmplen = 0;
        if (!OSSL_PARAM_get_octet_string_ptr(p, &tmp, &tmplen)
            || tmp == NULL || tmplen == 0)
            return OSSL_ERR;

        if (!OCTET_STRING_set(&ctx->key, tmp, tmplen))
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_LABEL);
    if (p != NULL) {
        const void *tmp = NULL;
        size_t tmplen = 0;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &tmp, &tmplen))
            return OSSL_ERR;

        if (!OCTET_STRING_set(&ctx->label, tmp, tmplen))
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_SEED);
    if (p != NULL) {
        const void *tmp = NULL;
        size_t tmplen = 0;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &tmp, &tmplen)
            || tmp == NULL || tmplen == 0)
            return OSSL_ERR;

        if (!OCTET_STRING_set(&ctx->seed, tmp, tmplen))
            return OSSL_ERR;
    }

    /*
     * KDF TREE representation. In gost-engine, this is mapped to
     * KBKDF use-l and may be passed as values 1..4.
     */
    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_GOST_REPR);
    if (p != NULL) {
        size_t repr = 0;
        if (!OSSL_PARAM_get_size_t(p, &repr))
            return OSSL_ERR;
        if (repr == 0 || repr > 4)
            return OSSL_ERR;
        ctx->representation = repr;
    }

    return OSSL_OK;
}

static const OSSL_PARAM *gost_kdf_gettable_ctx_params(void *ctx, void *provctx)
{
    static const OSSL_PARAM known_gettable_ctx_params[] = {
        OSSL_PARAM_size_t(OSSL_KDF_PARAM_GOST_REPR, NULL),
        OSSL_PARAM_END
    };

    (void)ctx;     /* mark as unused */
    (void)provctx; /* mark as unused */
    return known_gettable_ctx_params;
}

static int gost_kdf_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    GOST_KDF_CTX *ctx = (GOST_KDF_CTX *)vctx;
    OSSL_PARAM *p;

    if (ctx == NULL)
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_KDF_PARAM_GOST_REPR);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->representation))
        return OSSL_ERR;

    return OSSL_OK;
}

static int gost_kdf_derive(void *vctx,
                           unsigned char *key, size_t keylen,
                           const OSSL_PARAM params[])
{
    GOST_KDF_CTX *ctx = (GOST_KDF_CTX *)vctx;

    if (ctx == NULL)
        return OSSL_ERR;

    if (params != NULL
        && gost_kdf_set_ctx_params(ctx, params) != OSSL_OK)
        return OSSL_ERR;

    if (ctx->mac_ctx == NULL) {
        EVP_MAC *mac = EVP_MAC_fetch(NULL, OSSL_MAC_NAME_HMAC, NULL);
        if (mac == NULL) {
            GOST_error(ERR_R_INTERNAL_ERROR);
            return OSSL_ERR;
        }
            
        ctx->mac_ctx = EVP_MAC_CTX_new(mac);
        EVP_MAC_free(mac);
        if (ctx->mac_ctx == NULL) {
            GOST_error(ERR_R_MALLOC_FAILURE);
            return OSSL_ERR;
        }
    }

    if (!gost_kdftree2012_256_ctx(ctx->mac_ctx, ctx->key.data, ctx->key.length,
                                  ctx->label.data, ctx->label.length,
                                  ctx->seed.data, ctx->seed.length,
                                  ctx->representation,
                                  key, keylen)) {
        return OSSL_ERR;
    }

    return OSSL_OK;
}

typedef void (*fptr_t)(void);
static const OSSL_DISPATCH gost_kdf_functions[] = {
    { OSSL_FUNC_KDF_NEWCTX, (fptr_t)gost_kdf_newctx },
    { OSSL_FUNC_KDF_DUPCTX, (fptr_t)gost_kdf_dupctx },
    { OSSL_FUNC_KDF_FREECTX, (fptr_t)gost_kdf_freectx },
    { OSSL_FUNC_KDF_RESET, (fptr_t)gost_kdf_reset },
    { OSSL_FUNC_KDF_DERIVE, (fptr_t)gost_kdf_derive },
    { OSSL_FUNC_KDF_GETTABLE_CTX_PARAMS, (fptr_t)gost_kdf_gettable_ctx_params },
    { OSSL_FUNC_KDF_SETTABLE_CTX_PARAMS, (fptr_t)gost_kdf_settable_ctx_params },
    { OSSL_FUNC_KDF_GET_CTX_PARAMS, (fptr_t)gost_kdf_get_ctx_params },
    { OSSL_FUNC_KDF_SET_CTX_PARAMS, (fptr_t)gost_kdf_set_ctx_params },
    OSSL_DISPATCH_END
};

const OSSL_ALGORITHM GOST_prov_kdf[] = {
    {
        ALG_NAME_GOST_KDF_TREE, PROPERTY_DEFINITION,
        gost_kdf_functions, "GOST R 34.11-2012-256 KDF TREE"
    },
    { NULL, NULL, NULL, NULL }
};

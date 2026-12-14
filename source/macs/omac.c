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
#include <gost/provider.h>
#include <gost/crypto.h>
#include "mac_local.h"

#define MAX_GOST_OMAC_SIZE 16

/* Gost omac context*/
typedef struct gost_omac_ctx_st {
    PROVIDER_CTX *provctx; /* provider context */
    const GOST_omac *alg;  /* algorithm information */
    EVP_MAC_CTX *cmac_ctx; /* CMAC context for underlying cipher */
    size_t mac_size;       /* dgst_size in engine */
 /* 
 * Here begins stuff related to TLSTREE processing
 * We MUST store the original key to derive TLSTREE keys from it
 * and TLS seq no.
 * */   
    unsigned char key[GOST_MAC_KEYLEN];
    int key_set;
/*
 * TODO
 * TLSTREE intermediate values should be recalculated only when 
 * C_i & (seq_no+1) != C_i & (seq_no)
 * so somewhen we will store C_i & (seq_no) in this structure 
 * to avoid redundant hash calculations.
 * */
} gost_omac_ctx;

static const GOST_omac magma_mac = {
    NID_magma_mac,
    SN_magma_cbc,
    8,
    8
};

static const GOST_omac grasshopper_mac = {
    NID_grasshopper_mac,
    SN_grasshopper_cbc,
    16,
    8
};

/*
 * Forward declarations of all generic OSSL_DISPATCH functions, to make sure
 * they are correctly defined further down.  For the algorithm specific ones
 * MAKE_FUNCTIONS() does it for us.
 */
static OSSL_FUNC_mac_freectx_fn gost_omac_freectx;
static OSSL_FUNC_mac_dupctx_fn gost_omac_dupctx;
static OSSL_FUNC_mac_init_fn gost_omac_init_ctx;
static OSSL_FUNC_mac_gettable_params_fn gost_omac_gettable_params;
static OSSL_FUNC_mac_gettable_ctx_params_fn gost_omac_gettable_ctx_params;
static OSSL_FUNC_mac_get_ctx_params_fn gost_omac_get_ctx_params;
static OSSL_FUNC_mac_settable_ctx_params_fn gost_omac_settable_ctx_params;
static OSSL_FUNC_mac_set_ctx_params_fn gost_omac_set_ctx_params;
static OSSL_FUNC_mac_update_fn gost_omac_update;
static OSSL_FUNC_mac_final_fn gost_omac_final;

static const OSSL_PARAM *gost_omac_gettable_params(void *provctx)
{
    static const OSSL_PARAM gettable_params[] = {
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_KEYLEN, NULL),
        OSSL_PARAM_END
    };

    (void)provctx; /* mark as unused */
    return gettable_params;
}

static int gost_omac_get_params(OSSL_PARAM params[], const GOST_omac *alg)
{
    OSSL_PARAM *p;

    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate(params, OSSL_MAC_PARAM_BLOCK_SIZE);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, alg->block_size))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_MAC_PARAM_KEYLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, GOST_MAC_KEYLEN))
        return OSSL_ERR;

    return OSSL_OK;
}

#define IMPLEMENT_OMAC_GET_PARAMS(name) \
static OSSL_FUNC_mac_get_params_fn name##_get_params;   \
static int name##_get_params(OSSL_PARAM *params)        \
{                                                       \
    return gost_omac_get_params(params, &name##_mac);   \
}

static const OSSL_PARAM *gost_omac_gettable_ctx_params(void *mctx, void *provctx)
{
    static const OSSL_PARAM known_gettable_ctx_params[] = {
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_SIZE, NULL),
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_KEYLEN, NULL),
        OSSL_PARAM_END
    };

    (void)mctx;     /* mark as unused */
    (void)provctx;  /* mark as unused */
    return known_gettable_ctx_params;
}

static int gost_omac_get_ctx_params(void *vmctx, OSSL_PARAM params[])
{
    gost_omac_ctx *ctx = (gost_omac_ctx *)vmctx;
    OSSL_PARAM *p;

    if (ctx == NULL || ctx->alg == NULL)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate(params, OSSL_MAC_PARAM_SIZE);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->mac_size))
        return OSSL_ERR;

    return gost_omac_get_params(params, ctx->alg);
}

static const OSSL_PARAM *gost_omac_settable_ctx_params(void *mctx, void *provctx)
{
    static const OSSL_PARAM settable_ctx_params[] = {
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_SIZE, NULL),
        OSSL_PARAM_octet_string(OSSL_MAC_PARAM_KEY, NULL, 0),
        OSSL_PARAM_END
    };

    (void)mctx;     /* mark as unused */
    (void)provctx;  /* mark as unused */
    return settable_ctx_params;
}

static int gost_omac_set_key(gost_omac_ctx *ctx, const unsigned char *key, size_t keylen)
{
    if (ctx == NULL || key == NULL)
        return OSSL_ERR;

    if (keylen != sizeof(ctx->key)) {
        GOST_error(GOST_R_INVALID_MAC_KEY_SIZE);
        return OSSL_ERR;
    }

    memcpy(ctx->key, key, sizeof(ctx->key));
    ctx->key_set = 1;
    return OSSL_OK;
}

static int gost_omac_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    gost_omac_ctx *ctx = (gost_omac_ctx *)vctx;
    const OSSL_PARAM *p;

    if (ctx == NULL || ctx->alg == NULL)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate_const(params, OSSL_MAC_PARAM_KEY);
    if (p != NULL) {
        const unsigned char *key = NULL;
        size_t keylen = 0;
        if (!OSSL_PARAM_get_octet_string_ptr(p, (const void **)&key, &keylen))
            return OSSL_ERR;

        if (gost_omac_set_key(ctx, key, keylen) != OSSL_OK)
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_MAC_PARAM_SIZE);
    if (p != NULL) {
        size_t len = 0;
        if (!OSSL_PARAM_get_size_t(p, &len)
            || len == 0 || len > ctx->alg->mac_size) {
            GOST_error(GOST_R_INVALID_MAC_SIZE);
            return OSSL_ERR;
        }

        ctx->mac_size = len;
    }

    return OSSL_OK;
}

static gost_omac_ctx *gost_omac_newctx(void *provctx, const GOST_omac *alg)
{
    PROVIDER_CTX *prov = (PROVIDER_CTX *)provctx;
    EVP_MAC *mac = NULL;
    gost_omac_ctx *ctx;
    
    if (prov == NULL)
        return NULL;

    ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx == NULL)
        return NULL;

    ctx->provctx = provctx;
    ctx->alg = alg;
    ctx->mac_size = alg->mac_size;

    mac = EVP_MAC_fetch(NULL, OSSL_MAC_NAME_CMAC, NULL);
    if (mac == NULL) {
        OPENSSL_clear_free(ctx, sizeof(*ctx));
        return NULL;
    }

    ctx->cmac_ctx = EVP_MAC_CTX_new(mac);
    EVP_MAC_free(mac);

    if (ctx->cmac_ctx == NULL) {
        OPENSSL_clear_free(ctx, sizeof(*ctx));
        return NULL;
    }

    return ctx;
}

#define IMPLEMENT_OMAC_NEWCTX_FN(name) \
static OSSL_FUNC_mac_newctx_fn name##_newctx;            \
static void *name##_newctx(void *provctx)                \
{                                                        \
    return gost_omac_newctx(provctx, &name##_mac);       \
}

static void gost_omac_freectx(void *vmctx)
{
    gost_omac_ctx *ctx = (gost_omac_ctx *)vmctx;
    if (ctx != NULL) {
        EVP_MAC_CTX_free(ctx->cmac_ctx);
        OPENSSL_clear_free(ctx, sizeof(*ctx));
    }
}

static void *gost_omac_dupctx(void *mctx)
{
    gost_omac_ctx *ctx = (gost_omac_ctx *)mctx;
    gost_omac_ctx *ret;

    if (ctx == NULL)
        return NULL;

    ret = OPENSSL_zalloc(sizeof(*ret));
    if (ret == NULL)
        return NULL;

    ret->provctx = ctx->provctx;
    ret->alg = ctx->alg;
    ret->mac_size = ctx->mac_size;

    if (ctx->cmac_ctx != NULL) {
        ret->cmac_ctx = EVP_MAC_CTX_dup(ctx->cmac_ctx);
        if (ret->cmac_ctx == NULL) {
            OPENSSL_clear_free(ret, sizeof(*ret));
            return NULL;
        }
    }

    if (ctx->key_set) {
        memcpy(ret->key, ctx->key, sizeof(ctx->key));
        ret->key_set = 1;
    }

    return ret;
}

static int gost_omac_setup_mac(gost_omac_ctx *ctx)
{
    OSSL_PARAM params[2];

    if (ctx->cmac_ctx == NULL || !ctx->key_set)
        return OSSL_ERR;
    
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_CIPHER,
                                                 (char *)ctx->alg->cipher,
                                                 0);
    params[1] = OSSL_PARAM_construct_end();

    if (!EVP_MAC_init(ctx->cmac_ctx, ctx->key, sizeof(ctx->key), params)) {
        GOST_error(GOST_R_CIPHER_NOT_FOUND);
        return OSSL_ERR;
    }

    return OSSL_OK;
}

static int gost_omac_init_ctx(void *vmctx,
                              const unsigned char *key,
                              size_t keylen,
                              const OSSL_PARAM params[])
{
    gost_omac_ctx *ctx = (gost_omac_ctx *)vmctx;
    if (ctx == NULL || ctx->alg == NULL)
        return OSSL_ERR;

    ctx->mac_size = ctx->alg->mac_size;

    if (params != NULL) {
        if (gost_omac_set_ctx_params(ctx, params) != OSSL_OK)
            return OSSL_ERR;
    }

    if (key != NULL && gost_omac_set_key(ctx, key, keylen) != OSSL_OK)
        return OSSL_ERR;

    if (!ctx->key_set) {
        GOST_error(GOST_R_MAC_KEY_NOT_SET);
        return OSSL_ERR;
    }

    return gost_omac_setup_mac(ctx);
}

static int gost_omac_update(void *vmctx, const unsigned char *in, size_t inlen)
{
    gost_omac_ctx *ctx = (gost_omac_ctx *)vmctx;

    if (ctx == NULL || ctx->cmac_ctx == NULL || in == NULL)
        return OSSL_ERR;

    if (!ctx->key_set) {
        GOST_error(GOST_R_MAC_KEY_NOT_SET);
        return OSSL_ERR;
    }

    if (!EVP_MAC_update(ctx->cmac_ctx, in, inlen))
        return OSSL_ERR;

    return OSSL_OK;
}

static int gost_omac_final(void *vmctx,
                           unsigned char *out, size_t *outlen,
                           size_t outsize)
{
    gost_omac_ctx *ctx = (gost_omac_ctx *)vmctx;
    unsigned char mac[MAX_GOST_OMAC_SIZE];
    size_t mac_len = sizeof(mac);

    if (ctx == NULL || ctx->cmac_ctx == NULL)
        return OSSL_ERR;

    /* put info about the MAC size */
    if (outlen != NULL)
        *outlen = ctx->mac_size;

    if (out == NULL)
        return OSSL_OK;

    if (!ctx->key_set) {
        GOST_error(GOST_R_MAC_KEY_NOT_SET);
        return OSSL_ERR;
    }

    if (outsize < ctx->mac_size)
        return OSSL_ERR;

    if (!EVP_MAC_final(ctx->cmac_ctx, mac, &mac_len, sizeof(mac)))
        return OSSL_ERR;

    if (mac_len < ctx->mac_size)
        return OSSL_ERR;

    memcpy(out, mac, ctx->mac_size);
    return OSSL_OK;
}

typedef void (*fptr_t)(void);

#define IMPLEMENT_OMAC_FUNCTIONS(name)                                  \
    IMPLEMENT_OMAC_NEWCTX_FN(name)                                      \
    IMPLEMENT_OMAC_GET_PARAMS(name)                                     \
    const OSSL_DISPATCH name##_mac_functions[] = {                      \
        { OSSL_FUNC_MAC_NEWCTX, (fptr_t)name##_newctx },                \
        { OSSL_FUNC_MAC_DUPCTX, (fptr_t)gost_omac_dupctx },             \
        { OSSL_FUNC_MAC_FREECTX, (fptr_t)gost_omac_freectx },           \
        { OSSL_FUNC_MAC_INIT, (fptr_t)gost_omac_init_ctx },             \
        { OSSL_FUNC_MAC_UPDATE, (fptr_t)gost_omac_update },             \
        { OSSL_FUNC_MAC_FINAL, (fptr_t)gost_omac_final },               \
        { OSSL_FUNC_MAC_GET_PARAMS, (fptr_t)name##_get_params },        \
        { OSSL_FUNC_MAC_GET_CTX_PARAMS, (fptr_t)gost_omac_get_ctx_params },   \
        { OSSL_FUNC_MAC_SET_CTX_PARAMS, (fptr_t)gost_omac_set_ctx_params },   \
        { OSSL_FUNC_MAC_GETTABLE_PARAMS, (fptr_t)gost_omac_gettable_params }, \
        { OSSL_FUNC_MAC_GETTABLE_CTX_PARAMS, (fptr_t)gost_omac_gettable_ctx_params }, \
        { OSSL_FUNC_MAC_SETTABLE_CTX_PARAMS, (fptr_t)gost_omac_settable_ctx_params }, \
        OSSL_DISPATCH_END \
    }

IMPLEMENT_OMAC_FUNCTIONS(magma);
IMPLEMENT_OMAC_FUNCTIONS(grasshopper);
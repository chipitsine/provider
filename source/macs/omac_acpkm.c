/*
 * Copyright (C) 2018,2020 Vitaly Chikunov <vt@altlinux.org>. All Rights Reserved.
 * Copyright (c) 2010 The OpenSSL Project.  All rights reserved.
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on gost_omac_acpkm.c of gost-engine
 * (https://github.com/gost-engine/engine).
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

#define OSSL_MAC_PARAM_SECTION_SIZE "section-size"
#define OSSL_MAC_PARAM_ACPKM_T      "cipher-key-mesh"

/* Maximum truncated MAC output size */
#define MAX_GOST_OMAC_ACPKM_SIZE 16
#define ACPKM_T_MAX (GOST_MAC_KEYLEN + MAX_GOST_OMAC_ACPKM_SIZE)


/*
 * CMAC-ACPKM context: custom CMAC with ACPKM key meshing.
 * Implements GOST R 34.13-2015 section 5.1.
 */
typedef struct cmac_acpkm_ctx_st {
    EVP_CIPHER_CTX *cctx;   /* cipher context to use (cbc) */
    EVP_CIPHER_CTX *actx;   /* cipher context to use (ctr-acpkm) */
    /* Key material */
    unsigned char km[ACPKM_T_MAX];
    /* Temporary block for CBC chaining value */
    unsigned char temp[MAX_GOST_OMAC_ACPKM_SIZE];
    /* Last (possibly partial) block */
    unsigned char last[MAX_GOST_OMAC_ACPKM_SIZE];
    /* T*: actx's own ACPKM re-keying period, 0 = disabled (see
     * OSSL_MAC_PARAM_ACPKM_T above) */
    size_t acpkm_t;
    /* Number of bytes in last block */
    unsigned int count;
    /* Bytes processed since last meshing */
    unsigned int num;
    /* CMAC section size N (bytes between key meshings) */
    size_t section_size;
} CMAC_ACPKM_CTX;

/* Gost omac context*/
typedef struct gost_omac_ctx_st {
    PROVIDER_CTX *provctx; /* provider context */
    const GOST_omac *alg;  /* algorithm information */
    CMAC_ACPKM_CTX cmac;   /* CMAC context for underlying cipher */
    size_t mac_size;       /* dgst_size in engine */
    unsigned char key[GOST_MAC_KEYLEN];
    int key_set;
    int started;
} gost_omac_ctx;

static const GOST_omac magma_acpkm_mac = {
    NID_id_tc26_cipher_gostr3412_2015_magma_ctracpkm_omac,
    SN_magma_cbc,
    8,
    8
};

static const GOST_omac grasshopper_acpkm_mac = {
    NID_id_tc26_cipher_gostr3412_2015_kuznyechik_ctracpkm_omac,
    SN_grasshopper_cbc,
    16,
    16
};

static const unsigned char zero_iv[ACPKM_T_MAX];
static const unsigned char acpkm_iv[16] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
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
    return gost_omac_get_params(params, &name##_acpkm_mac); \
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
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_ACPKM_T, NULL),
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_SIZE, NULL),
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_SECTION_SIZE, NULL),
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

    p = OSSL_PARAM_locate_const(params, OSSL_MAC_PARAM_ACPKM_T);
    if (p != NULL) {
        size_t val = 0;
        if (!OSSL_PARAM_get_size_t(p, &val))
            return OSSL_ERR;
        if (val != 0 && val % ctx->alg->block_size != 0) {
            GOST_error(GOST_R_INVALID_MAC_SIZE); /* FIXME: invalid T* */
            return OSSL_ERR;
        }
        ctx->cmac.acpkm_t = val;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_MAC_PARAM_SECTION_SIZE);
    if (p != NULL) {
        size_t len = 0;
        if (!OSSL_PARAM_get_size_t(p, &len))
            return OSSL_ERR;
        if (len == 0 || len % ctx->alg->block_size != 0) {
            GOST_error(GOST_R_INVALID_MAC_SIZE); /* FIXME: invalid mac section size */
            return OSSL_ERR;
        }
        ctx->cmac.section_size = len;
    }
    
    return OSSL_OK;
}

static gost_omac_ctx *gost_omac_newctx(void *provctx, const GOST_omac *alg)
{
    PROVIDER_CTX *prov = (PROVIDER_CTX *)provctx;
    gost_omac_ctx *ctx;
    
    if (prov == NULL)
        return NULL;

    ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx == NULL)
        return NULL;

    ctx->provctx = provctx;
    ctx->alg = alg;
    ctx->mac_size = alg->mac_size;
    ctx->cmac.section_size = 4096; /* recommended value for kuznyechik */
    ctx->cmac.acpkm_t = 0; /* T* disabled by default (RFC 8645 6.3.1: T*
                             * is protocol-specific/optional, no universal
                             * default; caller opts in via
                             * OSSL_MAC_PARAM_ACPKM_T) */

    ctx->cmac.actx = EVP_CIPHER_CTX_new();
    if (ctx->cmac.actx == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        OPENSSL_free(ctx);
        return NULL;
    }

    ctx->cmac.cctx = EVP_CIPHER_CTX_new();
    if (ctx->cmac.cctx == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        EVP_CIPHER_CTX_free(ctx->cmac.actx);
        OPENSSL_free(ctx);
        return NULL;
    }
    
    return ctx;
}

#define IMPLEMENT_OMAC_NEWCTX_FN(name) \
static OSSL_FUNC_mac_newctx_fn name##_newctx;            \
static void *name##_newctx(void *provctx)                \
{                                                        \
    return gost_omac_newctx(provctx, &name##_acpkm_mac); \
}

static void gost_omac_freectx(void *vmctx)
{
    gost_omac_ctx *ctx = (gost_omac_ctx *)vmctx;
    if (ctx != NULL) {
        EVP_CIPHER_CTX_free(ctx->cmac.actx);
        EVP_CIPHER_CTX_free(ctx->cmac.cctx);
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

    *ret = *ctx; /* copy the context */
    ret->cmac.actx = NULL;
    ret->cmac.cctx = NULL;

    if (ctx->cmac.actx != NULL) {
        ret->cmac.actx = EVP_CIPHER_CTX_dup(ctx->cmac.actx);
        if (ret->cmac.actx == NULL) {
            gost_omac_freectx(ret);
            return NULL;
        }
    }

    if (ctx->cmac.cctx != NULL) {
        ret->cmac.cctx = EVP_CIPHER_CTX_dup(ctx->cmac.cctx);
        if (ret->cmac.cctx == NULL) {
            gost_omac_freectx(ret);
            return NULL;
        }
    }

    return ret;
}

/* mac context initialization functions */
static int gost_omac_cbc_init(gost_omac_ctx *mctx)
{
    CMAC_ACPKM_CTX *ctx = &mctx->cmac;
    EVP_CIPHER *cipher = NULL;
    unsigned int padding = EVP_NO_PADDING;

    OSSL_PARAM params[] = {
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, &padding),
        OSSL_PARAM_END
    };
    
    if (EVP_CIPHER_CTX_get0_cipher(ctx->cctx) == NULL) {
        cipher = EVP_CIPHER_fetch(NULL, mctx->alg->cipher, NULL);
        if (cipher == NULL) {
            GOST_error(GOST_R_CIPHER_NOT_FOUND);
            return OSSL_ERR;
        }
    }

    /* set CBC key to K^1 */
    if (!EVP_EncryptInit_ex2(ctx->cctx, cipher, ctx->km, zero_iv, params))
        return OSSL_ERR;

    EVP_CIPHER_free(cipher);
    return OSSL_OK;
}

static int gost_omac_acpkm_init(gost_omac_ctx *mctx)
{
    CMAC_ACPKM_CTX *ctx = &mctx->cmac;
    const char *acpkm_cipher_name = NULL;
    const unsigned char *iv = NULL;
    EVP_CIPHER *cipher = NULL;
    unsigned int mesh = (unsigned int)ctx->acpkm_t;
    OSSL_PARAM mesh_params[] = {
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_KEY_MESH, &mesh),
        OSSL_PARAM_END
    };
    OSSL_PARAM *params = mesh ? mesh_params : NULL;

    switch (mctx->alg->nid) {
    case NID_id_tc26_cipher_gostr3412_2015_magma_ctracpkm_omac:
        acpkm_cipher_name = SN_magma_ctr_acpkm;
        iv = acpkm_iv + 4; /* magma-ctr-acpkm takes a 32-bit (4-byte) iv */
        break;
    case NID_id_tc26_cipher_gostr3412_2015_kuznyechik_ctracpkm_omac:
        acpkm_cipher_name = SN_kuznyechik_ctr_acpkm;
        iv = acpkm_iv; /* kuznyechik-ctr-acpkm takes a 64-bit (8-byte) iv */
        break;
    default:
        GOST_error(GOST_R_CIPHER_NOT_FOUND);
        return OSSL_ERR;
    }

    cipher = EVP_CIPHER_fetch(NULL, acpkm_cipher_name, NULL);
    if (cipher == NULL) {
        GOST_error(GOST_R_CIPHER_NOT_FOUND);
        return OSSL_ERR;
    }

    /* initialize acpkm cipher context */
    if (!EVP_EncryptInit_ex2(ctx->actx, cipher, mctx->key, iv, params)) {
        EVP_CIPHER_free(cipher);
        return OSSL_ERR;
    }

    /* Generate first key material (K^1 || K^1_1) */
    if (!EVP_Cipher(ctx->actx, ctx->km, zero_iv,
                    GOST_MAC_KEYLEN + mctx->alg->block_size))
        return OSSL_ERR;

    EVP_CIPHER_free(cipher);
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

    ctx->cmac.count = 0;
    ctx->cmac.num = 0;
    ctx->started = 0;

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

    /* Deliberately NOT deriving cmac.km / keying actx+cctx here -- see
     * the comment on gost_omac_ctx::started. gost_omac_start() below
     * does that lazily, on the first real update()/final(), by which
     * point a caller's EVP_MAC_init()-then-EVP_MAC_CTX_set_params()
     * sequence has had a chance to finish. */
    return OSSL_OK;
}

/* Actually derive cmac.km and key actx/cctx from it -- deferred out of
 * gost_omac_init_ctx() (see gost_omac_ctx::started) until the first
 * byte is genuinely about to be processed, so that any "section-size"/
 * "cipher-key-mesh" set via a post-init EVP_MAC_CTX_set_params() call
 * is already in cmac.section_size/cmac.acpkm_t by the time it matters. */
static int gost_omac_start(gost_omac_ctx *ctx)
{
    if (ctx->started)
        return OSSL_OK;

    /* initialize acpkm cipher context first */
    if (!gost_omac_acpkm_init(ctx))
        return OSSL_ERR;

    /* initialize cbc cipher context */
    if (!gost_omac_cbc_init(ctx))
        return OSSL_ERR;

    ctx->started = 1;
    return OSSL_OK;
}

static int gost_omac_mesh(gost_omac_ctx *mctx)
{
    if (mctx->cmac.num < mctx->cmac.section_size)
        return 1;

    mctx->cmac.num = 0;

    if (!EVP_Cipher(mctx->cmac.actx, mctx->cmac.km, zero_iv,
                    GOST_MAC_KEYLEN + mctx->alg->block_size))
        return 0;

    /* Restart cbc with new key */
    if (!EVP_EncryptInit_ex2(mctx->cmac.cctx, NULL,
                             mctx->cmac.km, NULL, NULL))
        return 0;

    return 1;
}

static int gost_omac_update(void *vmctx, const unsigned char *in, size_t inl)
{
    gost_omac_ctx *ctx = (gost_omac_ctx *)vmctx;
    unsigned char *buf, *last;
    unsigned int i, block_size;

    if (ctx == NULL || ctx->cmac.cctx == NULL || in == NULL)
        return OSSL_ERR;

    if (!ctx->key_set) {
        GOST_error(GOST_R_MAC_KEY_NOT_SET);
        return OSSL_ERR;
    }

    if (!gost_omac_start(ctx))
        return OSSL_ERR;

    buf = ctx->cmac.temp;
    last = ctx->cmac.last;
    block_size = ctx->alg->block_size;
 
    /* process partial block if any */
    if (ctx->cmac.count) {
        for (i = ctx->cmac.count; i < block_size && inl > 0;
             i++, in++, inl--) {
            last[i] = *in;
        }
        if (i == block_size && inl > 0) {
            /* encrypt last block */
            if (!gost_omac_mesh(ctx))
                return OSSL_ERR;
            if (!EVP_Cipher(ctx->cmac.cctx, buf, last, block_size))
                return OSSL_ERR;
            ctx->cmac.num += block_size;
            ctx->cmac.count = 0;
        } else {
            ctx->cmac.count = i;
            return OSSL_OK;
        }
    }

    while (inl > block_size) {
        if (!gost_omac_mesh(ctx))
            return OSSL_ERR;
        if (!EVP_Cipher(ctx->cmac.cctx, buf, in, block_size))
            return OSSL_ERR;

        inl -= block_size;
        in += block_size;
        ctx->cmac.num += block_size;
    }

    /* Copy any data left to last block buffer */
    memcpy(last, in, inl);
    ctx->cmac.count = inl;
    return OSSL_OK;
}

/* Make temporary keys K1 and K2 */
static void make_kn(const unsigned char *l, size_t bl, unsigned char *out)
{
    unsigned char fixup = (bl == 16) ? 0x87 : 0x1b;
    size_t i;
    if (bl == 0)
        return; /* error */

    /* shift block to left, including carry */
    for (i = 0; i < bl - 1; i++) {
        out[i] = l[i] << 1 | l[i + 1] >> 7;
    }

    /* last byte processing */
    out[bl - 1] = (l[bl - 1] << 1);

    /* if MSB set fixup with R */
    if (l[0] & 0x80)
        out[bl - 1] ^= fixup;
}

static int gost_omac_final(void *vmctx,
                           unsigned char *out, size_t *outlen,
                           size_t outsize)
{
    gost_omac_ctx *ctx = (gost_omac_ctx *)vmctx;
    unsigned char *k1, k2[MAX_GOST_OMAC_ACPKM_SIZE];
    unsigned char *buf, *last;
    unsigned int i, block_size;

    if (ctx == NULL)
        return OSSL_ERR;

    /* put info about the MAC size */
    if (outlen != NULL)
        *outlen = ctx->mac_size;

    if (out == NULL)
        return OSSL_OK;

    if (!gost_omac_start(ctx))
        return OSSL_ERR;

    if (ctx->cmac.count == 0)
        return OSSL_ERR; /* no data to finalize */

    if (outsize < ctx->mac_size)
        return OSSL_ERR;

    buf = ctx->cmac.temp;
    last = ctx->cmac.last;
    block_size = ctx->alg->block_size;

    /* process last block */
    if (!gost_omac_mesh(ctx))
        return OSSL_ERR;

    /* Keys k1 and k2 */
    k1 = ctx->cmac.km + GOST_MAC_KEYLEN;
    make_kn(k1, block_size, k2);

    if (ctx->cmac.count == block_size) {
        /* last block complete */
        for (i = 0; i < block_size; i++)
            last[i] ^= k1[i];
    } else {
        /* last block not complete */
        for (i = 0; i < ctx->cmac.count; i++)
            last[i] ^= k2[i];
        last[i] = 0x80 ^ k2[i];
        for (i++; i < block_size; i++)
            last[i] = k2[i];
    }

    if (!EVP_Cipher(ctx->cmac.cctx, buf, last, block_size)) {
        return OSSL_ERR;
    }
    memcpy(out, buf, ctx->mac_size);
    return OSSL_OK;
}

typedef void (*fptr_t)(void);
#define IMPLEMENT_OMAC_FUNCTIONS(name)                                  \
    IMPLEMENT_OMAC_NEWCTX_FN(name)                                      \
    IMPLEMENT_OMAC_GET_PARAMS(name)                                     \
    const OSSL_DISPATCH name##_ctracpkm_mac_functions[] = {             \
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

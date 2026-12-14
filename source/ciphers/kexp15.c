/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * "magma-kexp15" / "kuznyechik-kexp15": OSSL_OP_CIPHER, WRAP mode.
 *
 * KExp15/KImp15 (R 1323565.1.020-2018 6.4.5, source/asymciphers/keyexpimp.c) as an EVP_CIPH_WRAP_MODE provider cipher,
 * named by the OIDs id-gostr3412-2015-{magma,kuznyechik}-wrap-kexp15.
 *
 * Key: the 64-octet KEG output, mac_key || cipher_key (the same layout as
 * gost-engine's magma-kexp15/kuznyechik-kexp15 ciphers and as
 * asymciphers/a_cipher.c uses for KeyTransRecipientInfo).
 * IV: n/2 octets (4 for Magma, 8 for Kuznyechik). For CMS (Р 1323565.1.025-2019
 * 8.4.1) it is the tail of the 32-octet UKM, ukm[24..24+n/2), so the UKM itself
 * is accepted as the "ukm" ctx param as well -- crypto/cms/cms_prov.c in the
 * patched tree passes KeyAgreeRecipientInfo.ukm to any wrap cipher declaring
 * it.
 *
 * Wrap: 32-octet CEK in, KExp15 output out (CEK || MAC encrypted,
 * 32 + n octets). Unwrap: the reverse, the MAC is verified.
 *
 * Used by CMS KeyAgreeRecipientInfo when keyEncryptionAlgorithm is
 * {id-gostr3412-2015-*-wrap-kexp15, GostR3410-12-KEG-Parameters}
 * (exchange/keyexch.c), driven by crypto/cms/cms_kari.c's cms_kek_cipher()
 * the same way as ciphers/keywrap.c: init without a key, "ukm" param, init
 * with the derived key (iv == NULL leaves the IV as is), then a probing and a
 * real update(); final() is never called.
 */

#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <gost/errors.h>
#include <gost/provider.h>
#include <gost/keyexpimp.h>

typedef struct {
    PROVIDER_CTX *provctx;
    const GOST_keyexp_scheme *alg;      /* magma-ctr or grasshopper-ctr */
    unsigned char key[GOST_KEG_EXPKEYS_LEN];
    int key_set;
    unsigned char iv[GOST_KEXP15_NONCE_TAIL_LEN];
    int iv_set;
    int encrypt;
} GOST_KEXP15_CTX;

static OSSL_FUNC_cipher_newctx_fn gost_magma_kexp15_newctx;
static OSSL_FUNC_cipher_newctx_fn gost_kuznyechik_kexp15_newctx;
static OSSL_FUNC_cipher_freectx_fn gost_kexp15_freectx;
static OSSL_FUNC_cipher_dupctx_fn gost_kexp15_dupctx;
static OSSL_FUNC_cipher_encrypt_init_fn gost_kexp15_einit;
static OSSL_FUNC_cipher_decrypt_init_fn gost_kexp15_dinit;
static OSSL_FUNC_cipher_update_fn gost_kexp15_update;
static OSSL_FUNC_cipher_final_fn gost_kexp15_final;
static OSSL_FUNC_cipher_get_params_fn gost_magma_kexp15_get_params;
static OSSL_FUNC_cipher_get_params_fn gost_kuznyechik_kexp15_get_params;
static OSSL_FUNC_cipher_gettable_params_fn gost_kexp15_gettable_params;
static OSSL_FUNC_cipher_get_ctx_params_fn gost_kexp15_get_ctx_params;
static OSSL_FUNC_cipher_set_ctx_params_fn gost_kexp15_set_ctx_params;
static OSSL_FUNC_cipher_gettable_ctx_params_fn gost_kexp15_gettable_ctx_params;
static OSSL_FUNC_cipher_settable_ctx_params_fn gost_kexp15_settable_ctx_params;

static void *gost_kexp15_newctx(void *provctx, int cipher_nid)
{
    GOST_KEXP15_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

    if (ctx == NULL)
        return NULL;
    ctx->provctx = (PROVIDER_CTX *)provctx;
    ctx->alg = gost_keyexp_scheme(cipher_nid);
    return ctx;
}

static void *gost_magma_kexp15_newctx(void *provctx)
{
    return gost_kexp15_newctx(provctx, NID_magma_ctr);
}

static void *gost_kuznyechik_kexp15_newctx(void *provctx)
{
    return gost_kexp15_newctx(provctx, NID_grasshopper_ctr);
}

static void gost_kexp15_freectx(void *vctx)
{
    if (vctx != NULL)
        OPENSSL_clear_free(vctx, sizeof(GOST_KEXP15_CTX));
}

static void *gost_kexp15_dupctx(void *vctx)
{
    GOST_KEXP15_CTX *ctx = (GOST_KEXP15_CTX *)vctx;

    return ctx == NULL ? NULL : OPENSSL_memdup(ctx, sizeof(*ctx));
}

static const OSSL_PARAM *gost_kexp15_gettable_params(void *provctx)
{
    static const OSSL_PARAM gettable[] = {
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_END
    };

    (void)provctx;
    return gettable;
}

static int gost_kexp15_get_params(OSSL_PARAM params[], int cipher_nid)
{
    const GOST_keyexp_scheme *alg = gost_keyexp_scheme(cipher_nid);
    OSSL_PARAM *p;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_MODE);
    if (p != NULL && !OSSL_PARAM_set_uint(p, EVP_CIPH_WRAP_MODE))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, GOST_KEG_EXPKEYS_LEN))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, alg->nonce_len))
        return OSSL_ERR;

    /*
     * Not a real block size: the legacy int-based EVP_CipherUpdate() used by
     * cms_kek_cipher() assumes an output buffer of inl + block_size, and wrap
     * grows the CEK by the MAC (up to 16 octets), see ciphers/keywrap.c.
     */
    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_BLOCK_SIZE);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, GOST_KEXP15_MAX_MAC_LEN))
        return OSSL_ERR;

    return OSSL_OK;
}

static int gost_magma_kexp15_get_params(OSSL_PARAM params[])
{
    return gost_kexp15_get_params(params, NID_magma_ctr);
}

static int gost_kuznyechik_kexp15_get_params(OSSL_PARAM params[])
{
    return gost_kexp15_get_params(params, NID_grasshopper_ctr);
}

static const OSSL_PARAM *gost_kexp15_gettable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM gettable[] = {
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
        OSSL_PARAM_END
    };

    (void)cctx;
    (void)provctx;
    return gettable;
}

static const OSSL_PARAM *gost_kexp15_settable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM settable[] = {
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_UKM, NULL, 0),
        OSSL_PARAM_END
    };

    (void)cctx;
    (void)provctx;
    return settable;
}

static int gost_kexp15_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    GOST_KEXP15_CTX *ctx = (GOST_KEXP15_CTX *)vctx;
    OSSL_PARAM *p;

    if (ctx == NULL)
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, GOST_KEG_EXPKEYS_LEN))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->alg->nonce_len))
        return OSSL_ERR;

    return OSSL_OK;
}

static int gost_kexp15_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    GOST_KEXP15_CTX *ctx = (GOST_KEXP15_CTX *)vctx;
    const OSSL_PARAM *p;

    if (ctx == NULL)
        return OSSL_ERR;

    /* The 32-octet UKM; the IV is its tail (Р 1323565.1.025-2019 8.4.1) */
    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_UKM);
    if (p != NULL) {
        const void *ukm = NULL;
        size_t ukmlen = 0;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &ukm, &ukmlen))
            return OSSL_ERR;
        if (ukmlen != ctx->alg->ukm_len) {
            GOST_error(GOST_R_UKM_NOT_SET);
            return OSSL_ERR;
        }
        memcpy(ctx->iv, (const unsigned char *)ukm + ukmlen
               - GOST_KEXP15_NONCE_TAIL_LEN, ctx->alg->nonce_len);
        ctx->iv_set = 1;
    }

    return OSSL_OK;
}

static int gost_kexp15_init(void *vctx, int enc,
                            const unsigned char *key, size_t keylen,
                            const unsigned char *iv, size_t ivlen,
                            const OSSL_PARAM params[])
{
    GOST_KEXP15_CTX *ctx = (GOST_KEXP15_CTX *)vctx;

    if (ctx == NULL || ctx->alg == NULL)
        return OSSL_ERR;
    ctx->encrypt = enc;

    if (gost_kexp15_set_ctx_params(vctx, params) != OSSL_OK)
        return OSSL_ERR;

    /* NULL means "leave as is", see the file-level comment */
    if (iv != NULL) {
        if (ivlen != ctx->alg->nonce_len) {
            GOST_error(GOST_R_INVALID_IV_LENGTH);
            return OSSL_ERR;
        }
        memcpy(ctx->iv, iv, ivlen);
        ctx->iv_set = 1;
    }

    if (key != NULL) {
        if (keylen != GOST_KEG_EXPKEYS_LEN) {
            GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
            return OSSL_ERR;
        }
        memcpy(ctx->key, key, keylen);
        ctx->key_set = 1;
    }

    return OSSL_OK;
}

static int gost_kexp15_einit(void *vctx,
                             const unsigned char *key, size_t keylen,
                             const unsigned char *iv, size_t ivlen,
                             const OSSL_PARAM params[])
{
    return gost_kexp15_init(vctx, 1, key, keylen, iv, ivlen, params);
}

static int gost_kexp15_dinit(void *vctx,
                             const unsigned char *key, size_t keylen,
                             const unsigned char *iv, size_t ivlen,
                             const OSSL_PARAM params[])
{
    return gost_kexp15_init(vctx, 0, key, keylen, iv, ivlen, params);
}

/* out == NULL probes the output length, as the stock key wrap ciphers do */
static int gost_kexp15_update(void *vctx,
                              unsigned char *out, size_t *outl, size_t outsize,
                              const unsigned char *in, size_t inl)
{
    GOST_KEXP15_CTX *ctx = (GOST_KEXP15_CTX *)vctx;
    const GOST_keyexp_scheme *alg;
    size_t wrapped_len;

    if (ctx == NULL || outl == NULL) {
        GOST_error(ERR_R_PASSED_NULL_PARAMETER);
        return OSSL_ERR;
    }
    alg = ctx->alg;
    wrapped_len = GOST_CEK_LEN + alg->mac_len;

    if (!ctx->key_set || !ctx->iv_set) {
        GOST_error(GOST_R_KEY_IS_NOT_INITIALIZED);
        return OSSL_ERR;
    }

    if (out == NULL) {
        *outl = ctx->encrypt ? wrapped_len : GOST_CEK_LEN;
        return OSSL_OK;
    }

    if (ctx->encrypt) {
        if (inl != GOST_CEK_LEN) {
            GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
            return OSSL_ERR;
        }
        if (outsize < wrapped_len) {
            GOST_error(GOST_R_OUTPUT_BUFFER_TOO_SMALL);
            return OSSL_ERR;
        }
        *outl = outsize;
        if (!gost_kexp15(in, inl, alg->cipher_nid,
                         ctx->key + GOST_KEG_CIPHER_KEY_OFFSET, alg->mac_nid,
                         ctx->key + GOST_KEG_MAC_KEY_OFFSET,
                         ctx->iv, alg->nonce_len, out, outl))
            return OSSL_ERR;
        return OSSL_OK;
    }

    if (inl != wrapped_len) {
        GOST_error(GOST_R_ERROR_PARSING_KEY_TRANSPORT_INFO);
        return OSSL_ERR;
    }
    if (outsize < GOST_CEK_LEN) {
        GOST_error(GOST_R_OUTPUT_BUFFER_TOO_SMALL);
        return OSSL_ERR;
    }
    if (!gost_kimp15(in, inl, alg->cipher_nid,
                     ctx->key + GOST_KEG_CIPHER_KEY_OFFSET, alg->mac_nid,
                     ctx->key + GOST_KEG_MAC_KEY_OFFSET,
                     ctx->iv, alg->nonce_len, out))
        return OSSL_ERR;
    *outl = GOST_CEK_LEN;
    return OSSL_OK;
}

static int gost_kexp15_final(void *vctx, unsigned char *out, size_t *outl,
                             size_t outsize)
{
    (void)vctx;
    (void)out;
    (void)outsize;

    /* The whole wrap/unwrap happens in update(), see ciphers/keywrap.c */
    if (outl == NULL)
        return OSSL_ERR;
    *outl = 0;
    return OSSL_OK;
}

typedef void (*fptr_t)(void);
#define GOST_KEXP15_FUNCTIONS(name)                                           \
const OSSL_DISPATCH gost_##name##_kexp15_functions[] = {                      \
    { OSSL_FUNC_CIPHER_NEWCTX, (fptr_t)gost_##name##_kexp15_newctx },        \
    { OSSL_FUNC_CIPHER_FREECTX, (fptr_t)gost_kexp15_freectx },               \
    { OSSL_FUNC_CIPHER_DUPCTX, (fptr_t)gost_kexp15_dupctx },                 \
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT, (fptr_t)gost_kexp15_einit },            \
    { OSSL_FUNC_CIPHER_DECRYPT_INIT, (fptr_t)gost_kexp15_dinit },            \
    { OSSL_FUNC_CIPHER_UPDATE, (fptr_t)gost_kexp15_update },                 \
    { OSSL_FUNC_CIPHER_FINAL, (fptr_t)gost_kexp15_final },                   \
    { OSSL_FUNC_CIPHER_GET_PARAMS, (fptr_t)gost_##name##_kexp15_get_params },\
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS, (fptr_t)gost_kexp15_gettable_params },\
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS, (fptr_t)gost_kexp15_get_ctx_params }, \
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS, (fptr_t)gost_kexp15_set_ctx_params }, \
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS,                                  \
      (fptr_t)gost_kexp15_gettable_ctx_params },                             \
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS,                                  \
      (fptr_t)gost_kexp15_settable_ctx_params },                             \
    OSSL_DISPATCH_END                                                        \
}

GOST_KEXP15_FUNCTIONS(magma);
GOST_KEXP15_FUNCTIONS(kuznyechik);

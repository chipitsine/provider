/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Provider key encoders (OSSL_OP_ENCODER): GOST_KEY ->
 * DER/PEM/text, on top of codecs.c
 */

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/core_object.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/x509.h>   /* PKCS8_PRIV_KEY_INFO */
#include <gost/errors.h>
#include <gost/provider.h>
#include "encode_local.h"

/* Algorithm name constants for initializing OSSL_ALGORITHM */
#define ALG_NAME_GOST2001      \
    SN_id_GostR3410_2001 ":"   \
    LN_id_GostR3410_2001 ":"   \
    OID_id_GostR3410_2001

#define ALG_NAME_GOST2001DH    \
    SN_id_GostR3410_2001DH ":" \
    LN_id_GostR3410_2001DH ":" \
    OID_id_GostR3410_2001DH

#define ALG_NAME_GOST2012_256  \
    SN_id_GostR3410_2012_256 ":" \
    LN_id_GostR3410_2012_256 ":" \
    OID_id_GostR3410_2012_256

#define ALG_NAME_GOST2012_512  \
    SN_id_GostR3410_2012_512 ":" \
    LN_id_GostR3410_2012_512 ":" \
    OID_id_GostR3410_2012_512

typedef struct {
    PROVIDER_CTX *provctx;
    EVP_CIPHER *cipher;  /* set only when PrivateKeyInfo encryption was requested */
    int save_parameters; /* for the future */
} GOST_ENCODER_CTX;

/*
 * Forward declarations of all generic OSSL_DISPATCH functions, to make sure
 * they are correctly defined further down.  For the algorithm specific ones
 * MAKE_FUNCTIONS() does it for us.
 */
static OSSL_FUNC_encoder_newctx_fn encoder_newctx;
static OSSL_FUNC_encoder_freectx_fn encoder_freectx;
static OSSL_FUNC_encoder_settable_ctx_params_fn encoder_settable_ctx_params;
static OSSL_FUNC_encoder_set_ctx_params_fn encoder_set_ctx_params;
static OSSL_FUNC_encoder_encode_fn der_private_encoder_encode;
static OSSL_FUNC_encoder_encode_fn der_public_encoder_encode;
static OSSL_FUNC_encoder_encode_fn der_params_encoder_encode;
static OSSL_FUNC_encoder_encode_fn pem_private_encoder_encode;
static OSSL_FUNC_encoder_encode_fn pem_public_encoder_encode;
static OSSL_FUNC_encoder_encode_fn pem_params_encoder_encode;
static OSSL_FUNC_decoder_does_selection_fn private_encoder_does_selection;
static OSSL_FUNC_decoder_does_selection_fn public_encoder_does_selection;
static OSSL_FUNC_decoder_does_selection_fn params_encoder_does_selection;
static OSSL_FUNC_encoder_encode_fn text_encoder_encode;

static void *encoder_newctx(void *provctx)
{
    GOST_ENCODER_CTX *ctx;

    if (provctx == NULL)
        return NULL;

    ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx != NULL) {
        ctx->provctx = (PROVIDER_CTX *)provctx;
    }

    return ctx;
}

static void encoder_freectx(void *vctx)
{
    GOST_ENCODER_CTX *ctx = (GOST_ENCODER_CTX *)vctx;

    if (ctx != NULL)
        EVP_CIPHER_free(ctx->cipher);
    OPENSSL_free(vctx);
}

static const OSSL_PARAM *encoder_settable_ctx_params(void *provctx)
{
    static const OSSL_PARAM settable_ctx_params[] = {
        OSSL_PARAM_int(OSSL_ENCODER_PARAM_SAVE_PARAMETERS, NULL),
        OSSL_PARAM_utf8_string(OSSL_ENCODER_PARAM_CIPHER, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_ENCODER_PARAM_PROPERTIES, NULL, 0),
        OSSL_PARAM_END
    };

    (void)provctx;
    return settable_ctx_params;
}

static int encoder_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    GOST_ENCODER_CTX *ctx = (GOST_ENCODER_CTX *)vctx;
    const OSSL_PARAM *p;

    if (ctx == NULL)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate_const(params, OSSL_ENCODER_PARAM_SAVE_PARAMETERS);
    if (p != NULL && !OSSL_PARAM_get_int(p, &ctx->save_parameters))
        return OSSL_ERR;

    p = OSSL_PARAM_locate_const(params, OSSL_ENCODER_PARAM_CIPHER);
    if (p != NULL) {
        const char *ciphername = NULL;
        const char *props = NULL;
        const OSSL_PARAM *pprops;

        if (!OSSL_PARAM_get_utf8_string_ptr(p, &ciphername))
            return OSSL_ERR;

        pprops = OSSL_PARAM_locate_const(params, OSSL_ENCODER_PARAM_PROPERTIES);
        if (pprops != NULL && !OSSL_PARAM_get_utf8_string_ptr(pprops, &props))
            return OSSL_ERR;

        EVP_CIPHER_free(ctx->cipher);
        ctx->cipher = NULL;
        if (ciphername != NULL && ciphername[0] != '\0') {
            /*
             * The application's choice: fetched in the child library
             * context (provider.c), so it may come from any provider the
             * application loaded, e.g. aes-256-cbc from "default".
             * The properties are for the cipher only
             * (OSSL_ENCODER_CTX_set_cipher(3)): PBKDF2 and its PRF are
             * fetched without them, as OpenSSL's own encoder does
             * (key2any, PKCS8_encrypt_ex(..., NULL)).
             */
            ctx->cipher = EVP_CIPHER_fetch(ctx->provctx->libctx, ciphername, props);
            if (ctx->cipher == NULL)
                return OSSL_ERR;
        }
    }

    return OSSL_OK;
}

static int write_private_key_info(GOST_ENCODER_CTX *ctx, BIO *out,
                                  PKCS8_PRIV_KEY_INFO *p8,
                                  OSSL_PASSPHRASE_CALLBACK *cb, void *cbarg,
                                  int pem)
{
    int ret = OSSL_ERR;

    if (ctx->cipher == NULL) {
        if (pem) {
            unsigned char *der = NULL;
            int derlen = i2d_PKCS8_PRIV_KEY_INFO(p8, &der);

            if (derlen > 0
                && PEM_write_bio(out, "PRIVATE KEY", "", der, derlen))
                ret = OSSL_OK;
            OPENSSL_free(der);
        } else {
            ret = i2d_PKCS8_PRIV_KEY_INFO_bio(out, p8) > 0 ? OSSL_OK : OSSL_ERR;
        }
        return ret;
    }

    ret = gost_encrypt_p8_bio(out, p8, ctx->cipher,
                              ctx->provctx->libctx, cb, cbarg, pem);

    return ret;
}

static int private_encoder_does_selection(void *vctx, int selection)
{
    (void)vctx;
    return (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;
}

static int public_encoder_does_selection(void *vctx, int selection)
{
    (void)vctx;
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY)
        return 0;
    return (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0;
}

static int params_encoder_does_selection(void *vctx, int selection)
{
    (void)vctx;
    if (selection & OSSL_KEYMGMT_SELECT_KEYPAIR)
        return 0;
    return (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) != 0;
}

static const GOST_KEY *encoder_get_key(const void *obj_raw,
                                       const OSSL_PARAM obj_abstract[])
{
    const OSSL_PARAM *p;
    const unsigned char *reference = NULL;
    size_t reference_sz = 0;
    GOST_KEY *key = NULL;

    if (obj_raw != NULL)
        return (const GOST_KEY *)obj_raw;

    if (obj_abstract == NULL)
        return NULL;

    p = OSSL_PARAM_locate_const(obj_abstract, OSSL_OBJECT_PARAM_REFERENCE);
    if (p == NULL)
        return NULL;

    if (!OSSL_PARAM_get_octet_string_ptr(p, (const void **)&reference,
                                         &reference_sz))
        return NULL;

    if (reference == NULL || reference_sz != sizeof(key))
        return NULL;

    memcpy(&key, reference, sizeof(key));
    return key;
}

static int der_private_encoder_encode(void *vctx, OSSL_CORE_BIO *cout,
                                      const void *obj_raw,
                                      const OSSL_PARAM obj_abstract[],
                                      int selection,
                                      OSSL_PASSPHRASE_CALLBACK *cb,
                                      void *cbarg)
{
    GOST_ENCODER_CTX *ctx = (GOST_ENCODER_CTX *)vctx;
    const GOST_KEY *key;
    PKCS8_PRIV_KEY_INFO *p8;
    BIO *bio;
    int ret;

    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) == 0)
        return OSSL_OK;

    if (ctx == NULL || ctx->provctx == NULL || cout == NULL)
        return OSSL_ERR;

    key = encoder_get_key(obj_raw, obj_abstract);
    if (key == NULL)
        return OSSL_ERR;

    p8 = gost_ec_priv_encode_p8(key);
    if (p8 == NULL)
        return OSSL_ERR;

    bio = BIO_new_from_core_bio(ctx->provctx->libctx, cout);
    if (bio == NULL) {
        PKCS8_PRIV_KEY_INFO_free(p8);
        return OSSL_ERR;
    }

    ret = write_private_key_info(ctx, bio, p8, cb, cbarg, 0);
    BIO_free(bio);
    PKCS8_PRIV_KEY_INFO_free(p8);
    return ret;
}

static int der_public_encoder_encode(void *vctx, OSSL_CORE_BIO *cout,
                                     const void *obj_raw,
                                     const OSSL_PARAM obj_abstract[],
                                     int selection,
                                     OSSL_PASSPHRASE_CALLBACK *cb,
                                     void *cbarg)
{
    GOST_ENCODER_CTX *ctx = (GOST_ENCODER_CTX *)vctx;
    const GOST_KEY *key;
    BIO *bio;
    int ret;

    (void)cb;
    (void)cbarg;

    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) == 0)
        return OSSL_OK;

    if (ctx == NULL || ctx->provctx == NULL || cout == NULL)
        return OSSL_ERR;

    key = encoder_get_key(obj_raw, obj_abstract);
    if (key == NULL)
        return OSSL_ERR;

    bio = BIO_new_from_core_bio(ctx->provctx->libctx, cout);
    if (bio == NULL)
        return OSSL_ERR;

    ret = gost_ec_pub_encode_bio(key, bio);
    BIO_free(bio);
    return ret;
}

static int der_params_encoder_encode(void *vctx, OSSL_CORE_BIO *cout,
                                     const void *obj_raw,
                                     const OSSL_PARAM obj_abstract[],
                                     int selection,
                                     OSSL_PASSPHRASE_CALLBACK *cb,
                                     void *cbarg)
{
    GOST_ENCODER_CTX *ctx = (GOST_ENCODER_CTX *)vctx;
    const GOST_KEY *key;
    BIO *bio;
    int ret;

    (void)cb;
    (void)cbarg;

    if ((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) == 0)
        return OSSL_OK;

    if (ctx == NULL || ctx->provctx == NULL || cout == NULL)
        return OSSL_ERR;

    key = encoder_get_key(obj_raw, obj_abstract);
    if (key == NULL)
        return OSSL_ERR;

    bio = BIO_new_from_core_bio(ctx->provctx->libctx, cout);
    if (bio == NULL)
        return OSSL_ERR;

    ret = gost_ec_param_encode_bio(key, bio);
    BIO_free(bio);
    return ret;
}

/* key, der_encode_fn and pem_name not NULL */
static int pem_encode_from_der(void *vctx,
                               OSSL_CORE_BIO *cout,
                               const GOST_KEY *key,
                               int (*der_encode_fn)(const GOST_KEY *, BIO *),
                               const char *pem_name)
{
    GOST_ENCODER_CTX *ctx = (GOST_ENCODER_CTX *)vctx;
    BIO *out = NULL, *der = NULL;
    int ret = OSSL_ERR;

    if (ctx == NULL || ctx->provctx == NULL || cout == NULL)
        return OSSL_ERR;

    out = BIO_new_from_core_bio(ctx->provctx->libctx, cout);
    if (out == NULL)
        return OSSL_ERR;

    der = BIO_new(BIO_s_mem());
    if (der != NULL) {
        if (der_encode_fn(key, der) == OSSL_OK) {
            const BUF_MEM *buf = NULL;
            if (BIO_get_mem_ptr(der, &buf) > 0 && buf != NULL &&
                buf->data != NULL && buf->length > 0) {
            
                const unsigned char *data = (const unsigned char *)buf->data;
                long datalen = (long)buf->length;
                if (PEM_write_bio(out, pem_name, "", data, datalen))
                    ret = OSSL_OK;
            }
        }
        BIO_free(der);
    }
 
    BIO_free(out);
    return ret;
}

static int pem_private_encoder_encode(void *vctx, OSSL_CORE_BIO *cout,
                                      const void *obj_raw,
                                      const OSSL_PARAM obj_abstract[],
                                      int selection,
                                      OSSL_PASSPHRASE_CALLBACK *cb,
                                      void *cbarg)
{
    GOST_ENCODER_CTX *ctx = (GOST_ENCODER_CTX *)vctx;
    const GOST_KEY *key;
    PKCS8_PRIV_KEY_INFO *p8;
    BIO *bio;
    int ret;

    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) == 0)
        return OSSL_OK;

    if (ctx == NULL || ctx->provctx == NULL || cout == NULL)
        return OSSL_ERR;

    key = encoder_get_key(obj_raw, obj_abstract);
    if (key == NULL)
        return OSSL_ERR;

    p8 = gost_ec_priv_encode_p8(key);
    if (p8 == NULL)
        return OSSL_ERR;

    bio = BIO_new_from_core_bio(ctx->provctx->libctx, cout);
    if (bio == NULL) {
        PKCS8_PRIV_KEY_INFO_free(p8);
        return OSSL_ERR;
    }

    ret = write_private_key_info(ctx, bio, p8, cb, cbarg, 1);
    BIO_free(bio);
    PKCS8_PRIV_KEY_INFO_free(p8);
    return ret;
}

static int pem_public_encoder_encode(void *vctx, OSSL_CORE_BIO *cout,
                                     const void *obj_raw,
                                     const OSSL_PARAM obj_abstract[],
                                     int selection,
                                     OSSL_PASSPHRASE_CALLBACK *cb,
                                     void *cbarg)
{
    const GOST_KEY *key;

    (void)cb;
    (void)cbarg;

    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) == 0)
        return OSSL_OK;

    key = encoder_get_key(obj_raw, obj_abstract);
    if (key == NULL)
        return OSSL_ERR;

    return pem_encode_from_der(vctx, cout, key,
                               gost_ec_pub_encode_bio,
                               "PUBLIC KEY");
}

static int pem_params_encoder_encode(void *vctx, OSSL_CORE_BIO *cout,
                                     const void *obj_raw,
                                     const OSSL_PARAM obj_abstract[],
                                     int selection,
                                     OSSL_PASSPHRASE_CALLBACK *cb,
                                     void *cbarg)
{
    const GOST_KEY *key;

    (void)cb;
    (void)cbarg;

    if ((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) == 0)
        return OSSL_OK;

    key = encoder_get_key(obj_raw, obj_abstract);
    if (key == NULL)
        return OSSL_ERR;

    return pem_encode_from_der(vctx, cout, key,
                               gost_ec_param_encode_bio,
                               "GOST PARAMETERS");
}

static int getflags(int selection) {
    int flags = 0;
    if (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS)
        flags |= KEY_CHECK_PARAMSET;
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY)
        flags |= KEY_CHECK_PUBLIC;
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY)
        flags |= KEY_CHECK_PRIVATE;
    return flags;
}

static int text_encoder_encode(void *vctx, OSSL_CORE_BIO *cout,
                               const void *obj_raw,
                               const OSSL_PARAM obj_abstract[],
                               int selection,
                               OSSL_PASSPHRASE_CALLBACK *cb,
                               void *cbarg)
{
    GOST_ENCODER_CTX *ctx;
    const GOST_KEY *key;
    BIO *bio;
    int flags, ret;

    (void)cb;
    (void)cbarg;

    flags = getflags(selection);
    if (flags == 0)
        return OSSL_OK;

    ctx = (GOST_ENCODER_CTX *)vctx;
    if (ctx == NULL || ctx->provctx == NULL || cout == NULL)
        return OSSL_ERR;

    key = encoder_get_key(obj_raw, obj_abstract);
    if (key == NULL)
        return OSSL_ERR;

    bio = BIO_new_from_core_bio(ctx->provctx->libctx, cout);
    if (bio == NULL)
        return OSSL_ERR;

    ret = gost_ec_param_print(key, bio, flags);
    BIO_free(bio);
    return ret;
}

typedef void (*fptr_t)(void);
#define IMPLEMENT_ENCODER_DISPATCH_FUNCTIONS(name, format) \
static const OSSL_DISPATCH format##_##name##_encoder_functions[] = { \
    { OSSL_FUNC_ENCODER_NEWCTX, (fptr_t)encoder_newctx }, \
    { OSSL_FUNC_ENCODER_FREECTX, (fptr_t)encoder_freectx }, \
    { OSSL_FUNC_ENCODER_SET_CTX_PARAMS, (fptr_t)encoder_set_ctx_params }, \
    { OSSL_FUNC_ENCODER_SETTABLE_CTX_PARAMS, (fptr_t)encoder_settable_ctx_params }, \
    { OSSL_FUNC_ENCODER_DOES_SELECTION, (fptr_t)name##_encoder_does_selection }, \
    { OSSL_FUNC_ENCODER_ENCODE, (fptr_t)format##_##name##_encoder_encode }, \
    OSSL_DISPATCH_END \
}

#define IMPLEMENT_TEXT_ENCODER_DISPATCH_FUNCTIONS(name) \
static const OSSL_DISPATCH text_##name##_encoder_functions[] = { \
    { OSSL_FUNC_ENCODER_NEWCTX, (fptr_t)encoder_newctx }, \
    { OSSL_FUNC_ENCODER_FREECTX, (fptr_t)encoder_freectx }, \
    { OSSL_FUNC_ENCODER_SET_CTX_PARAMS, (fptr_t)encoder_set_ctx_params }, \
    { OSSL_FUNC_ENCODER_SETTABLE_CTX_PARAMS, (fptr_t)encoder_settable_ctx_params }, \
    { OSSL_FUNC_ENCODER_DOES_SELECTION, (fptr_t)name##_encoder_does_selection }, \
    { OSSL_FUNC_ENCODER_ENCODE, (fptr_t)text_encoder_encode }, \
    OSSL_DISPATCH_END \
}

IMPLEMENT_ENCODER_DISPATCH_FUNCTIONS(private, der);
IMPLEMENT_ENCODER_DISPATCH_FUNCTIONS(public, der);
IMPLEMENT_ENCODER_DISPATCH_FUNCTIONS(params, der);
IMPLEMENT_ENCODER_DISPATCH_FUNCTIONS(private, pem);
IMPLEMENT_ENCODER_DISPATCH_FUNCTIONS(public, pem);
IMPLEMENT_ENCODER_DISPATCH_FUNCTIONS(params, pem);
IMPLEMENT_TEXT_ENCODER_DISPATCH_FUNCTIONS(private);
IMPLEMENT_TEXT_ENCODER_DISPATCH_FUNCTIONS(public);
IMPLEMENT_TEXT_ENCODER_DISPATCH_FUNCTIONS(params);

#define ENCODER_TYPE(alg_name, format)                                                 \
    {                                                                                  \
        alg_name, "provider=" PROVIDER_NAME ",output=" #format ",structure=PrivateKeyInfo", \
        format##_private_encoder_functions, NULL                                       \
    },                                                                                 \
    {                                                                                  \
        alg_name, "provider=" PROVIDER_NAME ",output=" #format ",structure=SubjectPublicKeyInfo", \
        format##_public_encoder_functions, NULL                                        \
    },                                                                                 \
    {                                                                                  \
        alg_name, "provider=" PROVIDER_NAME ",output=" #format ",structure=type-specific", \
        format##_params_encoder_functions, NULL                                        \
    }

#define ENCODER(alg_name)        \
    ENCODER_TYPE(alg_name, der), \
    ENCODER_TYPE(alg_name, pem), \
    ENCODER_TYPE(alg_name, text)

const OSSL_ALGORITHM GOST_prov_encoder[] = {
    ENCODER(ALG_NAME_GOST2001),
    ENCODER(ALG_NAME_GOST2001DH),
    ENCODER(ALG_NAME_GOST2012_256),
    ENCODER(ALG_NAME_GOST2012_512),
    { NULL, NULL, NULL, NULL }
};

/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Provider key decoders (OSSL_OP_DECODER): DER/PEM ->
 * GOST_KEY, on top of codecs.c
 */

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/core_object.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <ctype.h>
#include <string.h>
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

static const char *const pem_private_names[] = {
    "PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "GOST PRIVATE KEY",
    NULL
};

static const char *const pem_public_names[] = {
    "PUBLIC KEY",
    "GOST PUBLIC KEY",
    NULL
};

static const char *const pem_params_names[] = {
    "PARAMETERS",
    "GOST PARAMETERS",
    NULL
};

typedef struct {
    PROVIDER_CTX *provctx;
} GOST_DECODER_CTX;

/*
 * Forward declarations of all generic OSSL_DISPATCH functions, to make sure
 * they are correctly defined further down.  For the algorithm specific ones
 * MAKE_FUNCTIONS() does it for us.
 */
static OSSL_FUNC_decoder_newctx_fn decoder_newctx;
static OSSL_FUNC_decoder_freectx_fn decoder_freectx;
static OSSL_FUNC_decoder_does_selection_fn private_decoder_does_selection;
static OSSL_FUNC_decoder_does_selection_fn public_decoder_does_selection;
static OSSL_FUNC_decoder_does_selection_fn params_decoder_does_selection;
static OSSL_FUNC_decoder_decode_fn der_private_decoder_decode;
static OSSL_FUNC_decoder_decode_fn der_public_decoder_decode;
static OSSL_FUNC_decoder_decode_fn pem_private_decoder_decode;
static OSSL_FUNC_decoder_decode_fn pem_public_decoder_decode;

static void *decoder_newctx(void *provctx)
{
    GOST_DECODER_CTX *ctx;

    if (provctx == NULL)
        return NULL;

    ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx != NULL) {
        ctx->provctx = (PROVIDER_CTX *)provctx;
    }

    return ctx;
}

static void decoder_freectx(void *vctx)
{
    OPENSSL_free(vctx);
}

static int private_decoder_does_selection(void *vctx, int selection)
{
    (void)vctx;
    return (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;
}

static int public_decoder_does_selection(void *vctx, int selection)
{
    (void)vctx;
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY)
        return 0;
    return (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0;
}

static int params_decoder_does_selection(void *vctx, int selection)
{
    (void)vctx;
    if (selection & OSSL_KEYMGMT_SELECT_KEYPAIR)
        return 0;
    return (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) != 0;
}

static int decoder_emit_key(OSSL_CALLBACK *data_cb,
                            void *data_cbarg,
                            GOST_KEY **ref)
{
    OSSL_PARAM params[4];
    int object_type = OSSL_OBJECT_PKEY;
    const char *data_type;

    if (data_cb == NULL || ref == NULL || *ref == NULL)
        return OSSL_ERR;

    data_type = OBJ_nid2sn((*ref)->type);
    if (data_type == NULL)
        return OSSL_ERR;

    params[0] = OSSL_PARAM_construct_int(OSSL_OBJECT_PARAM_TYPE, &object_type);
    params[1] = OSSL_PARAM_construct_utf8_string(OSSL_OBJECT_PARAM_DATA_TYPE,
                                                 (char *)data_type, 0);
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_OBJECT_PARAM_REFERENCE,
                                                  ref, sizeof(*ref));
    params[3] = OSSL_PARAM_construct_end();

    return data_cb(params, data_cbarg);
}

static int der_private_decoder_decode(void *vctx, OSSL_CORE_BIO *cbio,
                                      int selection,
                                      OSSL_CALLBACK *data_cb,
                                      void *data_cbarg,
                                      OSSL_PASSPHRASE_CALLBACK *cb,
                                      void *cbarg)
{
    GOST_DECODER_CTX *ctx = (GOST_DECODER_CTX *)vctx;
    GOST_KEY *pkey = NULL;
    BIO *bio = NULL;
    int ret = OSSL_ERR;

    (void)cb;
    (void)cbarg;

    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) == 0)
        return OSSL_OK;

    if (ctx == NULL || ctx->provctx == NULL)
        return OSSL_ERR;

    if (ctx->provctx->libctx == NULL || cbio == NULL)
        return OSSL_ERR;

    bio = BIO_new_from_core_bio(ctx->provctx->libctx, cbio);
    if (bio == NULL)
        return OSSL_ERR;

    pkey = gost_ec_priv_decode_bio(ctx->provctx, bio);
    if (pkey != NULL) {
        ret = decoder_emit_key(data_cb, data_cbarg, &pkey);
        GOST_KEY_free(pkey);
    }

    BIO_free(bio);
    return ret;
}

static int der_public_decoder_decode(void *vctx, OSSL_CORE_BIO *cbio,
                                     int selection,
                                     OSSL_CALLBACK *data_cb,
                                     void *data_cbarg,
                                     OSSL_PASSPHRASE_CALLBACK *cb,
                                     void *cbarg)
{
    GOST_DECODER_CTX *ctx = (GOST_DECODER_CTX *)vctx;
    GOST_KEY *pubkey = NULL;
    BIO *bio = NULL;
    int ret = OSSL_ERR;

    (void)cb;
    (void)cbarg;

    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) == 0)
        return OSSL_OK;

    if (ctx == NULL || ctx->provctx == NULL)
        return OSSL_ERR;

    if (ctx->provctx->libctx == NULL || cbio == NULL)
        return OSSL_ERR;

    bio = BIO_new_from_core_bio(ctx->provctx->libctx, cbio);
    if (bio == NULL)
        return OSSL_ERR;

    pubkey = gost_ec_pub_decode_bio(ctx->provctx, bio);
    if (pubkey != NULL) {
        ret = decoder_emit_key(data_cb, data_cbarg, &pubkey);
        GOST_KEY_free(pubkey);
    }

    BIO_free(bio);
    return ret;
}

static int pem_read_der_block(BIO *bio, const char * const * expected,
                              unsigned char **der, long *derlen)
{
    char *name = NULL;
    char *header = NULL;
    int ret = OSSL_ERR;

    if (bio == NULL || expected == NULL || der == NULL || derlen == NULL)
        return OSSL_ERR;

    *der = NULL;
    *derlen = 0;

    if (PEM_read_bio(bio, &name, &header, der, derlen)) {
        while (*expected != NULL) {
            if (strcmp(name, *expected++) == 0) {
                ret = OSSL_OK;
                break;
            }
        }
        OPENSSL_free(name);
        OPENSSL_free(header);
        if (ret != OSSL_OK) {
            OPENSSL_free(*der);
            *der = NULL;
            *derlen = 0;
        }
    }

    return ret;
}

static int pem_private_decoder_decode(void *vctx, OSSL_CORE_BIO *cbio,
                                      int selection,
                                      OSSL_CALLBACK *data_cb,
                                      void *data_cbarg,
                                      OSSL_PASSPHRASE_CALLBACK *cb,
                                      void *cbarg)
{
    GOST_DECODER_CTX *ctx = (GOST_DECODER_CTX *)vctx;
    BIO *bio = NULL;
    unsigned char *der = NULL;
    long derlen = 0;
    int ret = OSSL_ERR;

    (void)cb;
    (void)cbarg;

    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) == 0)
        return OSSL_OK;

    if (ctx == NULL || ctx->provctx == NULL)
        return OSSL_ERR;

    if (ctx->provctx->libctx == NULL || cbio == NULL)
        return OSSL_ERR;

    bio = BIO_new_from_core_bio(ctx->provctx->libctx, cbio);
    if (bio == NULL)
        return OSSL_ERR;

    if (pem_read_der_block(bio, pem_private_names, &der, &derlen) == OSSL_OK) {
        BIO *der_bio = BIO_new_mem_buf(der, (int)derlen);
        if (der_bio != NULL) {
            GOST_KEY *pkey = gost_ec_priv_decode_bio(ctx->provctx, der_bio);
            if (pkey != NULL) {
                ret = decoder_emit_key(data_cb, data_cbarg, &pkey);
                GOST_KEY_free(pkey);
            }
            BIO_free(der_bio);
        }
        OPENSSL_free(der);
    }

    BIO_free(bio);
    return ret;
}

static int pem_public_decoder_decode(void *vctx, OSSL_CORE_BIO *cbio,
                                     int selection,
                                     OSSL_CALLBACK *data_cb,
                                     void *data_cbarg,
                                     OSSL_PASSPHRASE_CALLBACK *cb,
                                     void *cbarg)
{
    GOST_DECODER_CTX *ctx = (GOST_DECODER_CTX *)vctx;
    BIO *bio = NULL;
    unsigned char *der = NULL;
    long derlen = 0;
    int ret = OSSL_ERR;

    (void)cb;
    (void)cbarg;

    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) == 0)
        return OSSL_OK;

    if (ctx == NULL || ctx->provctx == NULL)
        return OSSL_ERR;

    if (ctx->provctx->libctx == NULL || cbio == NULL)
        return OSSL_ERR;

    bio = BIO_new_from_core_bio(ctx->provctx->libctx, cbio);
    if (bio == NULL)
        return OSSL_ERR;

    if (pem_read_der_block(bio, pem_public_names, &der, &derlen) == OSSL_OK) {
        BIO *der_bio = BIO_new_mem_buf(der, (int)derlen);
        if (der_bio != NULL) {
            GOST_KEY *pubkey = gost_ec_pub_decode_bio(ctx->provctx, der_bio);
            if (pubkey != NULL) {
                ret = decoder_emit_key(data_cb, data_cbarg, &pubkey);
                GOST_KEY_free(pubkey);
            }
            BIO_free(der_bio);
        }
        OPENSSL_free(der);
    }

    BIO_free(bio);
    return ret;
}

static int der_params_decoder_decode_common(void *vctx, OSSL_CORE_BIO *cbio,
                                            int selection,
                                            OSSL_CALLBACK *data_cb,
                                            void *data_cbarg,
                                            int default_key_type)
{
    GOST_DECODER_CTX *ctx = (GOST_DECODER_CTX *)vctx;
    BIO *bio = NULL;
    GOST_KEY *key = NULL;
    int ret = OSSL_ERR;

    if ((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) == 0)
        return OSSL_OK;

    if (ctx == NULL || ctx->provctx == NULL)
        return OSSL_ERR;

    if (ctx->provctx->libctx == NULL || cbio == NULL ||
        (bio = BIO_new_from_core_bio(ctx->provctx->libctx, cbio)) == NULL)
        return OSSL_ERR;

    key = gost_ec_param_decode_bio(ctx->provctx, bio, default_key_type);
    if (key != NULL) {
        ret = decoder_emit_key(data_cb, data_cbarg, &key);
        GOST_KEY_free(key);
    }
        
    BIO_free(bio);
    return ret;
}

static int pem_params_decoder_decode_common(void *vctx, OSSL_CORE_BIO *cbio,
                                            int selection,
                                            OSSL_CALLBACK *data_cb,
                                            void *data_cbarg,
                                            int default_key_type)
{
    GOST_DECODER_CTX *ctx = (GOST_DECODER_CTX *)vctx;
    BIO *bio = NULL;
    unsigned char *der = NULL;
    long derlen = 0;
    int ret = OSSL_ERR;

    if ((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) == 0)
        return OSSL_OK;

    if (ctx == NULL || ctx->provctx == NULL)
        return OSSL_ERR;

    if (ctx->provctx->libctx == NULL || cbio == NULL)
        return OSSL_ERR;

    bio = BIO_new_from_core_bio(ctx->provctx->libctx, cbio);
    if (bio == NULL)
        return OSSL_ERR;

    if (pem_read_der_block(bio, pem_params_names, &der, &derlen) == OSSL_OK) {
        BIO *der_bio = BIO_new_mem_buf(der, (int)derlen);
        if (der_bio != NULL) {
            GOST_KEY *key = gost_ec_param_decode_bio(ctx->provctx, der_bio,
                                                     default_key_type);
            if (key != NULL) {
                ret = decoder_emit_key(data_cb, data_cbarg, &key);
                GOST_KEY_free(key);
            }
            BIO_free(der_bio);
        }
        OPENSSL_free(der);
    }

    BIO_free(bio);
    return ret;
}

#define IMPLEMENT_PARAMS_DECODE_FUNC(name, format, nid)                 \
static OSSL_FUNC_decoder_decode_fn format##_params_##name##_decoder_decode; \
static int format##_params_##name##_decoder_decode(void *vctx, OSSL_CORE_BIO *cbio, \
                                 int selection,                         \
                                 OSSL_CALLBACK *data_cb,                \
                                 void *data_cbarg,                      \
                                 OSSL_PASSPHRASE_CALLBACK *cb,          \
                                 void *cbarg)                           \
{                                                                       \
    (void)cb;                                                           \
    (void)cbarg;                                                        \
    return format##_params_decoder_decode_common(vctx, cbio, selection, \
                                            data_cb, data_cbarg, nid);  \
}

IMPLEMENT_PARAMS_DECODE_FUNC(gost2001, der, NID_id_GostR3410_2001)
IMPLEMENT_PARAMS_DECODE_FUNC(gost2001dh, der, NID_id_GostR3410_2001DH)
IMPLEMENT_PARAMS_DECODE_FUNC(gost2012_256, der, NID_id_GostR3410_2012_256)
IMPLEMENT_PARAMS_DECODE_FUNC(gost2012_512, der, NID_id_GostR3410_2012_512)
IMPLEMENT_PARAMS_DECODE_FUNC(gost2001, pem, NID_id_GostR3410_2001)
IMPLEMENT_PARAMS_DECODE_FUNC(gost2001dh, pem, NID_id_GostR3410_2001DH)
IMPLEMENT_PARAMS_DECODE_FUNC(gost2012_256, pem, NID_id_GostR3410_2012_256)
IMPLEMENT_PARAMS_DECODE_FUNC(gost2012_512, pem, NID_id_GostR3410_2012_512)

typedef void (*fptr_t)(void);

static const OSSL_DISPATCH der_private_decoder_functions[] = {
    { OSSL_FUNC_DECODER_NEWCTX, (fptr_t)decoder_newctx },
    { OSSL_FUNC_DECODER_FREECTX, (fptr_t)decoder_freectx },
    { OSSL_FUNC_DECODER_DOES_SELECTION, (fptr_t)private_decoder_does_selection },
    { OSSL_FUNC_DECODER_DECODE, (fptr_t)der_private_decoder_decode },
    OSSL_DISPATCH_END
};

static const OSSL_DISPATCH pem_private_decoder_functions[] = {
    { OSSL_FUNC_DECODER_NEWCTX, (fptr_t)decoder_newctx },
    { OSSL_FUNC_DECODER_FREECTX, (fptr_t)decoder_freectx },
    { OSSL_FUNC_DECODER_DOES_SELECTION, (fptr_t)private_decoder_does_selection },
    { OSSL_FUNC_DECODER_DECODE, (fptr_t)pem_private_decoder_decode },
    OSSL_DISPATCH_END
};

static const OSSL_DISPATCH der_public_decoder_functions[] = {
    { OSSL_FUNC_DECODER_NEWCTX, (fptr_t)decoder_newctx },
    { OSSL_FUNC_DECODER_FREECTX, (fptr_t)decoder_freectx },
    { OSSL_FUNC_DECODER_DOES_SELECTION, (fptr_t)public_decoder_does_selection },
    { OSSL_FUNC_DECODER_DECODE, (fptr_t)der_public_decoder_decode },
    OSSL_DISPATCH_END
};

static const OSSL_DISPATCH pem_public_decoder_functions[] = {
    { OSSL_FUNC_DECODER_NEWCTX, (fptr_t)decoder_newctx },
    { OSSL_FUNC_DECODER_FREECTX, (fptr_t)decoder_freectx },
    { OSSL_FUNC_DECODER_DOES_SELECTION, (fptr_t)public_decoder_does_selection },
    { OSSL_FUNC_DECODER_DECODE, (fptr_t)pem_public_decoder_decode },
    OSSL_DISPATCH_END
};

#define PARAMS_DECODE_FUNCTIONS(name, format) \
static const OSSL_DISPATCH format##_params_##name##_decoder_functions[] = { \
    { OSSL_FUNC_DECODER_NEWCTX, (fptr_t)decoder_newctx },              \
    { OSSL_FUNC_DECODER_FREECTX, (fptr_t)decoder_freectx },            \
    { OSSL_FUNC_DECODER_DOES_SELECTION, (fptr_t)params_decoder_does_selection }, \
    { OSSL_FUNC_DECODER_DECODE, (fptr_t)format##_params_##name##_decoder_decode },        \
    OSSL_DISPATCH_END \
}

PARAMS_DECODE_FUNCTIONS(gost2001, der);
PARAMS_DECODE_FUNCTIONS(gost2001dh, der);
PARAMS_DECODE_FUNCTIONS(gost2012_256, der);
PARAMS_DECODE_FUNCTIONS(gost2012_512, der);
PARAMS_DECODE_FUNCTIONS(gost2001, pem);
PARAMS_DECODE_FUNCTIONS(gost2001dh, pem);
PARAMS_DECODE_FUNCTIONS(gost2012_256, pem);
PARAMS_DECODE_FUNCTIONS(gost2012_512, pem);

#define DECODER_TYPE(alg_name, fn_name, format)                                         \
    {                                                                                   \
        alg_name, "provider=" PROVIDER_NAME ",input=" #format ",structure=PrivateKeyInfo", \
        format##_private_decoder_functions, NULL                                        \
    },                                                                                  \
    {                                                                                   \
        alg_name, "provider=" PROVIDER_NAME ",input=" #format ",structure=SubjectPublicKeyInfo",\
        format##_public_decoder_functions, NULL                                         \
    },                                                                                  \
    {                                                                                   \
        alg_name, "provider=" PROVIDER_NAME ",input=" #format ",structure=type-specific", \
        format##_params_##fn_name##_decoder_functions, NULL                             \
    }

#define DECODER(alg_name, fn_name)         \
    DECODER_TYPE(alg_name, fn_name, der), \
    DECODER_TYPE(alg_name, fn_name, pem)

const OSSL_ALGORITHM GOST_prov_decoder[] = {
    DECODER(ALG_NAME_GOST2001, gost2001),
    DECODER(ALG_NAME_GOST2001DH, gost2001dh),
    DECODER(ALG_NAME_GOST2012_256, gost2012_256),
    DECODER(ALG_NAME_GOST2012_512, gost2012_512),
    { NULL, NULL, NULL, NULL }
};

/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/x509.h>
#include <gost/ec.h>
#include <gost/errors.h>
#include <gost/provider.h>

/* Algorithm name constants for initializing OSSL_ALGORITHM */
/* Signature algorithm OIDs (RFC 4357, RFC 9215) */
#define OID_id_GostR3411_94_with_GostR3410_2001         "1.2.643.2.2.3"
#define OID_id_tc26_signwithdigest_gost3410_2012_256    "1.2.643.7.1.1.3.2"
#define OID_id_tc26_signwithdigest_gost3410_2012_512    "1.2.643.7.1.1.3.3"

#define ALG_NAME_2001 \
    SN_id_GostR3410_2001 ":" \
    SN_id_GostR3411_94_with_GostR3410_2001 ":" \
    LN_id_GostR3411_94_with_GostR3410_2001 ":" \
    OID_id_GostR3411_94_with_GostR3410_2001
    
#define ALG_NAME_2012_256 \
    SN_id_GostR3410_2012_256 ":" \
    SN_id_tc26_signwithdigest_gost3410_2012_256 ":" \
    LN_id_tc26_signwithdigest_gost3410_2012_256 ":" \
    OID_id_tc26_signwithdigest_gost3410_2012_256

#define ALG_NAME_2012_512 \
    SN_id_GostR3410_2012_512 ":" \
    SN_id_tc26_signwithdigest_gost3410_2012_512 ":" \
    LN_id_tc26_signwithdigest_gost3410_2012_512 ":" \
    OID_id_tc26_signwithdigest_gost3410_2012_512

#define SIGN_OPERATION 0
#define VERIFY_OPERATION 1

typedef struct {
    PROVIDER_CTX *provctx;  /* provider context */
    GOST_KEY *key;          /* key data */
    EVP_MD *md;             /* digest */
    EVP_MD_CTX *mdctx;      /* digest context for signing/verifying */
    char *propq;            /* property query string */
    int operation;          /* operation type: SIGN_OPERATION or VERIFY_OPERATION */
} GOST_SIGNATURE_CTX;

/*
 * Forward declarations of all generic OSSL_DISPATCH functions, to make sure
 * they are correctly defined further down.  For the algorithm specific ones
 * MAKE_FUNCTIONS() does it for us.
 */
static OSSL_FUNC_signature_newctx_fn gost_signature_newctx;
static OSSL_FUNC_signature_freectx_fn gost_signature_freectx;
static OSSL_FUNC_signature_dupctx_fn gost_signature_dupctx;
static OSSL_FUNC_signature_get_ctx_params_fn signature_get_ctx_params;
static OSSL_FUNC_signature_gettable_ctx_params_fn signature_gettable_ctx_params;
static OSSL_FUNC_signature_set_ctx_params_fn signature_set_ctx_params;
static OSSL_FUNC_signature_settable_ctx_params_fn signature_settable_ctx_params;
static OSSL_FUNC_signature_get_ctx_md_params_fn signature_get_ctx_md_params;
static OSSL_FUNC_signature_gettable_ctx_md_params_fn signature_gettable_ctx_md_params;
static OSSL_FUNC_signature_sign_init_fn signature_sign_init;
static OSSL_FUNC_signature_sign_fn signature_sign;
static OSSL_FUNC_signature_verify_init_fn signature_verify_init;
static OSSL_FUNC_signature_verify_fn signature_verify;
static OSSL_FUNC_signature_digest_sign_init_fn signature_digest_sign_init;
static OSSL_FUNC_signature_digest_sign_update_fn signature_digest_sign_update;
static OSSL_FUNC_signature_digest_sign_final_fn signature_digest_sign_final;
static OSSL_FUNC_signature_digest_verify_init_fn signature_digest_verify_init;
static OSSL_FUNC_signature_digest_verify_update_fn signature_digest_verify_update;
static OSSL_FUNC_signature_digest_verify_final_fn signature_digest_verify_final;

static void *gost_signature_newctx(void *provctx, const char *propq)
{
    GOST_SIGNATURE_CTX *ctx;

    if (provctx == NULL)
        return NULL;

    ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx == NULL)
        return NULL;

    ctx->provctx = (PROVIDER_CTX *)provctx;
    if (propq == NULL)
        return ctx; /* No properties, return context with default values */
     
    ctx->propq = OPENSSL_strdup(propq);
    if (ctx->propq == NULL) {
        OPENSSL_free(ctx);
        return NULL;
    }

    return ctx;
}

static void gost_signature_freectx(void *vctx)
{
    GOST_SIGNATURE_CTX *ctx = (GOST_SIGNATURE_CTX *)vctx;

    if (ctx != NULL) {
        GOST_KEY_free(ctx->key);
        EVP_MD_free(ctx->md);
        EVP_MD_CTX_free(ctx->mdctx);
        OPENSSL_free(ctx->propq);
        OPENSSL_free(ctx);
    }
}

static void *gost_signature_dupctx(void *vctx)
{
    GOST_SIGNATURE_CTX *ctx = (GOST_SIGNATURE_CTX *)vctx;
    GOST_SIGNATURE_CTX *dstctx;

    if (ctx == NULL)
        return NULL;

    dstctx = OPENSSL_zalloc(sizeof(*dstctx));
    if (dstctx == NULL)
        return NULL;

    dstctx->provctx = ctx->provctx;
    dstctx->operation = ctx->operation;

    if (ctx->propq != NULL) {
        /* duplicate property query string */
        if ((dstctx->propq = OPENSSL_strdup(ctx->propq)) == NULL)
            goto err;
    }

    if (ctx->md != NULL) {
        /* duplicate md if set */
        if (!EVP_MD_up_ref(ctx->md))
            goto err;
        dstctx->md = ctx->md;
    }
    
    if (ctx->mdctx != NULL) {
        /* duplicate mdctx */
        if ((dstctx->mdctx = EVP_MD_CTX_dup(ctx->mdctx)) == NULL)
            goto err;
    }

    if (ctx->key != NULL) {
        /* duplicate key data */
        if ((dstctx->key = GOST_KEY_dup(ctx->key)) == NULL)
            goto err;
    }

    return dstctx;
err:
    gost_signature_freectx(dstctx);
    return NULL;
}

static const OSSL_PARAM *signature_gettable_ctx_md_params(void *vctx)
{
    GOST_SIGNATURE_CTX *ctx = (GOST_SIGNATURE_CTX *)vctx;

    if (ctx == NULL || ctx->md == NULL)
        return NULL;

    return EVP_MD_gettable_ctx_params(ctx->md);
}

static int signature_get_ctx_md_params(void *vctx, OSSL_PARAM params[])
{
    GOST_SIGNATURE_CTX *ctx = (GOST_SIGNATURE_CTX *)vctx;

    if (params == NULL)
        return OSSL_OK;

    if (ctx == NULL || ctx->mdctx == NULL)
        return OSSL_ERR;

    return EVP_MD_CTX_get_params(ctx->mdctx, params);
}

static const OSSL_PARAM *signature_gettable_ctx_params(void *vctx, void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_octet_string(OSSL_SIGNATURE_PARAM_ALGORITHM_ID, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
        OSSL_PARAM_size_t(OSSL_SIGNATURE_PARAM_DIGEST_SIZE, NULL),
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PROPERTIES, NULL, 0),
        /* OSSL_SIGNATURE_PARAM_TLS_VERSION */
        OSSL_PARAM_END,
    };
    (void)vctx;    /* mark as unused */
    (void)provctx; /* mark as unused */
    return params;
}

static int gost_key_sigalg(const GOST_KEY *key) {
    if (key == NULL)
        return NID_undef;

    switch (key->type) {
    case NID_id_GostR3410_2001:
    case NID_id_GostR3410_2001DH:
        return NID_id_GostR3411_94_with_GostR3410_2001;
    case NID_id_GostR3410_2012_256:
        return NID_id_tc26_signwithdigest_gost3410_2012_256;
    case NID_id_GostR3410_2012_512:
        return NID_id_tc26_signwithdigest_gost3410_2012_512;
    default:
        return NID_undef;
    }
}

static int signature_get_algorithm_id(const GOST_KEY *key, OSSL_PARAM *p)
{
    ASN1_OBJECT *oid;
    X509_ALGOR *algor;
    int nid, ret = 0;

    if ((nid = gost_key_sigalg(key)) == NID_undef)
        return 0;

    if ((oid = OBJ_nid2obj(nid)) == NULL)
        return 0;

    algor = X509_ALGOR_new();
    if (algor != NULL) {
        unsigned char *der = NULL;
        int derlen = 0;
        
        X509_ALGOR_set0(algor, oid, V_ASN1_NULL, NULL);
        derlen = i2d_X509_ALGOR(algor, &der);
        if (derlen > 0) {
            ret = OSSL_PARAM_set_octet_string(p, der, derlen);
            OPENSSL_free(der);
        }
        X509_ALGOR_free(algor);
    }

    return ret;
}

static int signature_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    GOST_SIGNATURE_CTX *ctx = (GOST_SIGNATURE_CTX *)vctx;
    OSSL_PARAM *p;

    if (ctx == NULL)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_ALGORITHM_ID);
    if (p != NULL && !signature_get_algorithm_id(ctx->key, p))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_DIGEST);
    if (p != NULL) {
        const char *mdname = NULL;

        if (ctx->md == NULL)
            return OSSL_ERR;

        mdname = EVP_MD_get0_name(ctx->md);
        if (mdname == NULL || 
            !OSSL_PARAM_set_utf8_string(p, mdname))
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_DIGEST_SIZE);
    if (p != NULL) {
        int mdsize;
        if (ctx->md == NULL)
            return OSSL_ERR;
            
        mdsize = EVP_MD_get_size(ctx->md);
        if (mdsize <= 0 || !OSSL_PARAM_set_size_t(p, (size_t)mdsize))
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_SIGNATURE_PARAM_PROPERTIES);
    if (p != NULL) {
        const char *propq = (ctx->propq != NULL) ? ctx->propq : "";
        if (!OSSL_PARAM_set_utf8_string(p, propq))
            return OSSL_ERR;
    }

    return OSSL_OK;
}

static const OSSL_PARAM *signature_settable_ctx_params(void *vctx,
                                                       void *provctx)
{
    static const OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PROPERTIES, NULL, 0),
        OSSL_PARAM_END,
    };

    (void)vctx;    /* mark as unused */
    (void)provctx; /* mark as unused */
    return params;
}

static int signature_setup_key(GOST_SIGNATURE_CTX *ctx,
                               void *key_data,
                               int operation)
{
    GOST_KEY *key;
    int selection = OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
        | (operation == SIGN_OPERATION
            ? OSSL_KEYMGMT_SELECT_PRIVATE_KEY
            : OSSL_KEYMGMT_SELECT_PUBLIC_KEY);

    if (ctx == NULL || key_data == NULL)
        return OSSL_ERR;

    if (ctx->md != NULL) {
        const char *expected = GOST_KEY_get_digest_name((GOST_KEY *)key_data);
        if (expected == NULL || !EVP_MD_is_a(ctx->md, expected))        
            return OSSL_ERR; /* mismatch types */
    }

    key = GOST_KEY_dupex((GOST_KEY *)key_data, selection);
    if (key == NULL)
        return OSSL_ERR;

    GOST_KEY_free(ctx->key);
    ctx->key = key;
    return OSSL_OK;
}

static int signature_setup_md(GOST_SIGNATURE_CTX *ctx,
                              const char *mdname,
                              const char *mdprops)
{
    EVP_MD *md = NULL;

    if (ctx == NULL)
        return OSSL_ERR;
    
    if (mdname == NULL)
        mdname = GOST_KEY_get_digest_name(ctx->key);

    if (mdname != NULL) {
        const char *props = mdprops ? mdprops : ctx->propq;
        md = EVP_MD_fetch(NULL, mdname, props);
        if (md == NULL)
            return OSSL_ERR;
    }

    /* check key digest */
    if (ctx->key != NULL) {
        const char *expected = GOST_KEY_get_digest_name(ctx->key);
        if (expected == NULL || !EVP_MD_is_a(md, expected)) {
            GOST_error_data(GOST_R_INVALID_DIGEST_TYPE,
                            "digest %s cannot be used with a %s key, expected %s",
                            md != NULL ? EVP_MD_get0_name(md) : "(none)",
                            OBJ_nid2sn(ctx->key->type),
                            expected != NULL ? expected : "(unknown)");
            goto err; /* mismatch types */
        }
    }

    /* apply new setting */
    if (mdprops != NULL) {
        char *props = OPENSSL_strdup(mdprops);
        if (props == NULL)
            goto err;
        OPENSSL_free(ctx->propq);
        ctx->propq = props;
    }
    
    if (md != NULL) {
        EVP_MD_CTX_free(ctx->mdctx);
        ctx->mdctx = NULL;

        EVP_MD_free(ctx->md);
        ctx->md = md;
    }

    return OSSL_OK;

err:
    EVP_MD_free(md);
    return OSSL_ERR;
}

static int signature_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    GOST_SIGNATURE_CTX *ctx = (GOST_SIGNATURE_CTX *)vctx;
    const char *mdname = NULL, *mdprops = NULL;
    const OSSL_PARAM *p;

    if (params == NULL)
        return OSSL_OK;
    if (ctx == NULL)
        return OSSL_ERR;

    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_PROPERTIES);
    if (p != NULL
        && !OSSL_PARAM_get_utf8_string_ptr(p, &mdprops))
        return OSSL_ERR;

    p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST);
    if (p != NULL
        && !OSSL_PARAM_get_utf8_string_ptr(p, &mdname))
        return OSSL_ERR;

    if (mdname != NULL || mdprops != NULL)
        return signature_setup_md(ctx, mdname, mdprops);

    return OSSL_OK;
}

static int signature_sign_init(void *vctx, void *provkey, const OSSL_PARAM params[])
{
    GOST_SIGNATURE_CTX *ctx = (GOST_SIGNATURE_CTX *)vctx;
    (void)params; /* not used with gost */

    if (signature_setup_key(ctx, provkey, SIGN_OPERATION) != OSSL_OK)
        return OSSL_ERR;

    ctx->operation = SIGN_OPERATION;
    return OSSL_OK;
}

static int signature_verify_init(void *vctx, void *provkey, const OSSL_PARAM params[])
{
    GOST_SIGNATURE_CTX *ctx = (GOST_SIGNATURE_CTX *)vctx;
    (void)params; /* not used with gost */

    if (signature_setup_key(ctx, provkey, VERIFY_OPERATION) != OSSL_OK)
        return OSSL_ERR;

    ctx->operation = VERIFY_OPERATION;
    return OSSL_OK;
}

static int signature_sign(void *vctx, unsigned char *sig, size_t *siglen,
                          size_t sigsize, const unsigned char *tbs,
                          size_t tbslen)
{
    GOST_SIGNATURE_CTX *ctx = (GOST_SIGNATURE_CTX *)vctx;
    if (ctx == NULL)
        return OSSL_ERR;

    return gost_ec_sign(ctx->key, tbs, tbslen, sig, siglen, sigsize);
}

static int signature_verify(void *vctx, const unsigned char *sig, size_t siglen,
                            const unsigned char *tbs, size_t tbslen)
{
    GOST_SIGNATURE_CTX *ctx = (GOST_SIGNATURE_CTX *)vctx;
    if (ctx == NULL)
        return OSSL_ERR;

    return gost_ec_verify(ctx->key, sig, siglen, tbs, tbslen);
}

static int digest_signverify_init(GOST_SIGNATURE_CTX *ctx,
                                  const char *mdname, void *provkey,
                                  const OSSL_PARAM params[],
                                  int operation)
{
    const char *mdprops = NULL;
    const OSSL_PARAM *p;

    if (signature_setup_key(ctx, provkey, operation) != OSSL_OK)
        return OSSL_ERR;

    if (params) {
        p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_PROPERTIES);
        if (p != NULL && !OSSL_PARAM_get_utf8_string_ptr(p, &mdprops))
            return OSSL_ERR;

        if (mdname == NULL) {
            p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_DIGEST);
            if (p != NULL && !OSSL_PARAM_get_utf8_string_ptr(p, &mdname))
                return OSSL_ERR;
        }
    }
 
    if (signature_setup_md(ctx, mdname, mdprops) != OSSL_OK ||
        ctx->md == NULL)
        return OSSL_ERR;

    ctx->mdctx = EVP_MD_CTX_new();
    if (ctx->mdctx == NULL)
        return OSSL_ERR;

    if (!EVP_DigestInit_ex2(ctx->mdctx, ctx->md, params)) {
        EVP_MD_CTX_free(ctx->mdctx);
        ctx->mdctx = NULL;
        return OSSL_ERR;
    }

    ctx->operation = operation;
    return OSSL_OK;
}

static int signature_digest_sign_init(void *vctx, const char *mdname,
                                      void *provkey,
                                      const OSSL_PARAM params[])
{
    GOST_SIGNATURE_CTX *ctx = (GOST_SIGNATURE_CTX *)vctx;
    return digest_signverify_init(ctx, mdname, provkey, params, SIGN_OPERATION);
}

static int signature_digest_verify_init(void *vctx, const char *mdname,
                                        void *provkey,
                                        const OSSL_PARAM params[])
{
    GOST_SIGNATURE_CTX *ctx = (GOST_SIGNATURE_CTX *)vctx;
    return digest_signverify_init(ctx, mdname, provkey, params, VERIFY_OPERATION);
}

static int signature_digest_sign_update(void *vctx,
                                        const unsigned char *data,
                                        size_t datalen)
{
    GOST_SIGNATURE_CTX *ctx = (GOST_SIGNATURE_CTX *)vctx;

    if (ctx == NULL)
        return OSSL_ERR;
 
    if (ctx->mdctx == NULL || ctx->operation != SIGN_OPERATION)
        return OSSL_ERR;

    if (data == NULL)
        return datalen == 0 ? OSSL_OK : OSSL_ERR;

    return EVP_DigestUpdate(ctx->mdctx, data, datalen);
}

static int signature_digest_sign_final(void *vctx, unsigned char *sig,
                                       size_t *siglen, size_t sigsize)
{
    GOST_SIGNATURE_CTX *ctx = (GOST_SIGNATURE_CTX *)vctx;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen;

    if (ctx == NULL || siglen == NULL)
        return OSSL_ERR;
 
    if (ctx->key == NULL || ctx->mdctx == NULL
        || ctx->operation != SIGN_OPERATION)
        return OSSL_ERR;

    if (sig == NULL) {
        /* calculate required buffer size */
        int required = GOST_KEY_signature_size(ctx->key);
        if (required <= 0) {
            *siglen = 0;
            return OSSL_ERR;
        }
        *siglen = (size_t)required;
        return OSSL_OK;
    }

    if (!EVP_DigestFinal_ex(ctx->mdctx, digest, &dlen))
        return OSSL_ERR;

    return gost_ec_sign(ctx->key, digest, dlen, sig, siglen, sigsize);
}

static int signature_digest_verify_update(void *vctx,
                                          const unsigned char *data,
                                          size_t datalen)
{
    GOST_SIGNATURE_CTX *ctx = (GOST_SIGNATURE_CTX *)vctx;

    if (ctx == NULL)
        return OSSL_ERR;
 
    if (ctx->mdctx == NULL || ctx->operation != VERIFY_OPERATION)
        return OSSL_ERR;

    if (data == NULL)
        return datalen == 0 ? OSSL_OK : OSSL_ERR;

    return EVP_DigestUpdate(ctx->mdctx, data, datalen);
}

static int signature_digest_verify_final(void *vctx, const unsigned char *sig,
                                         size_t siglen)
{
    GOST_SIGNATURE_CTX *ctx = (GOST_SIGNATURE_CTX *)vctx;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen;

    if (ctx == NULL)
        return OSSL_ERR;
    
    if (ctx->mdctx == NULL || ctx->operation != VERIFY_OPERATION)
        return OSSL_ERR;

    if (!EVP_DigestFinal_ex(ctx->mdctx, digest, &dlen))
        return OSSL_ERR;

    return gost_ec_verify(ctx->key, sig, siglen, digest, dlen);
}

static const char **signature_query_key_types_2001(void)
{
    static const char *query_types[] = { SN_id_GostR3410_2001, NULL };
    return query_types;
}

static const char **signature_query_key_types_2012_256(void)
{
    static const char *query_types[] = { SN_id_GostR3410_2012_256, NULL };
    return query_types;
}

static const char **signature_query_key_types_2012_512(void)
{
    static const char *query_types[] = { SN_id_GostR3410_2012_512, NULL };
    return query_types;
}

typedef void (*fptr_t)(void);
#define IMPLEMENT_GOST_SIGN_DISPATCH(name) \
static const OSSL_DISPATCH signature_##name##_functions[] = { \
    { OSSL_FUNC_SIGNATURE_NEWCTX, (fptr_t)gost_signature_newctx }, \
    { OSSL_FUNC_SIGNATURE_SIGN_INIT, (fptr_t)signature_sign_init }, \
    { OSSL_FUNC_SIGNATURE_SIGN, (fptr_t)signature_sign },           \
    { OSSL_FUNC_SIGNATURE_VERIFY_INIT, (fptr_t)signature_verify_init }, \
    { OSSL_FUNC_SIGNATURE_VERIFY, (fptr_t)signature_verify }, \
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (fptr_t)signature_digest_sign_init },     \
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE, (fptr_t)signature_digest_sign_update }, \
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL, (fptr_t)signature_digest_sign_final },   \
    /* OSSL_FUNC_SIGNATURE_DIGEST_SIGN */ \
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT, (fptr_t)signature_digest_verify_init },     \
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE, (fptr_t)signature_digest_verify_update }, \
    { OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL, (fptr_t)signature_digest_verify_final },   \
    /* OSSL_FUNC_SIGNATURE_DIGEST_VERIFY */ \
    { OSSL_FUNC_SIGNATURE_FREECTX, (fptr_t)gost_signature_freectx }, \
    { OSSL_FUNC_SIGNATURE_DUPCTX, (fptr_t)gost_signature_dupctx }, \
    { OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, (fptr_t)signature_get_ctx_params }, \
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS, (fptr_t)signature_gettable_ctx_params }, \
    { OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (fptr_t)signature_set_ctx_params }, \
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, (fptr_t)signature_settable_ctx_params }, \
    { OSSL_FUNC_SIGNATURE_GET_CTX_MD_PARAMS, (fptr_t)signature_get_ctx_md_params }, \
    { OSSL_FUNC_SIGNATURE_GETTABLE_CTX_MD_PARAMS, (fptr_t)signature_gettable_ctx_md_params }, \
    /* There are no settable parameters for the GOST digest. */ \
    /* OSSL_FUNC_SIGNATURE_SET_CTX_MD_PARAMS */                 \
    /* OSSL_FUNC_SIGNATURE_SETTABLE_CTX_MD_PARAMS */            \
    { OSSL_FUNC_SIGNATURE_QUERY_KEY_TYPES, (fptr_t)signature_query_key_types_##name }, \
    /* OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_INIT */     \
    /* OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_UPDATE */   \
    /* OSSL_FUNC_SIGNATURE_SIGN_MESSAGE_FINAL */    \
    /* OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_INIT */   \
    /* OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_UPDATE */ \
    /* OSSL_FUNC_SIGNATURE_VERIFY_MESSAGE_FINAL */  \
    OSSL_DISPATCH_END \
}

IMPLEMENT_GOST_SIGN_DISPATCH(2001);
IMPLEMENT_GOST_SIGN_DISPATCH(2012_256);
IMPLEMENT_GOST_SIGN_DISPATCH(2012_512);

const OSSL_ALGORITHM GOST_prov_signature[] = {
    {
        ALG_NAME_2001, PROPERTY_DEFINITION,
        signature_2001_functions, NULL
    },
    {
        ALG_NAME_2012_256, PROPERTY_DEFINITION,
        signature_2012_256_functions, NULL
    },
    {
        ALG_NAME_2012_512, PROPERTY_DEFINITION,
        signature_2012_512_functions, NULL
    },
    {
        SN_gost_mac_12, PROPERTY_DEFINITION,
        gost28147_89_12_mac_legacy_signature_functions,
        "GOST 28147-89 MAC (TC26 param Z), MAC-as-signature form"
    },
    {
        SN_magma_mac, PROPERTY_DEFINITION,
        magma_mac_legacy_signature_functions,
        "Magma OMAC, MAC-as-signature form (TLS 1.2 CTR_OMAC)"
    },
    {
        SN_kuznyechik_mac, PROPERTY_DEFINITION,
        grasshopper_mac_legacy_signature_functions,
        "Kuznyechik OMAC, MAC-as-signature form (TLS 1.2 CTR_OMAC)"
    },
#ifdef GOST_LEGACY_TLS
    {
        SN_id_Gost28147_89_MAC, PROPERTY_DEFINITION,
        gost28147_89_mac_legacy_signature_functions,
        "GOST 28147-89 MAC (CryptoPro-A), MAC-as-signature form (legacy TLS)"
    },
#endif
    { NULL, NULL, NULL, NULL }
};

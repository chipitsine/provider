/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <gost/errors.h>
#include <gost/provider.h>
#include <gost/hash.h>

/*
 * OID constants for the three digests this file registers: digest.c is
 * their only consumer, so they are local rather than in <gost/provider.h>.
 */
#define OID_id_GostR3411_94                             "1.2.643.2.2.9"
#define OID_id_GostR3411_2012_256                       "1.2.643.7.1.1.2.2"
#define OID_id_GostR3411_2012_512                       "1.2.643.7.1.1.2.3"

/* Algorithm name constants for initializing OSSL_ALGORITHM */
#define ALG_NAME_GOST94      \
    SN_id_GostR3411_94 ":"   \
    LN_id_GostR3411_94 ":"   \
    "id-GostR3411-94" ":"    \
    OID_id_GostR3411_94

#define ALG_NAME_GOST2012_256     \
    SN_id_GostR3411_2012_256 ":"  \
    LN_id_GostR3411_2012_256 ":"  \
    "id-tc26-gost3411-12-256" ":" \
    OID_id_GostR3411_2012_256

#define ALG_NAME_GOST2012_512  \
    SN_id_GostR3411_2012_512 ":"  \
    LN_id_GostR3411_2012_512 ":"  \
    "id-tc26-gost3411-12-512" ":" \
    OID_id_GostR3411_2012_512

typedef struct gost_digest_st {
    const char *alias;
    const char *micalg;
    int nid;
    size_t block_size;          /* input length */
    size_t md_size;             /* output length */
} GOST_digest;

/*
 * Forward declarations of all generic OSSL_DISPATCH functions, to make sure
 * they are correctly defined further down.  For the algorithm specific ones
 * MAKE_FUNCTIONS() does it for us.
 */
static OSSL_FUNC_digest_gettable_params_fn gost_gettable_params;
static OSSL_FUNC_digest_gettable_params_fn gost2012_gettable_params;
static OSSL_FUNC_digest_init_fn GostR3411_94_init;
static OSSL_FUNC_digest_init_fn GostR3411_2012_256_init;
static OSSL_FUNC_digest_init_fn GostR3411_2012_512_init;
static OSSL_FUNC_digest_newctx_fn GOST_newctx;
static OSSL_FUNC_digest_dupctx_fn GOST_dupctx;
static OSSL_FUNC_digest_copyctx_fn GOST_copyctx;
static OSSL_FUNC_digest_update_fn GOST_update;
static OSSL_FUNC_digest_final_fn GOST_final;

GOST_digest GostR3411_94_digest = {
    .alias = "gost94",
    .micalg = NULL,
    .nid = NID_id_GostR3411_94,
    .md_size = 32,
    .block_size = 32,
};

GOST_digest GostR3411_2012_256_digest = {
    .alias = "streebog256",
    .micalg = "gostr3411-2012-256",
    .nid = NID_id_GostR3411_2012_256,
    .md_size = 32,
    .block_size = 64,
};

GOST_digest GostR3411_2012_512_digest = {
    .alias = "streebog512",
    .micalg = "gostr3411-2012-512",
    .nid = NID_id_GostR3411_2012_512,
    .md_size = 64,
    .block_size = 64,
};

static int gost_get_params(OSSL_PARAM params[], GOST_digest *digest)
{
    OSSL_PARAM *p;
    if (params == NULL)
        return 1;

    /* Размер возвращаемого хэш-значения */
    if ((p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_SIZE)) != NULL) {
        if (!OSSL_PARAM_set_size_t(p, digest->md_size))
            return OSSL_ERR;
    }

    /* Размер входного блока данных */
    if ((p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_BLOCK_SIZE)) != NULL) {
        if (!OSSL_PARAM_set_size_t(p, digest->block_size))
            return OSSL_ERR;
    }

    /* Идентификатор алгоритма для использования в PKCS#7 и S/MIME */
    if (digest->micalg != NULL) {
        if ((p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_MICALG)) != NULL) {
            if (!OSSL_PARAM_set_utf8_string(p, digest->micalg))
                return OSSL_ERR;
        }
    }

    return OSSL_OK;
}

/* implementations of GOST 34.11-94. See gost_md.c */
static const OSSL_PARAM *gost_gettable_params(void *provctx)
{
    static const OSSL_PARAM gettable_params[] = {
        OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_SIZE, NULL),
        OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_END
    };

    (void)provctx; /* mark as unused */
    return gettable_params;
}

static int GostR3411_94_init(void *vctx, const OSSL_PARAM *params)
{
    (void)params; /* mark as unused */
    return GOST_HASH_CTX_init((GOST_HASH_CTX *)vctx);
}

/* implementations of GOST 34.11-2012. See gost_md.c */
static const OSSL_PARAM *gost2012_gettable_params(void *provctx)
{
    static const OSSL_PARAM gettable_params[] = {
        OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_SIZE, NULL),
        OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_utf8_string(OSSL_DIGEST_PARAM_MICALG, NULL, 0),
        OSSL_PARAM_END
    };

    (void)provctx; /* mark as unused */
    return gettable_params;
}

static int GostR3411_2012_256_init(void *vctx, const OSSL_PARAM *params)
{
    (void)params; /* mark as unused */
    return GOST_HASH_CTX_init12((GOST_HASH_CTX *)vctx, 256);
}

static int GostR3411_2012_512_init(void *vctx, const OSSL_PARAM *params)
{
    (void)params; /* mark as unused */
    return GOST_HASH_CTX_init12((GOST_HASH_CTX *)vctx, 512);
}

static void *GOST_newctx(void *provctx)
{
    (void)provctx; /* mark as unused */
    return GOST_HASH_CTX_new();
}

static OSSL_FUNC_digest_freectx_fn GOST_freectx;
static void GOST_freectx(void *vctx)
{
    GOST_HASH_CTX_free((GOST_HASH_CTX *)vctx);
}

static void *GOST_dupctx(void *vctx)
{
    return GOST_HASH_CTX_dup((const GOST_HASH_CTX *)vctx);
}

static void GOST_copyctx(void *dst, void *src)
{
    GOST_HASH_CTX_copy((GOST_HASH_CTX *)dst, (const GOST_HASH_CTX *)src);
}

static int GOST_update(void *vctx, const unsigned char *data, size_t len)
{
    return GOST_HASH_CTX_update((GOST_HASH_CTX *)vctx, data, len);
}

static int GOST_final(void *vctx, unsigned char *out, size_t *outlen, size_t outsize)
{
    return GOST_HASH_CTX_final((GOST_HASH_CTX *)vctx, out, outlen, outsize);
}

#define IMPLEMENT_GET_PARAMS(name) \
static OSSL_FUNC_digest_get_params_fn name##_get_params;            \
static int name##_get_params(OSSL_PARAM *params)                    \
{                                                                   \
    return gost_get_params(params, &name##_digest);                 \
}

typedef void (*fptr_t)(void);
#define IMPLEMENT_GOST_FUNCTIONS(name, prefix)                      \
    IMPLEMENT_GET_PARAMS(name)                                      \
    static const OSSL_DISPATCH name##_digest_functions[] = {        \
        { OSSL_FUNC_DIGEST_NEWCTX, (fptr_t)GOST_newctx },           \
        { OSSL_FUNC_DIGEST_FREECTX, (fptr_t)GOST_freectx },         \
        { OSSL_FUNC_DIGEST_DUPCTX, (fptr_t)GOST_dupctx },           \
        { OSSL_FUNC_DIGEST_COPYCTX, (fptr_t)GOST_copyctx },         \
        { OSSL_FUNC_DIGEST_GET_PARAMS, (fptr_t)name##_get_params }, \
        { OSSL_FUNC_DIGEST_GETTABLE_PARAMS, (fptr_t)prefix##_gettable_params }, \
        { OSSL_FUNC_DIGEST_INIT, (fptr_t)name##_init },             \
        { OSSL_FUNC_DIGEST_UPDATE, (fptr_t)GOST_update },           \
        { OSSL_FUNC_DIGEST_FINAL, (fptr_t)GOST_final },             \
        OSSL_DISPATCH_END                                           \
    }

IMPLEMENT_GOST_FUNCTIONS(GostR3411_94, gost);
IMPLEMENT_GOST_FUNCTIONS(GostR3411_2012_256, gost2012);
IMPLEMENT_GOST_FUNCTIONS(GostR3411_2012_512, gost2012);

/* The OSSL_ALGORITHM for the provider's operation query function */
const OSSL_ALGORITHM GOST_prov_digests[] = {
    /*
     * Described in RFC 6986, first name from
     * https://www.ietf.org/archive/id/draft-deremin-rfc4491-bis-06.txt
     * (is there not an RFC namming these?)
     */
    {
        ALG_NAME_GOST2012_256, PROPERTY_DEFINITION, GostR3411_2012_256_digest_functions,
        "GOST R 34.11-2012 with 256 bit hash" },
    {
        ALG_NAME_GOST2012_512, PROPERTY_DEFINITION, GostR3411_2012_512_digest_functions,
        "GOST R 34.11-2012 with 512 bit hash" },

    /* Described in RFC 5831, first name from RFC 4357, section 10.4 */
    { 
        ALG_NAME_GOST94, PROPERTY_DEFINITION, GostR3411_94_digest_functions,
        "GOST R 34.11-94" },

    /* Keyed "digest" form of the MAC, needed by libssl (macs/mac_legacy.c) */
    {
        SN_gost_mac_12, PROPERTY_DEFINITION,
        gost28147_89_12_mac_legacy_digest_functions,
        "GOST 28147-89 MAC (TC26 param Z) as a keyed digest" },
    {
        SN_magma_mac, PROPERTY_DEFINITION,
        magma_mac_legacy_digest_functions,
        "Magma OMAC as a keyed digest (TLS 1.2 CTR_OMAC)" },
    {
        SN_kuznyechik_mac, PROPERTY_DEFINITION,
        grasshopper_mac_legacy_digest_functions,
        "Kuznyechik OMAC as a keyed digest (TLS 1.2 CTR_OMAC)" },
#ifdef GOST_LEGACY_TLS
    {
        SN_id_Gost28147_89_MAC, PROPERTY_DEFINITION,
        gost28147_89_mac_legacy_digest_functions,
        "GOST 28147-89 MAC (CryptoPro-A) as a keyed digest (legacy TLS)" },
#endif
    { NULL , NULL, NULL, NULL }
};
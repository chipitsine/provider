/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * GOST MACs in the legacy "MAC as signature" form: keymgmt +
 * signature + keyed digest, all named after the MAC --
 * "gost-mac-12" (GOST 28147-89 IMIT, TC26 param Z), "magma-mac"
 * and "kuznyechik-mac" (OMAC) and, only with GOST_LEGACY_TLS,
 * "gost-mac" (GOST 28147-89 IMIT, CryptoPro-A).
 *
 * libssl computes the TLS 1.2 record MAC of the GOST ciphersuites the way it
 * did for gost-engine:
 *   - at load time it looks the MAC up with EVP_MD_fetch(<mac name>) and
 *     takes the MAC size from that digest (ssl_ciph.c);
 *   - per connection it makes the key with EVP_PKEY_new_mac_key(<mac nid>,
 *     ...) and calls EVP_DigestSignInit_ex(..., <mac name>, ...)
 *     (tls1_meth.c).
 * The default provider does the same for HMAC/CMAC (mac_legacy_kmgmt.c,
 * mac_legacy_sig.c). The MAC itself is the provider's EVP_MAC of the same
 * name (mac.c, omac.c), reused through its own dispatch table.
 *
 * "gost-mac-12": TLS_GOSTR341112_256_WITH_28147_CNT_IMIT (RFC 9189,
 * gostIMIT28147 with a zero IV). The MAC state runs across records
 * (TLS1_STREAM_MAC): each record is EVP_DigestSignUpdate()d into the same
 * context and EVP_DigestSignFinal() finalises a copy (signature dupctx).
 *
 * "magma-mac"/"kuznyechik-mac": TLS_GOSTR341112_256_WITH_{MAGMA,KUZNYECHIK}
 * _CTR_OMAC (RFC 9189 section 4.1, R 1323565.1.020). Each record is MACed
 * in a fresh copy of the context set up by EVP_DigestSignInit_ex(), under
 * its own TLSTREE key: tls1_mac() passes the record's sequence number with
 * EVP_MD_CTRL_TLSTREE (OSSL_DIGEST_PARAM_TLSTREE), and the MAC is rekeyed
 * with TLSTREE(K_MAC, seqnum) derived from the key given at init.
 *
 * "gost-mac" is the same as "gost-mac-12" for the legacy suite
 * GOST2001-GOST89-GOST89 (TLS_GOSTR341001_WITH_28147_CNT_IMIT, GOST R
 * 34.10-2001 keys). Without it libssl disables that suite at load time, so
 * it is only built with GOST_LEGACY_TLS (CMake option, on by default).
 */

#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <gost/crypto.h>
#include <gost/errors.h>
#include <gost/kdf.h>
#include <gost/provider.h>

#define GOST_TLS_SEQ_LEN 8

typedef void (*fptr_t)(void);

/* gost_tlstree_{magma,grasshopper}_cbc() (kdftree.c) */
typedef int (*GOST_TLSTREE_FN)(const unsigned char *in, size_t inlen,
                               const unsigned char *tlsseq, size_t seqlen,
                               unsigned char *out, size_t outlen);

/* The MAC as a digest/signature */
typedef struct {
    const char *name;           /* the MAC, also the only accepted digest name */
    size_t size;                /* MAC (digest) size */
    size_t block_size;
    GOST_TLSTREE_FN tlstree;    /* per-record rekeying, NULL if none */
} GOST_MAC_LEGACY_ALG;

extern const OSSL_ALGORITHM GOST_prov_macs[]; /* macs/mac.c */

/* The EVP_MAC implementation of the MAC (mac.c) */
typedef struct {
    OSSL_FUNC_mac_newctx_fn *newctx;
    OSSL_FUNC_mac_freectx_fn *freectx;
    OSSL_FUNC_mac_dupctx_fn *dupctx;
    OSSL_FUNC_mac_init_fn *init;
    OSSL_FUNC_mac_update_fn *update;
    OSSL_FUNC_mac_final_fn *final;
} GOST_MAC_IMPL;

/* The EVP_MAC whose first name is |name| */
static int gost_mac_legacy_impl(const char *name, GOST_MAC_IMPL *impl)
{
    const OSSL_ALGORITHM *alg;
    const OSSL_DISPATCH *fns = NULL;
    size_t len = strlen(name);

    for (alg = GOST_prov_macs; alg->algorithm_names != NULL; alg++) {
        if (strncmp(alg->algorithm_names, name, len) == 0
            && (alg->algorithm_names[len] == '\0'
                || alg->algorithm_names[len] == ':')) {
            fns = alg->implementation;
            break;
        }
    }
    if (fns == NULL)
        return OSSL_ERR;

    memset(impl, 0, sizeof(*impl));
    for (; fns->function_id != 0; fns++) {
        switch (fns->function_id) {
        case OSSL_FUNC_MAC_NEWCTX:
            impl->newctx = OSSL_FUNC_mac_newctx(fns);
            break;
        case OSSL_FUNC_MAC_FREECTX:
            impl->freectx = OSSL_FUNC_mac_freectx(fns);
            break;
        case OSSL_FUNC_MAC_DUPCTX:
            impl->dupctx = OSSL_FUNC_mac_dupctx(fns);
            break;
        case OSSL_FUNC_MAC_INIT:
            impl->init = OSSL_FUNC_mac_init(fns);
            break;
        case OSSL_FUNC_MAC_UPDATE:
            impl->update = OSSL_FUNC_mac_update(fns);
            break;
        case OSSL_FUNC_MAC_FINAL:
            impl->final = OSSL_FUNC_mac_final(fns);
            break;
        }
    }
    return impl->newctx != NULL && impl->freectx != NULL
        && impl->dupctx != NULL && impl->init != NULL
        && impl->update != NULL && impl->final != NULL
        ? OSSL_OK : OSSL_ERR;
}

/*
 * MAC context shared by the signature and the digest; |mac| is created
 * lazily and dropped by gost_mac_legacy_clear(). |key| is the key the MAC
 * was started with: restarts and TLSTREE always derive from it, never from
 * a per-record key left in |mac|.
 */
typedef struct {
    void *provctx;
    const GOST_MAC_LEGACY_ALG *alg;
    GOST_MAC_IMPL impl;
    void *mac;
    unsigned char key[GOST_MAC_KEYLEN];
    int keyed;
} GOST_MAC_LEGACY_CTX;

static GOST_MAC_LEGACY_CTX *gost_mac_legacy_newctx(void *provctx,
                                                   const GOST_MAC_LEGACY_ALG *alg)
{
    GOST_MAC_LEGACY_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

    if (ctx == NULL)
        return NULL;
    ctx->provctx = provctx;
    ctx->alg = alg;
    if (gost_mac_legacy_impl(alg->name, &ctx->impl) != OSSL_OK) {
        OPENSSL_free(ctx);
        return NULL;
    }
    return ctx;
}

static void gost_mac_legacy_clear(GOST_MAC_LEGACY_CTX *ctx)
{
    if (ctx->mac != NULL)
        ctx->impl.freectx(ctx->mac);
    ctx->mac = NULL;
    OPENSSL_cleanse(ctx->key, sizeof(ctx->key));
    ctx->keyed = 0;
}

static void gost_mac_legacy_freectx(void *vctx)
{
    GOST_MAC_LEGACY_CTX *ctx = vctx;

    if (ctx == NULL)
        return;
    gost_mac_legacy_clear(ctx);
    OPENSSL_clear_free(ctx, sizeof(*ctx));
}

static void *gost_mac_legacy_dupctx(void *vctx)
{
    GOST_MAC_LEGACY_CTX *src = vctx, *dst;

    if (src == NULL || (dst = OPENSSL_memdup(src, sizeof(*src))) == NULL)
        return NULL;
    if (src->mac != NULL && (dst->mac = src->impl.dupctx(src->mac)) == NULL) {
        OPENSSL_clear_free(dst, sizeof(*dst));
        return NULL;
    }
    return dst;
}

/* (Re)starts the MAC; |key| == NULL restarts it with the key already set */
static int gost_mac_legacy_start(GOST_MAC_LEGACY_CTX *ctx,
                                 const unsigned char *key, size_t keylen)
{
    if (key == NULL) {
        if (!ctx->keyed) {
            GOST_error(GOST_R_MAC_KEY_NOT_SET);
            return OSSL_ERR;
        }
    } else {
        if (keylen != sizeof(ctx->key)) {
            GOST_error(GOST_R_INVALID_MAC_KEY_LENGTH);
            return OSSL_ERR;
        }
        memcpy(ctx->key, key, keylen);
        ctx->keyed = 1;
    }
    if (ctx->mac == NULL && (ctx->mac = ctx->impl.newctx(ctx->provctx)) == NULL)
        return OSSL_ERR;
    return ctx->impl.init(ctx->mac, ctx->key, sizeof(ctx->key), NULL);
}

/*
 * TLSTREE (R 1323565.1.020 section 10.1.2.3, RFC 9189 section 8.1):
 * restarts the MAC under the key TLSTREE(K_MAC, seqnum) for the record
 * with the 8-byte big-endian sequence number |seq|.
 */
static int gost_mac_legacy_tlstree(GOST_MAC_LEGACY_CTX *ctx,
                                   const OSSL_PARAM *p)
{
    unsigned char key[GOST_MAC_KEYLEN];
    const void *seq = NULL;
    size_t seqlen = 0;
    int ret;

    if (ctx->alg->tlstree == NULL) {
        GOST_error(GOST_R_INVALID_MAC_PARAMS);
        return OSSL_ERR;
    }
    if (!OSSL_PARAM_get_octet_string_ptr(p, &seq, &seqlen)
        || seqlen != GOST_TLS_SEQ_LEN) {
        GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
        return OSSL_ERR;
    }
    if (!ctx->keyed || ctx->mac == NULL) {
        GOST_error(GOST_R_MAC_KEY_NOT_SET);
        return OSSL_ERR;
    }
    ret = ctx->alg->tlstree(ctx->key, sizeof(ctx->key), seq, seqlen,
                            key, sizeof(key)) > 0
        && ctx->impl.init(ctx->mac, key, sizeof(key), NULL) == OSSL_OK;
    OPENSSL_cleanse(key, sizeof(key));
    return ret ? OSSL_OK : OSSL_ERR;
}

static const OSSL_PARAM *gost_mac_legacy_tlstree_params(const GOST_MAC_LEGACY_ALG *alg)
{
    static const OSSL_PARAM tlstree[] = {
        OSSL_PARAM_octet_string(OSSL_DIGEST_PARAM_TLSTREE, NULL, 0),
        OSSL_PARAM_END
    };
    static const OSSL_PARAM none[] = {
        OSSL_PARAM_END
    };

    return alg->tlstree != NULL ? tlstree : none;
}

static int gost_mac_legacy_update(void *vctx, const unsigned char *in,
                                  size_t inlen)
{
    GOST_MAC_LEGACY_CTX *ctx = vctx;

    if (ctx == NULL || !ctx->keyed) {
        GOST_error(GOST_R_MAC_KEY_NOT_SET);
        return OSSL_ERR;
    }
    return ctx->impl.update(ctx->mac, in, inlen);
}

static int gost_mac_legacy_final(void *vctx, unsigned char *out,
                                 size_t *outl, size_t outsz)
{
    GOST_MAC_LEGACY_CTX *ctx = vctx;

    if (ctx == NULL || !ctx->keyed) {
        GOST_error(GOST_R_MAC_KEY_NOT_SET);
        return OSSL_ERR;
    }
    return ctx->impl.final(ctx->mac, out, outl, outsz);
}

/* ------------------------------ keymgmt ------------------------------ */

typedef struct {
    unsigned char key[GOST_MAC_KEYLEN];
    int key_set;
} GOST_MAC_LEGACY_KEY;

static OSSL_FUNC_keymgmt_new_fn gost_mac_key_new;
static OSSL_FUNC_keymgmt_free_fn gost_mac_key_free;
static OSSL_FUNC_keymgmt_dup_fn gost_mac_key_dup;
static OSSL_FUNC_keymgmt_has_fn gost_mac_key_has;
static OSSL_FUNC_keymgmt_import_fn gost_mac_key_import;
static OSSL_FUNC_keymgmt_import_types_fn gost_mac_key_types;
static OSSL_FUNC_keymgmt_export_fn gost_mac_key_export;
static OSSL_FUNC_keymgmt_export_types_fn gost_mac_key_types;
static OSSL_FUNC_keymgmt_gen_init_fn gost_mac_key_gen_init;
static OSSL_FUNC_keymgmt_gen_set_params_fn gost_mac_key_gen_set_params;
static OSSL_FUNC_keymgmt_gen_settable_params_fn gost_mac_key_gen_settable_params;
static OSSL_FUNC_keymgmt_gen_fn gost_mac_key_gen;
static OSSL_FUNC_keymgmt_gen_cleanup_fn gost_mac_key_gen_cleanup;

static void *gost_mac_key_new(void *provctx)
{
    (void)provctx; /* mark as unused */
    return OPENSSL_zalloc(sizeof(GOST_MAC_LEGACY_KEY));
}

static void gost_mac_key_free(void *keydata)
{
    OPENSSL_clear_free(keydata, sizeof(GOST_MAC_LEGACY_KEY));
}

static void *gost_mac_key_dup(const void *keydata, int selection)
{
    (void)selection; /* the private key is all there is */
    return keydata == NULL ? NULL
        : OPENSSL_memdup(keydata, sizeof(GOST_MAC_LEGACY_KEY));
}

static int gost_mac_key_has(const void *keydata, int selection)
{
    const GOST_MAC_LEGACY_KEY *key = keydata;

    if (key == NULL)
        return OSSL_ERR;
    return (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) == 0 || key->key_set;
}

/* Takes the key from OSSL_PKEY_PARAM_PRIV_KEY; |required| if it must be there */
static int gost_mac_key_set(GOST_MAC_LEGACY_KEY *key, const OSSL_PARAM params[],
                            int required)
{
    const OSSL_PARAM *p;
    const void *data = NULL;
    size_t len = 0;

    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);
    if (p == NULL)
        return required ? OSSL_ERR : OSSL_OK;
    if (!OSSL_PARAM_get_octet_string_ptr(p, &data, &len))
        return OSSL_ERR;
    if (len != GOST_MAC_KEYLEN) {
        GOST_error(GOST_R_INVALID_MAC_KEY_LENGTH);
        return OSSL_ERR;
    }
    memcpy(key->key, data, len);
    key->key_set = 1;
    return OSSL_OK;
}

static int gost_mac_key_import(void *keydata, int selection,
                               const OSSL_PARAM params[])
{
    if (keydata == NULL || (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) == 0)
        return OSSL_ERR;
    return gost_mac_key_set(keydata, params, 1);
}

static int gost_mac_key_export(void *keydata, int selection,
                               OSSL_CALLBACK *cb, void *cbarg)
{
    GOST_MAC_LEGACY_KEY *key = keydata;
    OSSL_PARAM params[2];

    if (key == NULL || !key->key_set
        || (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) == 0)
        return OSSL_ERR;
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY,
                                                  key->key, sizeof(key->key));
    params[1] = OSSL_PARAM_construct_end();
    return cb(params, cbarg);
}

static const OSSL_PARAM *gost_mac_key_types(int selection)
{
    static const OSSL_PARAM types[] = {
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
        OSSL_PARAM_END
    };

    return (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 ? types : NULL;
}

/*
 * "Generation" only takes the key given as a parameter: this is how
 * EVP_PKEY_new_mac_key() works (EVP_PKEY_CTX_set_mac_key() becomes
 * OSSL_PKEY_PARAM_PRIV_KEY).
 */
static void *gost_mac_key_gen_init(void *provctx, int selection,
                                   const OSSL_PARAM params[])
{
    GOST_MAC_LEGACY_KEY *gen;

    (void)provctx; /* mark as unused */
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) == 0
        || (gen = OPENSSL_zalloc(sizeof(*gen))) == NULL)
        return NULL;
    if (gost_mac_key_set(gen, params, 0) != OSSL_OK) {
        OPENSSL_clear_free(gen, sizeof(*gen));
        return NULL;
    }
    return gen;
}

static int gost_mac_key_gen_set_params(void *genctx, const OSSL_PARAM params[])
{
    return genctx != NULL ? gost_mac_key_set(genctx, params, 0) : OSSL_ERR;
}

static const OSSL_PARAM *gost_mac_key_gen_settable_params(void *genctx,
                                                          void *provctx)
{
    (void)genctx;  /* mark as unused */
    (void)provctx; /* mark as unused */
    return gost_mac_key_types(OSSL_KEYMGMT_SELECT_PRIVATE_KEY);
}

static void *gost_mac_key_gen(void *genctx, OSSL_CALLBACK *cb, void *cbarg)
{
    GOST_MAC_LEGACY_KEY *gen = genctx;

    (void)cb;    /* mark as unused */
    (void)cbarg; /* mark as unused */
    if (gen == NULL || !gen->key_set) {
        GOST_error(GOST_R_MAC_KEY_NOT_SET);
        return NULL;
    }
    return OPENSSL_memdup(gen, sizeof(*gen));
}

static void gost_mac_key_gen_cleanup(void *genctx)
{
    OPENSSL_clear_free(genctx, sizeof(GOST_MAC_LEGACY_KEY));
}

/* ----------------------------- signature ----------------------------- */

static OSSL_FUNC_signature_digest_sign_init_fn gost_mac_sig_init;
static OSSL_FUNC_signature_set_ctx_md_params_fn gost_mac_sig_set_ctx_md_params;

static int gost_mac_sig_init(void *vctx, const char *mdname, void *vkey,
                             const OSSL_PARAM params[])
{
    GOST_MAC_LEGACY_CTX *ctx = vctx;
    const GOST_MAC_LEGACY_KEY *key = vkey;

    (void)params; /* nothing to set: the parameter set is fixed */
    if (ctx == NULL)
        return OSSL_ERR;
    /* The "digest" of this signature can only be the MAC itself */
    if (mdname != NULL && mdname[0] != '\0'
        && OPENSSL_strcasecmp(mdname, ctx->alg->name) != 0) {
        GOST_error(GOST_R_INVALID_DIGEST_TYPE);
        return OSSL_ERR;
    }
    if (key == NULL || !key->key_set) {
        GOST_error(GOST_R_MAC_KEY_NOT_SET);
        return OSSL_ERR;
    }
    gost_mac_legacy_clear(ctx);
    return gost_mac_legacy_start(ctx, key->key, sizeof(key->key));
}

/* EVP_MD_CTX_set_params() on the EVP_DigestSign*() context lands here */
static int gost_mac_sig_set_ctx_md_params(void *vctx, const OSSL_PARAM params[])
{
    GOST_MAC_LEGACY_CTX *ctx = vctx;
    const OSSL_PARAM *p;

    if (ctx == NULL)
        return OSSL_ERR;
    p = OSSL_PARAM_locate_const(params, OSSL_DIGEST_PARAM_TLSTREE);
    if (p != NULL)
        return gost_mac_legacy_tlstree(ctx, p);
    return OSSL_OK;
}

/* ------------------------------ digest ------------------------------- */
/*
 * A keyed digest, as gost-engine's MAC EVP_MDs were: the key is
 * the "key" ctx parameter (OSSL_MAC_PARAM_KEY); without it update/final
 * fail. libssl needs it to exist and to report the MAC size.
 */

static OSSL_FUNC_digest_init_fn gost_mac_md_init;
static OSSL_FUNC_digest_gettable_params_fn gost_mac_md_gettable_params;
static OSSL_FUNC_digest_set_ctx_params_fn gost_mac_md_set_ctx_params;

static int gost_mac_md_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    GOST_MAC_LEGACY_CTX *ctx = vctx;
    const OSSL_PARAM *p;

    if (ctx == NULL)
        return OSSL_ERR;
    p = OSSL_PARAM_locate_const(params, OSSL_MAC_PARAM_KEY);
    if (p != NULL) {
        const void *key = NULL;
        size_t keylen = 0;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &key, &keylen)
            || gost_mac_legacy_start(ctx, key, keylen) != OSSL_OK)
            return OSSL_ERR;
    }
    p = OSSL_PARAM_locate_const(params, OSSL_DIGEST_PARAM_TLSTREE);
    if (p != NULL)
        return gost_mac_legacy_tlstree(ctx, p);
    return OSSL_OK;
}

static int gost_mac_md_init(void *vctx, const OSSL_PARAM params[])
{
    GOST_MAC_LEGACY_CTX *ctx = vctx;

    if (ctx == NULL)
        return OSSL_ERR;
    /* Restart with the key already set, if any */
    if (ctx->keyed && gost_mac_legacy_start(ctx, NULL, 0) != OSSL_OK)
        return OSSL_ERR;
    return gost_mac_md_set_ctx_params(ctx, params);
}

static const OSSL_PARAM *gost_mac_md_settable_ctx_params(const GOST_MAC_LEGACY_ALG *alg)
{
    static const OSSL_PARAM key_tlstree[] = {
        OSSL_PARAM_octet_string(OSSL_MAC_PARAM_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_DIGEST_PARAM_TLSTREE, NULL, 0),
        OSSL_PARAM_END
    };
    static const OSSL_PARAM key[] = {
        OSSL_PARAM_octet_string(OSSL_MAC_PARAM_KEY, NULL, 0),
        OSSL_PARAM_END
    };

    return alg->tlstree != NULL ? key_tlstree : key;
}

static int gost_mac_md_get_params(const GOST_MAC_LEGACY_ALG *alg,
                                  OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_SIZE);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, alg->size))
        return OSSL_ERR;
    p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_BLOCK_SIZE);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, alg->block_size))
        return OSSL_ERR;
    return OSSL_OK;
}

static const OSSL_PARAM *gost_mac_md_gettable_params(void *provctx)
{
    static const OSSL_PARAM gettable[] = {
        OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_SIZE, NULL),
        OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_BLOCK_SIZE, NULL),
        OSSL_PARAM_END
    };

    (void)provctx; /* mark as unused */
    return gettable;
}

/* ------------------------- per-MAC dispatch ------------------------- */

#define IMPLEMENT_GOST_MAC_LEGACY(prefix, macname, size, block_size, tlstree) \
static const GOST_MAC_LEGACY_ALG prefix##_legacy_alg = {                    \
    (macname), (size), (block_size), (tlstree)                              \
};                                                                          \
static OSSL_FUNC_keymgmt_query_operation_name_fn prefix##_operation_name;   \
static const char *prefix##_operation_name(int operation_id)                \
{                                                                           \
    return operation_id == OSSL_OP_SIGNATURE ? (macname) : NULL;            \
}                                                                           \
static OSSL_FUNC_signature_newctx_fn prefix##_sig_newctx;                   \
static void *prefix##_sig_newctx(void *provctx, const char *propq)          \
{                                                                           \
    (void)propq; /* mark as unused */                                       \
    return gost_mac_legacy_newctx(provctx, &prefix##_legacy_alg);           \
}                                                                           \
static OSSL_FUNC_signature_settable_ctx_md_params_fn                        \
    prefix##_sig_settable_ctx_md_params;                                    \
static const OSSL_PARAM *prefix##_sig_settable_ctx_md_params(void *vctx)    \
{                                                                           \
    (void)vctx; /* mark as unused */                                        \
    return gost_mac_legacy_tlstree_params(&prefix##_legacy_alg);            \
}                                                                           \
static OSSL_FUNC_digest_newctx_fn prefix##_md_newctx;                       \
static void *prefix##_md_newctx(void *provctx)                              \
{                                                                           \
    return gost_mac_legacy_newctx(provctx, &prefix##_legacy_alg);           \
}                                                                           \
static OSSL_FUNC_digest_get_params_fn prefix##_md_get_params;               \
static int prefix##_md_get_params(OSSL_PARAM params[])                      \
{                                                                           \
    return gost_mac_md_get_params(&prefix##_legacy_alg, params);            \
}                                                                           \
static OSSL_FUNC_digest_settable_ctx_params_fn                              \
    prefix##_md_settable_ctx_params;                                        \
static const OSSL_PARAM *prefix##_md_settable_ctx_params(void *vctx,        \
                                                         void *provctx)     \
{                                                                           \
    (void)vctx;    /* mark as unused */                                     \
    (void)provctx; /* mark as unused */                                     \
    return gost_mac_md_settable_ctx_params(&prefix##_legacy_alg);           \
}                                                                           \
const OSSL_DISPATCH prefix##_legacy_keymgmt_functions[] = {                 \
    { OSSL_FUNC_KEYMGMT_NEW, (fptr_t)gost_mac_key_new },                    \
    { OSSL_FUNC_KEYMGMT_FREE, (fptr_t)gost_mac_key_free },                  \
    { OSSL_FUNC_KEYMGMT_DUP, (fptr_t)gost_mac_key_dup },                    \
    { OSSL_FUNC_KEYMGMT_HAS, (fptr_t)gost_mac_key_has },                    \
    { OSSL_FUNC_KEYMGMT_IMPORT, (fptr_t)gost_mac_key_import },              \
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (fptr_t)gost_mac_key_types },         \
    { OSSL_FUNC_KEYMGMT_EXPORT, (fptr_t)gost_mac_key_export },              \
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES, (fptr_t)gost_mac_key_types },         \
    { OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME,                               \
      (fptr_t)prefix##_operation_name },                                    \
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (fptr_t)gost_mac_key_gen_init },          \
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS,                                     \
      (fptr_t)gost_mac_key_gen_set_params },                                \
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,                                \
      (fptr_t)gost_mac_key_gen_settable_params },                           \
    { OSSL_FUNC_KEYMGMT_GEN, (fptr_t)gost_mac_key_gen },                    \
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (fptr_t)gost_mac_key_gen_cleanup },    \
    OSSL_DISPATCH_END                                                       \
};                                                                          \
const OSSL_DISPATCH prefix##_legacy_signature_functions[] = {               \
    { OSSL_FUNC_SIGNATURE_NEWCTX, (fptr_t)prefix##_sig_newctx },            \
    { OSSL_FUNC_SIGNATURE_FREECTX, (fptr_t)gost_mac_legacy_freectx },       \
    { OSSL_FUNC_SIGNATURE_DUPCTX, (fptr_t)gost_mac_legacy_dupctx },         \
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (fptr_t)gost_mac_sig_init },    \
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE,                               \
      (fptr_t)gost_mac_legacy_update },                                     \
    { OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL, (fptr_t)gost_mac_legacy_final },\
    { OSSL_FUNC_SIGNATURE_SET_CTX_MD_PARAMS,                                \
      (fptr_t)gost_mac_sig_set_ctx_md_params },                             \
    { OSSL_FUNC_SIGNATURE_SETTABLE_CTX_MD_PARAMS,                           \
      (fptr_t)prefix##_sig_settable_ctx_md_params },                        \
    OSSL_DISPATCH_END                                                       \
};                                                                          \
const OSSL_DISPATCH prefix##_legacy_digest_functions[] = {                  \
    { OSSL_FUNC_DIGEST_NEWCTX, (fptr_t)prefix##_md_newctx },                \
    { OSSL_FUNC_DIGEST_FREECTX, (fptr_t)gost_mac_legacy_freectx },          \
    { OSSL_FUNC_DIGEST_DUPCTX, (fptr_t)gost_mac_legacy_dupctx },            \
    { OSSL_FUNC_DIGEST_INIT, (fptr_t)gost_mac_md_init },                    \
    { OSSL_FUNC_DIGEST_UPDATE, (fptr_t)gost_mac_legacy_update },            \
    { OSSL_FUNC_DIGEST_FINAL, (fptr_t)gost_mac_legacy_final },              \
    { OSSL_FUNC_DIGEST_GET_PARAMS, (fptr_t)prefix##_md_get_params },        \
    { OSSL_FUNC_DIGEST_GETTABLE_PARAMS,                                     \
      (fptr_t)gost_mac_md_gettable_params },                                \
    { OSSL_FUNC_DIGEST_SET_CTX_PARAMS, (fptr_t)gost_mac_md_set_ctx_params },\
    { OSSL_FUNC_DIGEST_SETTABLE_CTX_PARAMS,                                 \
      (fptr_t)prefix##_md_settable_ctx_params },                            \
    OSSL_DISPATCH_END                                                       \
};

/* TLS_GOSTR341112_256_WITH_28147_CNT_IMIT (RFC 9189): gostIMIT28147 */
IMPLEMENT_GOST_MAC_LEGACY(gost28147_89_12_mac, SN_gost_mac_12, 4, 8, NULL)

/* TLS_GOSTR341112_256_WITH_{MAGMA,KUZNYECHIK}_CTR_OMAC (RFC 9189): OMAC
 * of the full block size, rekeyed per record by TLSTREE */
IMPLEMENT_GOST_MAC_LEGACY(magma_mac, SN_magma_mac, 8, 8,
                          gost_tlstree_magma_cbc)
IMPLEMENT_GOST_MAC_LEGACY(grasshopper_mac, SN_kuznyechik_mac, 16, 16,
                          gost_tlstree_grasshopper_cbc)

#ifdef GOST_LEGACY_TLS
/* GOST2001-GOST89-GOST89 (legacy, TLS_GOSTR341001_WITH_28147_CNT_IMIT) */
IMPLEMENT_GOST_MAC_LEGACY(gost28147_89_mac, SN_id_Gost28147_89_MAC, 4, 8, NULL)
#endif

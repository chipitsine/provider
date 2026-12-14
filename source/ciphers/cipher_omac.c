/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * "ctr-acpkm-omac": combined encrypt-and-authenticate GOST cipher
 * (id-tc26-cipher-gostr3412_2015-{magma,kuznyechik}-ctracpkm-omac).
 */

#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <gost/crypto.h>
#include <gost/errors.h>
#include <gost/kdf.h>
#include <gost/provider.h>
#include <gost/compat.h>

/* Not a standard OSSL_CIPHER_PARAM_*: the 8-byte per-message KDF-TREE seed
 * (RFC 9337 section 7.3's "ukm"). Transported in the PBES2 AlgorithmIdentifier
 * params; the sender generates it randomly and the receiver needs it to
 * re-derive the same cipher/MAC keys. */
#define OSSL_CIPHER_PARAM_GOST_KDF_SEED "kdf-seed"

/*
 * CMS content-mac attribute (Р 1323565.1.025-2019 section 13.4): in CMS the
 * encrypted MAC travels in unprotectedAttrs instead of after the
 * ciphertext. libcrypto (EVP_CTRL_PROCESS_UNPROTECTED) passes the
 * STACK_OF(X509_ATTRIBUTE) * in this param (OSSL_PARAM_OCTET_PTR): set on
 * decrypt (read the expected MAC), get after encrypt (add the attribute).
 * OSSL_CIPHER_PARAM_UNPROTECTED comes from the OpenSSL patch.
 */
#define OID_GOST_CMS_MAC_ATTR "1.2.643.7.1.0.6.1.1" /* id-cms-mac-attr */

/*
 * TLS 1.2 mode: MAGMA/KUZNYECHIK_CTR_OMAC records protected by this cipher
 * as one AEAD-style unit (EVP_CTRL_AEAD_SET_MAC_KEY, EVP_CTRL_AEAD_TLS1_AAD,
 * EVP_CTRL_TLSTREE). Disabled: libssl protects these records the stock way
 * (MAC, then encryption), with magma/kuznyechik-ctr-acpkm (TLSTREE in the
 * ciphers) and the "MAC as signature" magma/kuznyechik-mac
 * (macs/mac_legacy.c). The AEAD path got the record number
 * wrong: tls1_cipher() bumps the sequence number before EVP_CTRL_TLSTREE
 * for AEAD ciphers. GOST_CIPHER_OMAC_TLS12 is not defined anywhere; the
 * code only works with the libssl patch that registered the suites as
 * SSL_*_CTR_ACPKM_OMAC.
 */

#define GOST_CIPHER_OMAC_KEY_LEN      32
#define GOST_CIPHER_OMAC_KDF_SEED_LEN 8
#define GOST_CIPHER_OMAC_MAX_IV_LEN   8
#define GOST_CIPHER_OMAC_MAX_MAC_LEN  16
/* KEG-style split of the KDF-TREE output: cipher_key || mac_key */
#define GOST_CIPHER_OMAC_KEYS_LEN       (2 * GOST_CIPHER_OMAC_KEY_LEN)
#define GOST_CIPHER_OMAC_CIPHER_KEY_OFF 0
#define GOST_CIPHER_OMAC_MAC_KEY_OFF    GOST_CIPHER_OMAC_KEY_LEN

/* Gost3412-15-Encryption-Parameters ::= SEQUENCE { ukm OCTET STRING }.
 * RFC 9337 section 5.1.1, steps 6 and 8 (confirmed against the RFC text,
 * not assumed): ukm = S' || seed, where S' is ctx->alg->iv_len octets
 * used DIRECTLY as the CTR-ACPKM IV (not derived -- a straight slice) and
 * the trailing GOST_CIPHER_OMAC_KDF_SEED_LEN octets seed KDF_TREE. Total
 * ukm length = iv_len + 8 = 16 (Kuznyechik) / 12 (Magma), matching the
 * RFC's "n takes a value of 12 or 16 octets" -- this is why decrypt was
 * still failing with "IV not initialized" even after the seed round-trip
 * alone was wired up: the IV is part of the same ukm, not independent.
 * Hand-rolled DER instead of an ASN1 template: both the SEQUENCE and
 * OCTET STRING headers stay in the single-byte short-form length range
 * for these sizes, so the whole encoding is two constant 2-byte headers
 * plus the payload -- nothing a template would simplify. */
#define GOST_CIPHER_OMAC_MAX_UKM_LEN (GOST_CIPHER_OMAC_MAX_IV_LEN + GOST_CIPHER_OMAC_KDF_SEED_LEN)
#define GOST_CIPHER_OMAC_MAX_UKM_DER_LEN (4 + GOST_CIPHER_OMAC_MAX_UKM_LEN)

/* section_size field is a ACPKM section size N of the CMS/PKCS#12 (PBES2) mode: 8 KB / 256 KB,
 * Р 1323565.1.025-2019 8.3.1 (as gost-engine); the inner cipher's own
 * default (1 KB / 4 KB) is the TLS 1.2 value */
typedef struct {
    const char *cipher;  /* "magma-ctr-acpkm" / "kuznyechik-ctr-acpkm" */
    int cipher_nid;      /* NID_magma_ctr_acpkm_omac / NID_kuznyechik_ctr_acpkm_omac */
    int mac_nid;         /* NID_magma_mac / NID_grasshopper_mac (plain OMAC) */
    size_t iv_len;       /* 4 / 8 */
    size_t mac_len;      /* 8 / 16 -- also the tag length */
    size_t section_size;
} GOST_cipher_omac;

static const GOST_cipher_omac magma_ctr_acpkm_omac = {
    SN_magma_ctr_acpkm,         /* cipher name */
    NID_magma_ctr_acpkm_omac,   /* cipher NID */
    NID_magma_mac,              /* mac NID */
    4,                          /* iv length */
    8,                          /* mac length */
    8 * 1024                    /* CMS/PKCS#12 section size */
};

static const GOST_cipher_omac grasshopper_ctr_acpkm_omac = {
    SN_kuznyechik_ctr_acpkm,        /* cipher name */
    NID_kuznyechik_ctr_acpkm_omac,  /* cipher NID */
    NID_grasshopper_mac,            /* mac NID */
    8,                              /* iv length */
    16,                             /* mac length */
    256 * 1024                      /* CMS/PKCS#12 section size */
};

#ifdef GOST_CIPHER_OMAC_TLS12
typedef struct {
    unsigned char mac_root[GOST_CIPHER_OMAC_KEY_LEN]; /* K_MAC root, via AEAD_MAC_KEY */
    int mac_root_set;
    unsigned char enc_key[GOST_CIPHER_OMAC_KEY_LEN]; /* per-record K_ENC^seq */
    unsigned char mac_key[GOST_CIPHER_OMAC_KEY_LEN]; /* per-record K_MAC^seq */
    unsigned char seq[8];
    int tlstree_set;
    unsigned char header[13]; /* seq(8) || type(1) || version(2) || length(2) */
    size_t payload_len;       /* plaintext length, from the AAD's length field */
    int header_set;
} TLS_OMAC_CTX;
#endif /* GOST_CIPHER_OMAC_TLS12 */

typedef struct {
    unsigned char kdf_seed[GOST_CIPHER_OMAC_KDF_SEED_LEN];
    int kdf_seed_set;
    unsigned char tag[GOST_CIPHER_OMAC_MAX_MAC_LEN];
    int tag_set;             /* decrypt: expected (encrypted) tag supplied */
    int tag_ready;           /* encrypt: final tag computed, gettable */
} PKCS12_OMAC_CTX;

/*
 * Shared ctx: key/iv/actx/mctx and the two mode sub-structs below are all
 * that's genuinely common between TLS 1.2 and PKCS#12 use -- both need an
 * inner CTR-ACPKM cipher and OMAC/CMAC MAC bound via gost_cipher_omac_bind()
 * below, but derive their keys and frame the record completely
 * differently, so each owns its own private sub-struct instead of a pile
 * of fields the other mode ignores.
 */
typedef struct {
    PROVIDER_CTX *provctx;
    const GOST_cipher_omac *alg;
    EVP_CIPHER_CTX *actx;   /* CTR-ACPKM, keyed with the derived cipher key */
    EVP_MAC *mac;           /* fetched once at newctx time */
    EVP_MAC_CTX *mctx;      /* keyed with the derived MAC key once started */
    unsigned char master_key[GOST_CIPHER_OMAC_KEY_LEN]; /* PKCS12: KDF-TREE master key. TLS: K_ENC root. */
    int key_set;
    unsigned char iv[GOST_CIPHER_OMAC_MAX_IV_LEN]; /* TLS: connection base IV, not the per-record one */
    int iv_set;
    int encrypt;
    int started;            /* keys derived, actx/mctx live */
    int prf;                /* PBE pseudo-random function nid, see gost_cipher_omac_init_prf() */

#ifdef GOST_CIPHER_OMAC_TLS12
    /*
     * TLS 1.2 mode (R 1323565.1.020-2018, MAGMA/KUZNYECHIK_CTR_OMAC) */
    TLS_OMAC_CTX tls;
#endif

    /* PKCS#12/RFC 9337 mode */
    PKCS12_OMAC_CTX pkcs12;

} GOST_CIPHER_OMAC_CTX;

static OSSL_FUNC_cipher_freectx_fn gost_cipher_omac_freectx;
static OSSL_FUNC_cipher_dupctx_fn gost_cipher_omac_dupctx;
static OSSL_FUNC_cipher_encrypt_init_fn gost_cipher_omac_encrypt_init;
static OSSL_FUNC_cipher_decrypt_init_fn gost_cipher_omac_decrypt_init;
static OSSL_FUNC_cipher_update_fn gost_cipher_omac_update;
static OSSL_FUNC_cipher_final_fn gost_cipher_omac_final;
static OSSL_FUNC_cipher_gettable_params_fn gost_cipher_omac_gettable_params;
static OSSL_FUNC_cipher_get_ctx_params_fn gost_cipher_omac_get_ctx_params;
static OSSL_FUNC_cipher_gettable_ctx_params_fn gost_cipher_omac_gettable_ctx_params;
static OSSL_FUNC_cipher_set_ctx_params_fn gost_cipher_omac_set_ctx_params;
static OSSL_FUNC_cipher_settable_ctx_params_fn gost_cipher_omac_settable_ctx_params;

/* Forward declarations for the two mode sections further down, so the
 * shared dispatch logic in this section can route to them regardless of
 * file order. */
#ifdef GOST_CIPHER_OMAC_TLS12
static int gost_cipher_omac_tls_set_params(GOST_CIPHER_OMAC_CTX *ctx,
                                           const OSSL_PARAM params[]);
static int gost_cipher_omac_tls_get_params(GOST_CIPHER_OMAC_CTX *ctx,
                                           OSSL_PARAM params[]);
static int gost_cipher_omac_tls_start(GOST_CIPHER_OMAC_CTX *ctx);
static int gost_cipher_omac_tls_update(GOST_CIPHER_OMAC_CTX *ctx,
                                       unsigned char *out, size_t *outl, size_t outsize,
                                       const unsigned char *in, size_t inl);
#endif
static int gost_cipher_omac_pkcs12_set_params(GOST_CIPHER_OMAC_CTX *ctx,
                                              const OSSL_PARAM params[]);
static int gost_cipher_omac_pkcs12_get_params(GOST_CIPHER_OMAC_CTX *ctx,
                                              OSSL_PARAM params[]);
static int gost_cipher_omac_pkcs12_start(GOST_CIPHER_OMAC_CTX *ctx);
static int gost_cipher_omac_pkcs12_update(GOST_CIPHER_OMAC_CTX *ctx,
                                          unsigned char *out, size_t *outl, size_t outsize,
                                          const unsigned char *in, size_t inl);
static int gost_cipher_omac_pkcs12_final(GOST_CIPHER_OMAC_CTX *ctx,
                                         unsigned char *out, size_t *outl, size_t outsize);

/* ====================================================================
 * Shared plumbing: struct/provider registration and the dispatch logic
 * genuinely common to both modes. Everything mode-specific lives in the
 * two sections further down instead of here.
 * ==================================================================== */

static const OSSL_PARAM *gost_cipher_omac_gettable_params(void *provctx)
{
    static const OSSL_PARAM gettable[] = {
        OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_BLOCK_SIZE, NULL),
#ifdef GOST_CIPHER_OMAC_TLS12
        /* EVP_CIPH_FLAG_AEAD_CIPHER: makes tls1_cipher() take the AEAD path */
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_AEAD, NULL),
#endif
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_CIPHER_WITH_MAC, NULL),
        OSSL_PARAM_END
    };

    (void)provctx; /* mark as unused */
    return gettable;
}

static int gost_cipher_omac_get_params(OSSL_PARAM params[], const GOST_cipher_omac *alg)
{
    OSSL_PARAM *p;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_MODE);
    if (p != NULL && !OSSL_PARAM_set_uint(p, EVP_CIPH_CTR_MODE))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, GOST_CIPHER_OMAC_KEY_LEN))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, alg->iv_len))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_BLOCK_SIZE);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, 1)) /* MUST stay 1. */
        return OSSL_ERR;

#ifdef GOST_CIPHER_OMAC_TLS12
    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD);
    if (p != NULL && !OSSL_PARAM_set_int(p, 1))
        return OSSL_ERR;
#endif

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_CIPHER_WITH_MAC);
    if (p != NULL && !OSSL_PARAM_set_int(p, 1))
        return OSSL_ERR;

    return OSSL_OK;
}

#define IMPLEMENT_CIPHER_OMAC_GET_PARAMS(name)                    \
static OSSL_FUNC_cipher_get_params_fn name##_ctr_acpkm_omac_get_params; \
static int name##_ctr_acpkm_omac_get_params(OSSL_PARAM *params)   \
{                                                                 \
    return gost_cipher_omac_get_params(params, &name##_ctr_acpkm_omac); \
}

static const OSSL_PARAM *gost_cipher_omac_gettable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM gettable[] = {
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_AEAD_TAGLEN, NULL),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_GOST_KDF_SEED, NULL, 0),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD, NULL),
        OSSL_PARAM_int(OSSL_CIPHER_PARAM_PBE_PRF, NULL),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS, NULL, 0),
        OSSL_PARAM_octet_ptr(OSSL_CIPHER_PARAM_UNPROTECTED, NULL, 0),
        OSSL_PARAM_END
    };

    (void)cctx;     /* mark as unused */
    (void)provctx;  /* mark as unused */
    return gettable;
}

static int gost_cipher_omac_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    GOST_CIPHER_OMAC_CTX *ctx = (GOST_CIPHER_OMAC_CTX *)vctx;
    OSSL_PARAM *p;

    if (ctx == NULL || ctx->alg == NULL)
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, GOST_CIPHER_OMAC_KEY_LEN))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->alg->iv_len))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAGLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->alg->mac_len))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_PBE_PRF);
    if (p != NULL && !OSSL_PARAM_set_int(p, ctx->prf))
        return OSSL_ERR;

#ifdef GOST_CIPHER_OMAC_TLS12
    if (gost_cipher_omac_tls_get_params(ctx, params) != OSSL_OK)
        return OSSL_ERR;
#endif
    if (gost_cipher_omac_pkcs12_get_params(ctx, params) != OSSL_OK)
        return OSSL_ERR;

    return OSSL_OK;
}

static const OSSL_PARAM *gost_cipher_omac_settable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM settable[] = {
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_GOST_KDF_SEED, NULL, 0),
#ifdef GOST_CIPHER_OMAC_TLS12
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_MAC_KEY, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_TLSTREE, NULL, 0),
#endif
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS, NULL, 0),
        OSSL_PARAM_octet_ptr(OSSL_CIPHER_PARAM_UNPROTECTED, NULL, 0),
        OSSL_PARAM_END
    };

    (void)cctx;     /* mark as unused */
    (void)provctx;  /* mark as unused */
    return settable;
}

static int gost_cipher_omac_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    GOST_CIPHER_OMAC_CTX *ctx = (GOST_CIPHER_OMAC_CTX *)vctx;

    if (ctx == NULL || ctx->alg == NULL)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

#ifdef GOST_CIPHER_OMAC_TLS12
    if (gost_cipher_omac_tls_set_params(ctx, params) != OSSL_OK)
        return OSSL_ERR;
#endif
    if (gost_cipher_omac_pkcs12_set_params(ctx, params) != OSSL_OK)
        return OSSL_ERR;

    return OSSL_OK;
}

static void *gost_cipher_omac_newctx(void *provctx, const GOST_cipher_omac *alg)
{
    GOST_CIPHER_OMAC_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx == NULL)
        return NULL;

    ctx->provctx = (PROVIDER_CTX *)provctx;
    ctx->alg = alg;

    ctx->mac = EVP_MAC_fetch(NULL, OBJ_nid2sn(alg->mac_nid), NULL);
    if (ctx->mac == NULL) {
        GOST_error(GOST_R_INVALID_MAC_PARAMS);
        OPENSSL_free(ctx);
        return NULL;
    }

    ctx->mctx = EVP_MAC_CTX_new(ctx->mac);
    if (ctx->mctx == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        EVP_MAC_free(ctx->mac);
        OPENSSL_free(ctx);
        return NULL;
    }

    ctx->actx = EVP_CIPHER_CTX_new();
    if (ctx->actx == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        EVP_MAC_CTX_free(ctx->mctx);
        EVP_MAC_free(ctx->mac);
        OPENSSL_free(ctx);
        return NULL;
    }

    return ctx;
}

#define IMPLEMENT_CIPHER_OMAC_NEWCTX(name)                          \
static OSSL_FUNC_cipher_newctx_fn name##_ctr_acpkm_omac_newctx;     \
static void *name##_ctr_acpkm_omac_newctx(void *provctx)            \
{                                                                   \
    return gost_cipher_omac_newctx(provctx, &name##_ctr_acpkm_omac);\
}

static void gost_cipher_omac_freectx(void *vctx)
{
    GOST_CIPHER_OMAC_CTX *ctx = (GOST_CIPHER_OMAC_CTX *)vctx;
    if (ctx != NULL) {
        EVP_CIPHER_CTX_free(ctx->actx);
        EVP_MAC_CTX_free(ctx->mctx);
        EVP_MAC_free(ctx->mac);
        OPENSSL_clear_free(ctx, sizeof(*ctx));
    }
}

static void *gost_cipher_omac_dupctx(void *vctx)
{
    GOST_CIPHER_OMAC_CTX *ctx = (GOST_CIPHER_OMAC_CTX *)vctx;
    GOST_CIPHER_OMAC_CTX *dst;

    if (ctx == NULL)
        return NULL;

    dst = OPENSSL_malloc(sizeof(*dst));
    if (dst == NULL)
        return NULL;

    *dst = *ctx;
    dst->actx = NULL;
    dst->mctx = NULL;
    dst->mac = NULL;

    if (ctx->mac != NULL) {
        if (!EVP_MAC_up_ref(ctx->mac)) {
            OPENSSL_free(dst);
            return NULL;
        }
        dst->mac = ctx->mac;
    }

    if (ctx->mctx != NULL) {
        dst->mctx = EVP_MAC_CTX_dup(ctx->mctx);
        if (dst->mctx == NULL) {
            gost_cipher_omac_freectx(dst);
            return NULL;
        }
    }

    if (ctx->actx != NULL) {
        dst->actx = EVP_CIPHER_CTX_dup(ctx->actx);
        if (dst->actx == NULL) {
            gost_cipher_omac_freectx(dst);
            return NULL;
        }
    }

    return dst;
}

/* Bind actx/mctx to the keys/IV a mode's start function derived, and mark
 * the context started. The one piece of "run the inner cipher/MAC" work
 * that doesn't differ between TLS and PKCS#12 -- both call this once they
 * have their own cipher_key/mac_key/record_iv ready. */
static int gost_cipher_omac_bind(GOST_CIPHER_OMAC_CTX *ctx,
                                 const unsigned char *cipher_key,
                                 const unsigned char *mac_key,
                                 const unsigned char *record_iv)
{
    EVP_CIPHER *acpkm_cipher = EVP_CIPHER_fetch(NULL, ctx->alg->cipher, NULL);
    int ret = OSSL_ERR;

    if (acpkm_cipher == NULL) {
        GOST_error(GOST_R_CIPHER_NOT_FOUND);
        return OSSL_ERR;
    }

    if (!EVP_CipherInit_ex2(ctx->actx, acpkm_cipher, cipher_key, record_iv,
                            ctx->encrypt, NULL)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto err;
    }

    if (!EVP_MAC_init(ctx->mctx, mac_key, GOST_CIPHER_OMAC_KEY_LEN, NULL)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto err;
    }

    ctx->started = 1;
    ret = OSSL_OK;

err:
    EVP_CIPHER_free(acpkm_cipher);
    return ret;
}

/*
 * Deferred until the first update()/final() (rather than done in
 * encrypt/decrypt_init) so the standard two-phase EVP init idiom -- bind
 * with key=NULL,iv=NULL first, supply key/iv in a later call -- works.
 */
static int gost_cipher_omac_start(GOST_CIPHER_OMAC_CTX *ctx)
{
    if (ctx->started)
        return OSSL_OK;

    if (!ctx->key_set) {
        GOST_error(GOST_R_KEY_IS_NOT_INITIALIZED);
        return OSSL_ERR;
    }
    if (!ctx->iv_set) {
        GOST_error(GOST_R_INVALID_IV_LENGTH);
        return OSSL_ERR;
    }

#ifdef GOST_CIPHER_OMAC_TLS12
    if (ctx->tls.mac_root_set)
        return gost_cipher_omac_tls_start(ctx);
#endif
    return gost_cipher_omac_pkcs12_start(ctx);
}

static int gost_cipher_omac_set_key(GOST_CIPHER_OMAC_CTX *ctx,
                                    const unsigned char *key, size_t keylen)
{
    if (key == NULL)
        return OSSL_OK; /* two-phase init: nothing to do yet */

    if (keylen != GOST_CIPHER_OMAC_KEY_LEN) {
        GOST_error(GOST_R_INVALID_MAC_KEY_LENGTH);
        return OSSL_ERR;
    }
    memcpy(ctx->master_key, key, keylen);
    ctx->key_set = 1;
    ctx->started = 0;
    return OSSL_OK;
}

static int gost_cipher_omac_set_iv(GOST_CIPHER_OMAC_CTX *ctx,
                                   const unsigned char *iv, size_t ivlen)
{
    if (iv == NULL)
        return OSSL_OK; /* two-phase init: nothing to do yet */

    if (ivlen != ctx->alg->iv_len) {
        GOST_error(GOST_R_INVALID_IV_LENGTH);
        return OSSL_ERR;
    }
    memcpy(ctx->iv, iv, ivlen);
    ctx->iv_set = 1;
    ctx->started = 0;
    return OSSL_OK;
}

static int gost_cipher_omac_init_prf(GOST_CIPHER_OMAC_CTX *ctx)
{
    const char *params = provider_get_param(ctx->provctx, GOST_PARAM_PBE_PARAMS);
    int nid = NID_id_tc26_hmac_gost_3411_2012_512;

    if (params != NULL) {
        switch (OBJ_txt2nid(params)) {
        case NID_id_GostR3411_94:
            nid = NID_id_HMACGostR3411_94;
            break;
        case NID_id_GostR3411_2012_256:
            nid = NID_id_tc26_hmac_gost_3411_2012_256;
            break;
        case NID_id_GostR3411_2012_512:
            nid = NID_id_tc26_hmac_gost_3411_2012_512;
            break;
        }
    }
    ctx->prf = nid;
    return nid;
}

static int gost_cipher_omac_init(void *vctx, int enc,
                                 const unsigned char *key, size_t keylen,
                                 const unsigned char *iv, size_t ivlen,
                                 const OSSL_PARAM params[])
{
    GOST_CIPHER_OMAC_CTX *ctx = (GOST_CIPHER_OMAC_CTX *)vctx;

    if (ctx == NULL || ctx->alg == NULL)
        return OSSL_ERR;

    ctx->encrypt = enc;
    ctx->pkcs12.tag_set = 0;
    ctx->pkcs12.tag_ready = 0;
    gost_cipher_omac_init_prf(ctx);

    if (gost_cipher_omac_set_key(ctx, key, keylen) != OSSL_OK)
        return OSSL_ERR;

    if (gost_cipher_omac_set_iv(ctx, iv, ivlen) != OSSL_OK)
        return OSSL_ERR;

    if (gost_cipher_omac_set_ctx_params(vctx, params) != OSSL_OK)
        return OSSL_ERR;

    return OSSL_OK;
}

static int gost_cipher_omac_encrypt_init(void *vctx,
                                         const unsigned char *key, size_t keylen,
                                         const unsigned char *iv, size_t ivlen,
                                         const OSSL_PARAM params[])
{
    return gost_cipher_omac_init(vctx, 1, key, keylen, iv, ivlen, params);
}

static int gost_cipher_omac_decrypt_init(void *vctx,
                                         const unsigned char *key, size_t keylen,
                                         const unsigned char *iv, size_t ivlen,
                                         const OSSL_PARAM params[])
{
    return gost_cipher_omac_init(vctx, 0, key, keylen, iv, ivlen, params);
}

static int gost_cipher_omac_update(void *vctx,
                                   unsigned char *out, size_t *outl, size_t outsize,
                                   const unsigned char *in, size_t inl)
{
    GOST_CIPHER_OMAC_CTX *ctx = (GOST_CIPHER_OMAC_CTX *)vctx;

    if (ctx == NULL || outl == NULL)
        return OSSL_ERR;

    if (in == NULL || inl == 0) {
        *outl = 0;
        return OSSL_OK;
    }

    if (!ctx->started && gost_cipher_omac_start(ctx) != OSSL_OK)
        return OSSL_ERR;

#ifdef GOST_CIPHER_OMAC_TLS12
    if (ctx->tls.mac_root_set)
        return gost_cipher_omac_tls_update(ctx, out, outl, outsize, in, inl);
#endif
    return gost_cipher_omac_pkcs12_update(ctx, out, outl, outsize, in, inl);
}

static int gost_cipher_omac_final(void *vctx,
                                  unsigned char *out, size_t *outl, size_t outsize)
{
    GOST_CIPHER_OMAC_CTX *ctx = (GOST_CIPHER_OMAC_CTX *)vctx;

    if (ctx == NULL || outl == NULL)
        return OSSL_ERR;

    if (!ctx->started && gost_cipher_omac_start(ctx) != OSSL_OK)
        return OSSL_ERR;

#ifdef GOST_CIPHER_OMAC_TLS12
    if (ctx->tls.mac_root_set) {
        /* TLS mode: tls1_cipher() never calls final() at all -- everything
         * happens in the one update() call per record. Nothing to do, but
         * stay well-defined rather than silently accepting a call the real
         * caller never makes. */
        *outl = 0;
        return OSSL_OK;
    }
#endif

    return gost_cipher_omac_pkcs12_final(ctx, out, outl, outsize);
}

#ifdef GOST_CIPHER_OMAC_TLS12
/* ====================================================================
 * TLS 1.2 mode (R 1323565.1.020-2018, MAGMA/KUZNYECHIK_CTR_OMAC).
 * ==================================================================== */

/* TLS record IV (R 1323565.1.020-2018, formula 9): the connection's base
 * IV plus the low iv_len bytes of the 8-byte seqnum, added byte-wise with
 * carry (mod 2^(8*iv_len)) -- there is no per-record explicit IV on the
 * wire for this ciphersuite. Same construction gost-engine's own
 * magma_cipher_ctl() uses for the older separate-MAC ciphersuite. */
static void gost_cipher_omac_record_iv(const GOST_cipher_omac *alg,
                                       const unsigned char *base_iv,
                                       const unsigned char *seq,
                                       unsigned char *out_iv)
{
    size_t ivlen = alg->iv_len;
    size_t off = 8 - ivlen; /* seq is always 8 bytes */
    int carry = 0;
    int j;

    for (j = (int)ivlen - 1; j >= 0; j--) {
        int b = base_iv[j] + seq[off + j] + carry;
        carry = (b > 255) ? 1 : 0;
        out_iv[j] = (unsigned char)b;
    }
}

/* Per-record rekey: independently TLSTREE-diversify both K_ENC
 * (master_key) and K_MAC (mac_root) from the 8-byte record sequence
 * number. Seeds are gost_tlstree_{magma,grasshopper}_cbc()'s -- verified
 * against R 1323565.1.020-2018 table 10.6.1 (MAGMA/KUZNYECHIK_CTR_OMAC),
 * byte-reversal accounted for. */
static int gost_cipher_omac_tlstree_derive(GOST_CIPHER_OMAC_CTX *ctx,
                                           const unsigned char *seq, size_t seqlen)
{
    int ok;

    if (ctx->alg->cipher_nid == NID_magma_ctr_acpkm_omac)
        ok = gost_tlstree_magma_cbc(ctx->master_key, sizeof(ctx->master_key),
                                    seq, seqlen, ctx->tls.enc_key, sizeof(ctx->tls.enc_key))
          && gost_tlstree_magma_cbc(ctx->tls.mac_root, sizeof(ctx->tls.mac_root),
                                    seq, seqlen, ctx->tls.mac_key, sizeof(ctx->tls.mac_key));
    else
        ok = gost_tlstree_grasshopper_cbc(ctx->master_key, sizeof(ctx->master_key),
                                          seq, seqlen, ctx->tls.enc_key, sizeof(ctx->tls.enc_key))
          && gost_tlstree_grasshopper_cbc(ctx->tls.mac_root, sizeof(ctx->tls.mac_root),
                                          seq, seqlen, ctx->tls.mac_key, sizeof(ctx->tls.mac_key));
    if (!ok)
        return OSSL_ERR;

    memcpy(ctx->tls.seq, seq, sizeof(ctx->tls.seq));
    ctx->tls.tlstree_set = 1;
    ctx->started = 0; /* per-record keys changed -- rebind actx/mctx before use */
    return OSSL_OK;
}

static int gost_cipher_omac_tls_set_params(GOST_CIPHER_OMAC_CTX *ctx,
                                           const OSSL_PARAM params[])
{
    const OSSL_PARAM *p;

    /* Set once per epoch by tls1_set_crypto_state()'s EVP_CTRL_AEAD_SET_
     * MAC_KEY translation: the independent K_MAC root (never derived from
     * master_key/K_ENC). Its presence is what switches this ctx into TLS
     * 1.2 mode for good -- PKCS#12 callers never set it. */
    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_MAC_KEY);
    if (p != NULL) {
        const void *tmp = NULL;
        size_t tmplen = 0;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &tmp, &tmplen))
            return OSSL_ERR;
        if (tmplen != sizeof(ctx->tls.mac_root)) {
            GOST_error(GOST_R_INVALID_MAC_KEY_LENGTH);
            return OSSL_ERR;
        }
        memcpy(ctx->tls.mac_root, tmp, tmplen);
        ctx->tls.mac_root_set = 1;
        ctx->started = 0;
    }

    /* Set on every record by tls1_cipher()'s EVP_CTRL_TLSTREE translation:
     * the 8-byte record sequence number. Requires the K_MAC root to already
     * be in place -- TLSTREE always diversifies both K_ENC and K_MAC
     * together (5.2.3.2/5.2.3.3), so without it there is nothing correct
     * to derive. */
    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_TLSTREE);
    if (p != NULL) {
        const void *seq = NULL;
        size_t seqlen = 0;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &seq, &seqlen))
            return OSSL_ERR;
        if (!ctx->tls.mac_root_set) {
            GOST_error(GOST_R_UKM_NOT_SET);
            return OSSL_ERR;
        }
        if (gost_cipher_omac_tlstree_derive(ctx, seq, seqlen) != OSSL_OK)
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD);
    if (p != NULL) {
        const void *tmp = NULL;
        size_t tmplen = 0;
        size_t len;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &tmp, &tmplen))
            return OSSL_ERR;
        if (tmplen == 0)
            return OSSL_OK;
        if (tmplen != sizeof(ctx->tls.header)) {
            GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
            return OSSL_ERR;
        }
        memcpy(ctx->tls.header, tmp, tmplen);

        len = ((size_t)ctx->tls.header[11] << 8) | ctx->tls.header[12];
        if (!ctx->encrypt) {
            if (len < ctx->alg->mac_len) {
                GOST_error(GOST_R_INVALID_MAC_SIZE);
                return OSSL_ERR;
            }
            len -= ctx->alg->mac_len;
            ctx->tls.header[11] = (unsigned char)(len >> 8);
            ctx->tls.header[12] = (unsigned char)len;
        }
        ctx->tls.payload_len = len;
        ctx->tls.header_set = 1;
        ctx->started = 0;
    }

    return OSSL_OK;
}

static int gost_cipher_omac_tls_get_params(GOST_CIPHER_OMAC_CTX *ctx, OSSL_PARAM params[])
{
    /* Set by evp_enc.c's EVP_CTRL_AEAD_TLS1_AAD translation right after
     * the matching set above -- static per algorithm, no state dependency. */
    OSSL_PARAM *p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD);

    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->alg->mac_len))
        return OSSL_ERR;
    return OSSL_OK;
}

static int gost_cipher_omac_tls_start(GOST_CIPHER_OMAC_CTX *ctx)
{
    unsigned char record_iv[GOST_CIPHER_OMAC_MAX_IV_LEN];

    if (!ctx->tls.tlstree_set || !ctx->tls.header_set) {
        GOST_error(GOST_R_UKM_NOT_SET);
        return OSSL_ERR;
    }

    gost_cipher_omac_record_iv(ctx->alg, ctx->iv, ctx->tls.seq, record_iv);

    if (gost_cipher_omac_bind(ctx, ctx->tls.enc_key, ctx->tls.mac_key,
                              record_iv) != OSSL_OK)
        return OSSL_ERR;

    /* Prime the MAC with the (length-corrected) 13-byte header right away
     * -- MACData = header || fragment (R 1323565.1.020-2018 formula 4),
     * and the payload arrives separately in the single
     * gost_cipher_omac_tls_update() call that follows. */
    if (!EVP_MAC_update(ctx->mctx, ctx->tls.header, sizeof(ctx->tls.header))) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        return OSSL_ERR;
    }

    return OSSL_OK;
}

/*
 * tls1_cipher() drives this cipher with exactly one EVP_CipherUpdate() per
 * record (inl == payload_len + mac_len) and never calls final() at all --
 * unlike PKCS#12's streaming convention (arbitrary update() calls followed
 * by a final()). So the entire MAC-then-encrypt (or decrypt-then-verify)
 * for the record has to happen in this one call.
 */
static int gost_cipher_omac_tls_update(GOST_CIPHER_OMAC_CTX *ctx,
                                       unsigned char *out, size_t *outl, size_t outsize,
                                       const unsigned char *in, size_t inl)
{
    unsigned char mac[GOST_CIPHER_OMAC_MAX_MAC_LEN];
    unsigned char recv_mac[GOST_CIPHER_OMAC_MAX_MAC_LEN];
    size_t maclen = 0;
    int len = 0;
    int ret = OSSL_ERR;

    if (inl != ctx->tls.payload_len + ctx->alg->mac_len) {
        GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
        return OSSL_ERR;
    }
    if (outsize < inl) {
        GOST_error(GOST_R_OUTPUT_BUFFER_TOO_SMALL);
        return OSSL_ERR;
    }

    if (ctx->encrypt) {
        if (!EVP_MAC_update(ctx->mctx, in, ctx->tls.payload_len)
            || !EVP_MAC_final(ctx->mctx, mac, &maclen, sizeof(mac))
            || maclen != ctx->alg->mac_len) {
            GOST_error(ERR_R_INTERNAL_ERROR);
            goto err;
        }
        /* fragment || MAC, encrypted together as one CTR-ACPKM run
         * (R 1323565.1.020-2018 formula 7/10) -- the MAC ends up inside
         * the ciphertext, not appended as a separate plaintext tag. */
        if (!EVP_CipherUpdate(ctx->actx, out, &len, in, (int)ctx->tls.payload_len)
            || (size_t)len != ctx->tls.payload_len) {
            GOST_error(ERR_R_INTERNAL_ERROR);
            goto err;
        }
        if (!EVP_CipherUpdate(ctx->actx, out + ctx->tls.payload_len, &len,
                              mac, (int)ctx->alg->mac_len)
            || (size_t)len != ctx->alg->mac_len) {
            GOST_error(ERR_R_INTERNAL_ERROR);
            goto err;
        }
        *outl = inl;
    } else {
        if (!EVP_CipherUpdate(ctx->actx, out, &len, in, (int)inl)
            || (size_t)len != inl) {
            GOST_error(ERR_R_INTERNAL_ERROR);
            goto err;
        }
        memcpy(recv_mac, out + ctx->tls.payload_len, ctx->alg->mac_len);
        if (!EVP_MAC_update(ctx->mctx, out, ctx->tls.payload_len)
            || !EVP_MAC_final(ctx->mctx, mac, &maclen, sizeof(mac))
            || maclen != ctx->alg->mac_len) {
            GOST_error(ERR_R_INTERNAL_ERROR);
            goto err;
        }
        if (CRYPTO_memcmp(recv_mac, mac, ctx->alg->mac_len) != 0) {
            GOST_error(GOST_R_BAD_MAC);
            goto err;
        }
        /* Only the plaintext fragment is reported back -- the trailing
         * mac_len bytes already consumed above are not payload. */
        *outl = ctx->tls.payload_len;
    }

    ret = OSSL_OK;

err:
    /* Force a hard failure (not silent per-record key reuse) if update()
     * is ever called again before a fresh TLSTREE/AAD pair arrives. */
    ctx->started = 0;
    ctx->tls.tlstree_set = 0;
    ctx->tls.header_set = 0;
    OPENSSL_cleanse(mac, sizeof(mac));
    OPENSSL_cleanse(recv_mac, sizeof(recv_mac));
    return ret;
}
#endif /* GOST_CIPHER_OMAC_TLS12 */

/* ====================================================================
 * PKCS#12 / RFC 9337 section 7.3 mode: PBES2 content encryption for the
 * key/cert bags of a PFX, using the OMAC variant of the four CTR-ACPKM
 * ciphers.
 *
 * ==================================================================== */

static size_t gost_cipher_omac_encode_ukm(const GOST_CIPHER_OMAC_CTX *ctx,
    unsigned char out[GOST_CIPHER_OMAC_MAX_UKM_DER_LEN])
{
    size_t ukm_len = ctx->alg->iv_len + GOST_CIPHER_OMAC_KDF_SEED_LEN;

    out[0] = 0x30; /* SEQUENCE */
    out[1] = (unsigned char)(2 + ukm_len);
    out[2] = 0x04; /* OCTET STRING */
    out[3] = (unsigned char)ukm_len;
    memcpy(out + 4, ctx->iv, ctx->alg->iv_len);
    memcpy(out + 4 + ctx->alg->iv_len, ctx->pkcs12.kdf_seed,
           GOST_CIPHER_OMAC_KDF_SEED_LEN);
    return 4 + ukm_len;
}

static int gost_cipher_omac_decode_ukm(GOST_CIPHER_OMAC_CTX *ctx,
    const unsigned char *der, size_t derlen)
{
    size_t ukm_len = ctx->alg->iv_len + GOST_CIPHER_OMAC_KDF_SEED_LEN;

    if (derlen != 4 + ukm_len
        || der[0] != 0x30 || der[1] != (unsigned char)(2 + ukm_len)
        || der[2] != 0x04 || der[3] != (unsigned char)ukm_len) {
        GOST_error(GOST_R_UKM_NOT_SET);
        return OSSL_ERR;
    }
    memcpy(ctx->iv, der + 4, ctx->alg->iv_len);
    memcpy(ctx->pkcs12.kdf_seed, der + 4 + ctx->alg->iv_len,
           GOST_CIPHER_OMAC_KDF_SEED_LEN);
    ctx->iv_set = 1;
    ctx->pkcs12.kdf_seed_set = 1;
    return OSSL_OK;
}

static int gost_cipher_omac_pkcs12_ensure_seed(GOST_CIPHER_OMAC_CTX *ctx, int may_generate)
{
    if (ctx->pkcs12.kdf_seed_set)
        return OSSL_OK;
    if (!may_generate) {
        GOST_error(GOST_R_UKM_NOT_SET);
        return OSSL_ERR;
    }
    if (RAND_bytes(ctx->iv, ctx->alg->iv_len) <= 0
        || RAND_bytes(ctx->pkcs12.kdf_seed, sizeof(ctx->pkcs12.kdf_seed)) <= 0) {
        GOST_error(GOST_R_RNG_ERROR);
        return OSSL_ERR;
    }
    ctx->iv_set = 1;
    ctx->pkcs12.kdf_seed_set = 1;
    return OSSL_OK;
}

static int gost_cipher_omac_attrs_from_param(const OSSL_PARAM *p,
                                             STACK_OF(X509_ATTRIBUTE) **attrs)
{
    const void *ptr = NULL;

    if (p->data_type == OSSL_PARAM_OCTET_PTR && p->data != NULL) {
        if (!OSSL_PARAM_get_octet_ptr(p, &ptr, NULL))
            return OSSL_ERR;
        *attrs = (STACK_OF(X509_ATTRIBUTE) *)ptr;
        return OSSL_OK;
    }
    /* the pointer's bytes in an octet string: older patches/misc */
    if (p->data_type == OSSL_PARAM_OCTET_STRING && p->data != NULL
        && p->data_size == sizeof(*attrs)) {
        memcpy(attrs, p->data, sizeof(*attrs));
        return OSSL_OK;
    }
    GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
    return OSSL_ERR;
}

/* Decrypt: the expected (encrypted) MAC from the single content-mac value */
static int gost_cipher_omac_read_content_mac(GOST_CIPHER_OMAC_CTX *ctx,
                                             const OSSL_PARAM *p)
{
    STACK_OF(X509_ATTRIBUTE) *attrs = NULL;
    ASN1_OBJECT *obj = NULL;
    X509_ATTRIBUTE *attr;
    const ASN1_OCTET_STRING *mac;
    int idx, ret = OSSL_ERR;

    if (gost_cipher_omac_attrs_from_param(p, &attrs) != OSSL_OK)
        return OSSL_ERR;
    if ((obj = OBJ_txt2obj(OID_GOST_CMS_MAC_ATTR, 1)) == NULL)
        return OSSL_ERR;

    idx = X509at_get_attr_by_OBJ(attrs, obj, -1);
    if (idx < 0 || X509at_get_attr_by_OBJ(attrs, obj, idx) >= 0) {
        GOST_error(GOST_R_BAD_MAC);
        goto end;
    }
    attr = X509at_get_attr(attrs, idx);
    mac = X509_ATTRIBUTE_count(attr) == 1
        ? X509_ATTRIBUTE_get0_data(attr, 0, V_ASN1_OCTET_STRING, NULL) : NULL;
    if (mac == NULL || ASN1_STRING_get_length(mac) != ctx->alg->mac_len) {
        GOST_error(GOST_R_INVALID_MAC_SIZE);
        goto end;
    }
    memcpy(ctx->pkcs12.tag, ASN1_STRING_get0_data(mac), ctx->alg->mac_len);
    ctx->pkcs12.tag_set = 1;
    ret = OSSL_OK;

end:
    ASN1_OBJECT_free(obj);
    return ret;
}

/* Encrypt, after final: add the content-mac attribute */
static int gost_cipher_omac_write_content_mac(GOST_CIPHER_OMAC_CTX *ctx,
                                              const OSSL_PARAM *p)
{
    STACK_OF(X509_ATTRIBUTE) *attrs = NULL;
    ASN1_OBJECT *obj = NULL;
    int ret = OSSL_ERR;

    if (!ctx->encrypt || !ctx->pkcs12.tag_ready) {
        GOST_error(GOST_R_BAD_MAC);
        return OSSL_ERR;
    }
    if (gost_cipher_omac_attrs_from_param(p, &attrs) != OSSL_OK)
        return OSSL_ERR;
    /* the caller owns the stack: add to it, never replace it */
    if (attrs == NULL) {
        GOST_error(ERR_R_PASSED_NULL_PARAMETER);
        return OSSL_ERR;
    }
    if ((obj = OBJ_txt2obj(OID_GOST_CMS_MAC_ATTR, 1)) == NULL)
        return OSSL_ERR;

    if (X509at_get_attr_by_OBJ(attrs, obj, -1) < 0
        && X509at_add1_attr_by_OBJ(&attrs, obj, V_ASN1_OCTET_STRING,
                                   ctx->pkcs12.tag, (int)ctx->alg->mac_len) != NULL)
        ret = OSSL_OK;

    ASN1_OBJECT_free(obj);
    return ret;
}

static int gost_cipher_omac_pkcs12_set_params(GOST_CIPHER_OMAC_CTX *ctx,
                                              const OSSL_PARAM params[])
{
    const OSSL_PARAM *p;

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TAG);
    if (p != NULL) {
        const void *tmp = NULL;
        size_t tmplen = 0;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &tmp, &tmplen))
            return OSSL_ERR;
        if (tmplen != ctx->alg->mac_len) {
            GOST_error(GOST_R_INVALID_MAC_SIZE);
            return OSSL_ERR;
        }
        memcpy(ctx->pkcs12.tag, tmp, tmplen);
        ctx->pkcs12.tag_set = 1;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_GOST_KDF_SEED);
    if (p != NULL) {
        const void *tmp = NULL;
        size_t tmplen = 0;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &tmp, &tmplen))
            return OSSL_ERR;
        if (tmplen != sizeof(ctx->pkcs12.kdf_seed)) {
            GOST_error(GOST_R_UKM_NOT_SET);
            return OSSL_ERR;
        }
        memcpy(ctx->pkcs12.kdf_seed, tmp, tmplen);
        ctx->pkcs12.kdf_seed_set = 1;
        ctx->started = 0; /* force re-derivation if changed after starting */
    }

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS);
    if (p != NULL) {
        const void *tmp = NULL;
        size_t tmplen = 0;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &tmp, &tmplen))
            return OSSL_ERR;
        if (gost_cipher_omac_decode_ukm(ctx, tmp, tmplen) != OSSL_OK)
            return OSSL_ERR;
        ctx->started = 0; /* force re-derivation if changed after starting */
    }

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_UNPROTECTED);
    if (p != NULL && gost_cipher_omac_read_content_mac(ctx, p) != OSSL_OK)
        return OSSL_ERR;

#ifndef GOST_CIPHER_OMAC_TLS12
    /* PKCS12_pbe_crypt_ex() (p12_decr.c) asks for the MAC length with
     * EVP_CTRL_AEAD_TLS1_AAD and an empty AAD, answered by
     * OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD below; a non-empty AAD would be
     * the disabled TLS 1.2 mode. */
    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD);
    if (p != NULL) {
        const void *tmp = NULL;
        size_t tmplen = 0;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &tmp, &tmplen))
            return OSSL_ERR;
        if (tmplen != 0) {
            GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
            return OSSL_ERR;
        }
    }
#endif

    return OSSL_OK;
}

static int gost_cipher_omac_pkcs12_get_params(GOST_CIPHER_OMAC_CTX *ctx, OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAG);
    if (p != NULL) {
        if (!ctx->pkcs12.tag_ready)
            return OSSL_ERR;
        if (!OSSL_PARAM_set_octet_string(p, ctx->pkcs12.tag, ctx->alg->mac_len))
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_GOST_KDF_SEED);
    if (p != NULL) {
        if (!ctx->pkcs12.kdf_seed_set)
            return OSSL_ERR;
        if (!OSSL_PARAM_set_octet_string(p, ctx->pkcs12.kdf_seed,
                                         sizeof(ctx->pkcs12.kdf_seed)))
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS);
    if (p != NULL) {
        unsigned char der[GOST_CIPHER_OMAC_MAX_UKM_DER_LEN];
        size_t derlen;

        if (gost_cipher_omac_pkcs12_ensure_seed(ctx, 1) != OSSL_OK)
            return OSSL_ERR;
        derlen = gost_cipher_omac_encode_ukm(ctx, der);
        if (!OSSL_PARAM_set_octet_string(p, der, derlen))
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_UNPROTECTED);
    if (p != NULL && gost_cipher_omac_write_content_mac(ctx, p) != OSSL_OK)
        return OSSL_ERR;

    /* The MAC length, for PKCS12_pbe_crypt_ex() (see pkcs12_set_params) */
    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, ctx->alg->mac_len))
        return OSSL_ERR;

    return OSSL_OK;
}

/*
 * Give the inner CTR-ACPKM cipher (actx, already bound) the CMS/PKCS#12
 * section size of alg->section_size (Р 1323565.1.025-2019 8.3.1) in place
 * of its own TLS default. Must run before the first byte of data.
 */
static inline int gost_cipher_omac_set_section_size(GOST_CIPHER_OMAC_CTX *ctx)
{
    unsigned int section = (unsigned int)ctx->alg->section_size;
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_uint(OSSL_CIPHER_PARAM_KEY_MESH, &section);
    params[1] = OSSL_PARAM_construct_end();
    if (!EVP_CIPHER_CTX_set_params(ctx->actx, params)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        return OSSL_ERR;
    }
    return OSSL_OK;
}

static int gost_cipher_omac_pkcs12_start(GOST_CIPHER_OMAC_CTX *ctx)
{
    unsigned char keys[GOST_CIPHER_OMAC_KEYS_LEN];
    int ret;

    if (gost_cipher_omac_pkcs12_ensure_seed(ctx, ctx->encrypt) != OSSL_OK)
        return OSSL_ERR;

    /* RFC 9337 section 7.3: cipher_key||mac_key = KDFTREE256(master_key,
     * "kdf tree", kdf_seed, R=1). The "kdf tree" label is load-bearing --
     * verified against gost-engine's gost2015_acpkm_omac_init()
     * (gost_gost2015.c), the only known interop-tested implementation of
     * this exact derivation; without it the derived keys don't match any
     * other RFC 9337 implementation (CryptoPro included). */
    if (!gost_kdftree2012_256(ctx->master_key, sizeof(ctx->master_key),
                              (const unsigned char *)"kdf tree", 8,
                              ctx->pkcs12.kdf_seed, sizeof(ctx->pkcs12.kdf_seed),
                              1, keys, sizeof(keys))) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        OPENSSL_cleanse(keys, sizeof(keys));
        return OSSL_ERR;
    }

    ret = gost_cipher_omac_bind(ctx, keys + GOST_CIPHER_OMAC_CIPHER_KEY_OFF,
                                keys + GOST_CIPHER_OMAC_MAC_KEY_OFF, ctx->iv);
    OPENSSL_cleanse(keys, sizeof(keys));
    if (ret != OSSL_OK)
        return OSSL_ERR;

    return gost_cipher_omac_set_section_size(ctx);
}

/* RFC 9337 section 5.1.1 encrypts plaintext||MAC(plaintext) as one combined CTR-ACPKM  */
static int gost_cipher_omac_pkcs12_update(GOST_CIPHER_OMAC_CTX *ctx,
                                          unsigned char *out, size_t *outl, size_t outsize,
                                          const unsigned char *in, size_t inl)
{
    int len = 0;

    if (outsize < inl) {
        GOST_error(GOST_R_OUTPUT_BUFFER_TOO_SMALL);
        return OSSL_ERR;
    }

    /* As in and out may be the same buffer, MAC the plaintext before
     * overwriting it (encrypt) / after decrypting into it (decrypt). */
    if (ctx->encrypt && !EVP_MAC_update(ctx->mctx, in, inl)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        return OSSL_ERR;
    }

    if (!EVP_CipherUpdate(ctx->actx, out, &len, in, (int)inl)
        || (size_t)len != inl) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        return OSSL_ERR;
    }

    if (!ctx->encrypt && !EVP_MAC_update(ctx->mctx, out, (size_t)len)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        return OSSL_ERR;
    }

    *outl = (size_t)len;
    return OSSL_OK;
}

static int gost_cipher_omac_pkcs12_final(GOST_CIPHER_OMAC_CTX *ctx,
                                         unsigned char *out, size_t *outl, size_t outsize)
{
    unsigned char calculated_mac[GOST_CIPHER_OMAC_MAX_MAC_LEN];
    unsigned char expected_mac[GOST_CIPHER_OMAC_MAX_MAC_LEN];
    size_t maclen = 0;
    int len = 0;
    int ret = OSSL_ERR;

    (void)out;
    (void)outsize;

    if (!EVP_MAC_final(ctx->mctx, calculated_mac, &maclen, sizeof(calculated_mac))
        || maclen != ctx->alg->mac_len) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto err;
    }

    if (ctx->encrypt) {
        if (!EVP_CipherUpdate(ctx->actx, ctx->pkcs12.tag, &len, calculated_mac,
                              (int)ctx->alg->mac_len)
            || (size_t)len != ctx->alg->mac_len) {
            GOST_error(ERR_R_INTERNAL_ERROR);
            goto err;
        }
        ctx->pkcs12.tag_ready = 1;
        *outl = 0;
    } else {
        if (!ctx->pkcs12.tag_set) {
            GOST_error(GOST_R_BAD_MAC);
            goto err;
        }
        if (!EVP_CipherUpdate(ctx->actx, expected_mac, &len, ctx->pkcs12.tag,
                              (int)ctx->alg->mac_len)
            || (size_t)len != ctx->alg->mac_len) {
            GOST_error(ERR_R_INTERNAL_ERROR);
            goto err;
        }
        if (CRYPTO_memcmp(expected_mac, calculated_mac, ctx->alg->mac_len) != 0) {
            GOST_error(GOST_R_BAD_MAC);
            goto err;
        }
        *outl = 0;
    }

    ret = OSSL_OK;

err:
    OPENSSL_cleanse(expected_mac, sizeof(expected_mac));
    OPENSSL_cleanse(calculated_mac, sizeof(calculated_mac));
    return ret;
}

typedef void (*fptr_t)(void);
#define IMPLEMENT_CIPHER_OMAC_DISPATCH(name)                                    \
IMPLEMENT_CIPHER_OMAC_NEWCTX(name)                                              \
IMPLEMENT_CIPHER_OMAC_GET_PARAMS(name)                                          \
const OSSL_DISPATCH name##_ctr_acpkm_omac_functions[] = {                      \
    { OSSL_FUNC_CIPHER_NEWCTX, (fptr_t)name##_ctr_acpkm_omac_newctx },          \
    { OSSL_FUNC_CIPHER_FREECTX, (fptr_t)gost_cipher_omac_freectx },             \
    { OSSL_FUNC_CIPHER_DUPCTX, (fptr_t)gost_cipher_omac_dupctx },               \
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT, (fptr_t)gost_cipher_omac_encrypt_init },   \
    { OSSL_FUNC_CIPHER_DECRYPT_INIT, (fptr_t)gost_cipher_omac_decrypt_init },   \
    { OSSL_FUNC_CIPHER_UPDATE, (fptr_t)gost_cipher_omac_update },               \
    { OSSL_FUNC_CIPHER_FINAL, (fptr_t)gost_cipher_omac_final },                 \
    { OSSL_FUNC_CIPHER_GET_PARAMS, (fptr_t)name##_ctr_acpkm_omac_get_params },  \
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS, (fptr_t)gost_cipher_omac_get_ctx_params }, \
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS, (fptr_t)gost_cipher_omac_set_ctx_params }, \
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS, (fptr_t)gost_cipher_omac_gettable_params }, \
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, (fptr_t)gost_cipher_omac_gettable_ctx_params }, \
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, (fptr_t)gost_cipher_omac_settable_ctx_params }, \
    OSSL_DISPATCH_END \
}

IMPLEMENT_CIPHER_OMAC_DISPATCH(magma);
IMPLEMENT_CIPHER_OMAC_DISPATCH(grasshopper);

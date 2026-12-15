/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * "id-Gost28147-89-CryptoPro-KeyWrap": OSSL_OP_CIPHER, WRAP mode.
 *
 * Wraps the existing keyWrapCryptoPro()/keyUnwrapCryptoPro() primitives
 * (RFC 4357 sections 6.3-6.5, source/cryptopro/cryptopro_keywrap.c --
 * already used by the legacy GOST2001 CMS KeyTransRecipientInfo path,
 * asymciphers/a_cipher.c) as an EVP_CIPH_WRAP_MODE provider cipher, so that a plain EVP_CipherUpdate()
 * round-trip produces/consumes a complete DER Gost28147-89-EncryptedKey
 * blob (RFC 4490 section 10.1 / TK26CMS section 6.1) rather than raw
 * wrapped-key bytes. This is what CMS's KeyAgreeRecipientInfo machinery
 * (crypto/cms/cms_kari.c's cms_kek_cipher(), set up by
 * crypto/cms/cms_prov.c in the patched OpenSSL tree from the
 * KeyWrapAlgorithm that exchange/keyexch.c puts into keyEncryptionAlgorithm)
 * expects from a "key wrap" cipher fetched by OID.
 * The exact ASN.1 requirements come from TK26CMS Appendix A.
 *
 * Two-phase init and the UKM:
 *
 * cms_kek_cipher() drives this cipher through the classic two-phase EVP
 * idiom, same as every other GOST cipher in this provider:
 *   1. cms_prov.c: EVP_CipherInit_ex(kekctx, this_cipher, NULL, NULL, NULL,
 *      enc) -- no key yet.
 *   2. The 8-octet UKM (RFC 4357 section 6.3's "UKM", the same value TK26
 *      CMS section 6.1 calls KeyAgreeRecipientInfo.ukm) is set as the "ukm"
 *      ctx param (OSSL_KDF_PARAM_UKM), which cms_prov.c passes to any wrap
 *      cipher that declares it. It is the same value as this cipher's IV,
 *      which is still accepted as well (the legacy KTRI path treats the UKM
 *      as an IV-shaped field too, see GOST_KEY_AGREEMENT_INFO.eph_iv in
 *      <gost/asn1.h>/asymciphers/a_cipher.c).
 *   3. cms_kek_cipher() itself: EVP_CipherInit_ex(kekctx, NULL, NULL, kek,
 *      NULL, enc) sets the VKO-derived KEK as the key, leaving the
 *      already-set IV/UKM untouched (iv == NULL means "leave as is", the
 *      same two-phase convention ciphers/cipher_omac.c's set_key()/set_iv()
 *      already follow).
 *   4. A probing EVP_CipherUpdate(kekctx, NULL, &outlen, in, inlen) asks
 *      for the output length without writing anything, followed by the
 *      real EVP_CipherUpdate(kekctx, out, &outlen, in, inlen) into a
 *      buffer sized from that probe. Final() is never called -- see
 *      gost_keywrap_final() below.
 *
 * encryptionParamSet (the GOST 28147-89 S-box choice for the wrap
 * operation itself) is carried as this cipher's ALGORITHM_ID_PARAMS
 * (Gost28147-89-KeyWrapParameters, <gost/asn1.h>/asn1.c), the same
 * EVP_CIPH_FLAG_CUSTOM_ASN1 mechanism already used by magma-ctr-acpkm/
 * kuznyechik-ctr-acpkm -- no libcrypto patch
 * needed. Its own "ukm" field is intentionally never populated by this
 * cipher's encoder: TK26CMS Appendix A requires it absent at this level
 * for the KeyAgreeRecipientInfo use case (see <gost/asn1.h>).
 */

#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <gost/errors.h>
#include <gost/provider.h>
#include <gost/asn1.h>
#include <gost/cryptopro.h>
#include <gost/crypto.h>
#include <gost/compat.h>

#define GOST_KEYWRAP_KEK_LEN 32        /* GOST89_KEY_SIZE */
#define GOST_KEYWRAP_UKM_LEN 8         /* RFC 4357 section 6.3; this cipher's "IV" */
#define GOST_KEYWRAP_CEK_LEN 32        /* Gost28147-89-Key */
#define GOST_KEYWRAP_MAC_LEN 4         /* Gost28147-89-MAC */

/* keyWrapCryptoPro()'s own wire format: ukm(8) || encryptedKey(32) || mac(4) */
#define GOST_KEYWRAP_RAW_LEN \
    (GOST_KEYWRAP_UKM_LEN + GOST_KEYWRAP_CEK_LEN + GOST_KEYWRAP_MAC_LEN)

/*
 * Gost28147-89-EncryptedKey{encryptedKey(32),macKey(4)}, maskKey always
 * absent on our own encode path (<gost/asn1.h>) -- the SEQUENCE header and
 * both OCTET STRING headers stay in the single-byte short-form length
 * range for these fixed sizes, so the DER length is a compile-time
 * constant: 2 (SEQUENCE hdr) + (2+32) (encryptedKey) + (2+4) (macKey) = 42.
 * Verified against a live i2d_GOST28147_ENCRYPTED_KEY() round-trip.
 */
#define GOST_KEYWRAP_ENCODED_LEN 42

typedef struct {
    PROVIDER_CTX *provctx;
    gost_ctx cctx;                       /* s-box tables, set up by gost_init();
                                           * re-keyed per-call inside
                                           * keyWrapCryptoPro()/keyUnwrapCryptoPro() */
    int param;                           /* encryptionParamSet nid, NID_undef until
                                           * resolved -- see gost_keywrap_resolve_sbox() */
    unsigned char kek[GOST_KEYWRAP_KEK_LEN];
    int kek_set;
    unsigned char ukm[GOST_KEYWRAP_UKM_LEN]; /* this cipher's "IV", see file comment */
    int ukm_set;
    int encrypt;
} GOST_KEYWRAP_CTX;

static OSSL_FUNC_cipher_newctx_fn gost_keywrap_newctx;
static OSSL_FUNC_cipher_freectx_fn gost_keywrap_freectx;
static OSSL_FUNC_cipher_dupctx_fn gost_keywrap_dupctx;
static OSSL_FUNC_cipher_encrypt_init_fn gost_keywrap_einit;
static OSSL_FUNC_cipher_decrypt_init_fn gost_keywrap_dinit;
static OSSL_FUNC_cipher_update_fn gost_keywrap_update;
static OSSL_FUNC_cipher_final_fn gost_keywrap_final;
static OSSL_FUNC_cipher_get_params_fn gost_keywrap_get_params;
static OSSL_FUNC_cipher_gettable_params_fn gost_keywrap_gettable_params;
static OSSL_FUNC_cipher_get_ctx_params_fn gost_keywrap_get_ctx_params;
static OSSL_FUNC_cipher_set_ctx_params_fn gost_keywrap_set_ctx_params;
static OSSL_FUNC_cipher_gettable_ctx_params_fn gost_keywrap_gettable_ctx_params;
static OSSL_FUNC_cipher_settable_ctx_params_fn gost_keywrap_settable_ctx_params;

static void *gost_keywrap_newctx(void *provctx)
{
    GOST_KEYWRAP_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

    if (ctx == NULL)
        return NULL;
    ctx->provctx = (PROVIDER_CTX *)provctx;
    ctx->param = NID_undef;
    return ctx;
}

static void gost_keywrap_freectx(void *vctx)
{
    GOST_KEYWRAP_CTX *ctx = (GOST_KEYWRAP_CTX *)vctx;

    if (ctx != NULL)
        OPENSSL_clear_free(ctx, sizeof(*ctx));
}

static void *gost_keywrap_dupctx(void *vctx)
{
    GOST_KEYWRAP_CTX *ctx = (GOST_KEYWRAP_CTX *)vctx;
    GOST_KEYWRAP_CTX *dup;

    if (ctx == NULL)
        return NULL;

    dup = OPENSSL_malloc(sizeof(*dup));
    if (dup == NULL)
        return NULL;

    *dup = *ctx;
    gost_ctx_forget_masks(&dup->cctx);
    return dup;
}

static const OSSL_PARAM *gost_keywrap_gettable_params(void *provctx)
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

static int gost_keywrap_get_params(OSSL_PARAM params[])
{
    OSSL_PARAM *p;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_MODE);
    if (p != NULL && !OSSL_PARAM_set_uint(p, EVP_CIPH_WRAP_MODE))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, GOST_KEYWRAP_KEK_LEN))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, GOST_KEYWRAP_UKM_LEN))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_BLOCK_SIZE);
    if (p != NULL) {
        /*
         * Not a real block size. crypto/cms/cms_kari.c's cms_kek_cipher()
         * drives this cipher through the legacy int-based EVP_CipherUpdate(3),
         * whose generic glue (EVP_EncryptUpdate(), crypto/evp/evp_enc.c)
         * always hands update() an "outsize" of inl+block_size regardless
         * of the caller's real buffer -- encrypt grows 32 bytes of CEK to
         * a fixed 42-byte DER blob (+10), so this must be >= 10 or our own
         * outsize check in gost_keywrap_encrypt_op() would spuriously
         * reject calls the caller's actual (probe-sized) buffer handles
         * fine. The true output length is always reported precisely by
         * update() itself, never derived from this value.
         */
        if (!OSSL_PARAM_set_size_t(p, 16))
            return OSSL_ERR;
    }

    return OSSL_OK;
}

static const OSSL_PARAM *gost_keywrap_gettable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM gettable[] = {
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
        OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS, NULL, 0),
        OSSL_PARAM_END
    };

    (void)cctx;
    (void)provctx;
    return gettable;
}

static const OSSL_PARAM *gost_keywrap_settable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM settable[] = {
        OSSL_PARAM_utf8_string(OSSL_CIPHER_PARAM_SBOX, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_UKM, NULL, 0),
        OSSL_PARAM_END
    };

    (void)cctx;
    (void)provctx;
    return settable;
}

static int gost_keywrap_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    GOST_KEYWRAP_CTX *ctx = (GOST_KEYWRAP_CTX *)vctx;
    OSSL_PARAM *p;

    if (ctx == NULL)
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, GOST_KEYWRAP_KEK_LEN))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, GOST_KEYWRAP_UKM_LEN))
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS);
    if (p != NULL) {
        const struct gost_cipher_info *info = get_encryption_params(ctx->provctx, ctx->param);
        GOST28147_KEYWRAP_PARAMS *kp;
        unsigned char *der = NULL;
        unsigned char *pp;
        int derlen;
        int ok = OSSL_ERR;

        if (info == NULL) {
            GOST_error(GOST_R_INVALID_PARAMSET);
            return OSSL_ERR;
        }

        kp = GOST28147_KEYWRAP_PARAMS_new();
        if (kp == NULL) {
            GOST_error(ERR_R_MALLOC_FAILURE);
            return OSSL_ERR;
        }
        /* Replace the "undefined OID" default the ASN1 template sets a
         * mandatory ASN1_OBJECT field to -- ASN1_OBJECT_free() on it is a
         * safe no-op, same pattern as asymciphers/a_cipher.c's
         * gost_asym_encrypt_2001(). ukm is intentionally left NULL/absent,
         * see the file-level comment above. */
        ASN1_OBJECT_free(kp->encryption_param_set);
        kp->encryption_param_set = OBJ_nid2obj(info->nid);

        derlen = i2d_GOST28147_KEYWRAP_PARAMS(kp, NULL);
        if (derlen > 0 && (der = OPENSSL_malloc((size_t)derlen)) != NULL) {
            pp = der;
            if (i2d_GOST28147_KEYWRAP_PARAMS(kp, &pp) == derlen
                && OSSL_PARAM_set_octet_string(p, der, (size_t)derlen))
                ok = OSSL_OK;
        }
        OPENSSL_free(der);
        GOST28147_KEYWRAP_PARAMS_free(kp);
        if (ok != OSSL_OK) {
            GOST_error(ERR_R_ASN1_LIB);
            return OSSL_ERR;
        }
    }

    return OSSL_OK;
}

static int gost_keywrap_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    GOST_KEYWRAP_CTX *ctx = (GOST_KEYWRAP_CTX *)vctx;
    const OSSL_PARAM *p;

    if (ctx == NULL)
        return OSSL_ERR;
    if (params == NULL)
        return OSSL_OK;

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_SBOX);
    if (p != NULL) {
        const struct gost_cipher_info *info;
        const char *txt = NULL;

        if (!OSSL_PARAM_get_utf8_string_ptr(p, &txt))
            return OSSL_ERR;
        info = get_encryption_params_by_nid(OBJ_txt2nid(txt));
        if (info == NULL) {
            GOST_error(GOST_R_INVALID_PARAMSET);
            return OSSL_ERR;
        }
        ctx->param = info->nid;
    }

    /* The UKM, same as the IV: named explicitly by CMS KARI (cms_prov.c) */
    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_UKM);
    if (p != NULL) {
        const void *tmp = NULL;
        size_t tmplen = 0;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &tmp, &tmplen))
            return OSSL_ERR;
        if (tmplen != GOST_KEYWRAP_UKM_LEN) {
            GOST_error(GOST_R_INVALID_IV_LENGTH);
            return OSSL_ERR;
        }
        memcpy(ctx->ukm, tmp, tmplen);
        ctx->ukm_set = 1;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_ALGORITHM_ID_PARAMS);
    if (p != NULL) {
        const void *tmp = NULL;
        size_t tmplen = 0;
        const unsigned char *pp;
        GOST28147_KEYWRAP_PARAMS *kp;
        const struct gost_cipher_info *info;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &tmp, &tmplen))
            return OSSL_ERR;

        pp = tmp;
        kp = d2i_GOST28147_KEYWRAP_PARAMS(NULL, &pp, (long)tmplen);
        if (kp == NULL) {
            GOST_error(GOST_R_INVALID_CIPHER_PARAMS);
            return OSSL_ERR;
        }
        info = get_encryption_params_by_nid(OBJ_obj2nid(kp->encryption_param_set));
        GOST28147_KEYWRAP_PARAMS_free(kp);
        if (info == NULL) {
            GOST_error(GOST_R_INVALID_CIPHER_PARAM_OID);
            return OSSL_ERR;
        }
        ctx->param = info->nid;
    }

    return OSSL_OK;
}

static int gost_keywrap_resolve_sbox(GOST_KEYWRAP_CTX *ctx)
{
    const struct gost_cipher_info *info = get_encryption_params(ctx->provctx, ctx->param);

    if (info == NULL) {
        GOST_error(GOST_R_INVALID_PARAMSET);
        return OSSL_ERR;
    }
    gost_init(&ctx->cctx, info->sblock);
    ctx->param = info->nid;
    return OSSL_OK;
}

static int gost_keywrap_init(void *vctx, int enc,
                              const unsigned char *key, size_t keylen,
                              const unsigned char *iv, size_t ivlen,
                              const OSSL_PARAM params[])
{
    GOST_KEYWRAP_CTX *ctx = (GOST_KEYWRAP_CTX *)vctx;

    if (ctx == NULL)
        return OSSL_ERR;
    ctx->encrypt = enc;

    if (gost_keywrap_set_ctx_params(vctx, params) != OSSL_OK)
        return OSSL_ERR;

    /* Two-phase init, same "NULL means leave as is" convention as every
     * other GOST cipher in this provider -- see the file-level comment. */
    if (iv != NULL) {
        if (ivlen != GOST_KEYWRAP_UKM_LEN) {
            GOST_error(GOST_R_INVALID_IV_LENGTH);
            return OSSL_ERR;
        }
        memcpy(ctx->ukm, iv, ivlen);
        ctx->ukm_set = 1;
    }

    if (key != NULL) {
        if (keylen != GOST_KEYWRAP_KEK_LEN)
            return OSSL_ERR;
        memcpy(ctx->kek, key, keylen);
        ctx->kek_set = 1;
    }

    return gost_keywrap_resolve_sbox(ctx);
}

static int gost_keywrap_einit(void *vctx,
                              const unsigned char *key, size_t keylen,
                              const unsigned char *iv, size_t ivlen,
                              const OSSL_PARAM params[])
{
    return gost_keywrap_init(vctx, 1, key, keylen, iv, ivlen, params);
}

static int gost_keywrap_dinit(void *vctx,
                              const unsigned char *key, size_t keylen,
                              const unsigned char *iv, size_t ivlen,
                              const OSSL_PARAM params[])
{
    return gost_keywrap_init(vctx, 0, key, keylen, iv, ivlen, params);
}

/* RFC 4357 section 6.3, via keyWrapCryptoPro(): 32-byte CEK in, DER
 * Gost28147-89-EncryptedKey{encryptedKey,macKey} out (fixed 42 bytes,
 * see GOST_KEYWRAP_ENCODED_LEN above). out == NULL probes the length
 * without touching key material, same convention as the stock TDES/AES
 * key-wrap ciphers (providers/implementations/ciphers/cipher_tdes_wrap.c). */
static int gost_keywrap_encrypt_op(GOST_KEYWRAP_CTX *ctx,
                                   unsigned char *out, size_t *outl, size_t outsize,
                                   const unsigned char *in, size_t inl)
{
    unsigned char wrapped[GOST_KEYWRAP_RAW_LEN];
    GOST28147_ENCRYPTED_KEY *ek = NULL;
    unsigned char *pp;
    int derlen;
    int ret = OSSL_ERR;

    if (!ctx->kek_set || !ctx->ukm_set) {
        GOST_error(GOST_R_KEY_IS_NOT_INITIALIZED);
        return OSSL_ERR;
    }

    if (out == NULL) {
        *outl = GOST_KEYWRAP_ENCODED_LEN;
        return OSSL_OK;
    }

    if (inl != GOST_KEYWRAP_CEK_LEN) {
        GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
        return OSSL_ERR;
    }
    if (outsize < GOST_KEYWRAP_ENCODED_LEN) {
        GOST_error(GOST_R_OUTPUT_BUFFER_TOO_SMALL);
        return OSSL_ERR;
    }

    if (!keyWrapCryptoPro(&ctx->cctx, ctx->kek, ctx->ukm, in, wrapped)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto err;
    }

    ek = GOST28147_ENCRYPTED_KEY_new();
    if (ek == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto err;
    }
    if (!ASN1_OCTET_STRING_set(ek->encrypted_key,
                               wrapped + GOST_KEYWRAP_UKM_LEN, GOST_KEYWRAP_CEK_LEN)
        || !ASN1_OCTET_STRING_set(ek->mac_key,
                                  wrapped + GOST_KEYWRAP_UKM_LEN + GOST_KEYWRAP_CEK_LEN,
                                  GOST_KEYWRAP_MAC_LEN)) {
        GOST_error(ERR_R_ASN1_LIB);
        goto err;
    }

    pp = out;
    derlen = i2d_GOST28147_ENCRYPTED_KEY(ek, &pp);
    if (derlen != GOST_KEYWRAP_ENCODED_LEN) {
        GOST_error(ERR_R_ASN1_LIB);
        goto err;
    }

    *outl = (size_t)derlen;
    ret = OSSL_OK;

err:
    OPENSSL_cleanse(wrapped, sizeof(wrapped));
    GOST28147_ENCRYPTED_KEY_free(ek);
    return ret;
}

/* Inverse of gost_keywrap_encrypt_op(): DER Gost28147-89-EncryptedKey in,
 * 32-byte CEK out. out == NULL probes the (fixed) length without parsing
 * anything. */
static int gost_keywrap_decrypt_op(GOST_KEYWRAP_CTX *ctx,
                                   unsigned char *out, size_t *outl, size_t outsize,
                                   const unsigned char *in, size_t inl)
{
    GOST28147_ENCRYPTED_KEY *ek = NULL;
    const unsigned char *pp = in;
    unsigned char wrapped[GOST_KEYWRAP_RAW_LEN];
    int ret = OSSL_ERR;

    if (!ctx->kek_set || !ctx->ukm_set) {
        GOST_error(GOST_R_KEY_IS_NOT_INITIALIZED);
        return OSSL_ERR;
    }

    if (out == NULL) {
        *outl = GOST_KEYWRAP_CEK_LEN;
        return OSSL_OK;
    }

    if (outsize < GOST_KEYWRAP_CEK_LEN) {
        GOST_error(GOST_R_OUTPUT_BUFFER_TOO_SMALL);
        return OSSL_ERR;
    }

    ek = d2i_GOST28147_ENCRYPTED_KEY(NULL, &pp, (long)inl);
    if (ek == NULL) {
        GOST_error(GOST_R_ERROR_PARSING_KEY_TRANSPORT_INFO);
        return OSSL_ERR;
    }
    if (ek->mask_key != NULL) {
        /* A distinct, unimplemented RFC 4357 fallback -- see <gost/asn1.h>.
         * Reject rather than silently ignore a field we can't act on. */
        GOST_error(GOST_R_INVALID_CIPHER_PARAMS);
        goto err;
    }
    if (ASN1_STRING_get_length(ek->encrypted_key) != GOST_KEYWRAP_CEK_LEN
        || ASN1_STRING_get_length(ek->mac_key) != GOST_KEYWRAP_MAC_LEN) {
        GOST_error(GOST_R_ERROR_PARSING_KEY_TRANSPORT_INFO);
        goto err;
    }

    memcpy(wrapped, ctx->ukm, GOST_KEYWRAP_UKM_LEN);
    memcpy(wrapped + GOST_KEYWRAP_UKM_LEN,
           ASN1_STRING_get0_data(ek->encrypted_key), GOST_KEYWRAP_CEK_LEN);
    memcpy(wrapped + GOST_KEYWRAP_UKM_LEN + GOST_KEYWRAP_CEK_LEN,
           ASN1_STRING_get0_data(ek->mac_key), GOST_KEYWRAP_MAC_LEN);

    if (!keyUnwrapCryptoPro(&ctx->cctx, ctx->kek, wrapped, out)) {
        GOST_error(GOST_R_BAD_MAC);
        goto err;
    }

    *outl = GOST_KEYWRAP_CEK_LEN;
    ret = OSSL_OK;

err:
    OPENSSL_cleanse(wrapped, sizeof(wrapped));
    GOST28147_ENCRYPTED_KEY_free(ek);
    return ret;
}

static int gost_keywrap_update(void *vctx,
                               unsigned char *out, size_t *outl, size_t outsize,
                               const unsigned char *in, size_t inl)
{
    GOST_KEYWRAP_CTX *ctx = (GOST_KEYWRAP_CTX *)vctx;

    if (ctx == NULL || outl == NULL) {
        GOST_error(ERR_R_PASSED_NULL_PARAMETER);
        return OSSL_ERR;
    }

    return ctx->encrypt
        ? gost_keywrap_encrypt_op(ctx, out, outl, outsize, in, inl)
        : gost_keywrap_decrypt_op(ctx, out, outl, outsize, in, inl);
}

static int gost_keywrap_final(void *vctx, unsigned char *out, size_t *outl, size_t outsize)
{
    (void)vctx;
    (void)out;
    (void)outsize;

    /*
     * cms_kek_cipher() (crypto/cms/cms_kari.c) never calls this -- the
     * entire wrap/unwrap happens in the single update() call above, same
     * convention as the stock TDES/AES key-wrap ciphers. Present only for
     * well-defined behaviour if some other caller does.
     */
    if (outl == NULL)
        return OSSL_ERR;
    *outl = 0;
    return OSSL_OK;
}

typedef void (*fptr_t)(void);
const OSSL_DISPATCH gost28147_cryptopro_keywrap_functions[] = {
    { OSSL_FUNC_CIPHER_NEWCTX, (fptr_t)gost_keywrap_newctx },
    { OSSL_FUNC_CIPHER_FREECTX, (fptr_t)gost_keywrap_freectx },
    { OSSL_FUNC_CIPHER_DUPCTX, (fptr_t)gost_keywrap_dupctx },
    { OSSL_FUNC_CIPHER_ENCRYPT_INIT, (fptr_t)gost_keywrap_einit },
    { OSSL_FUNC_CIPHER_DECRYPT_INIT, (fptr_t)gost_keywrap_dinit },
    { OSSL_FUNC_CIPHER_UPDATE, (fptr_t)gost_keywrap_update },
    { OSSL_FUNC_CIPHER_FINAL, (fptr_t)gost_keywrap_final },
    { OSSL_FUNC_CIPHER_GET_PARAMS, (fptr_t)gost_keywrap_get_params },
    { OSSL_FUNC_CIPHER_GETTABLE_PARAMS, (fptr_t)gost_keywrap_gettable_params },
    { OSSL_FUNC_CIPHER_GET_CTX_PARAMS, (fptr_t)gost_keywrap_get_ctx_params },
    { OSSL_FUNC_CIPHER_SET_CTX_PARAMS, (fptr_t)gost_keywrap_set_ctx_params },
    { OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, (fptr_t)gost_keywrap_gettable_ctx_params },
    { OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, (fptr_t)gost_keywrap_settable_ctx_params },
    OSSL_DISPATCH_END
};

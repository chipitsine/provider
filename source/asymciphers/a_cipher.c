/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * GOST key transport (CMS KeyTransRecipientInfo / RFC 4357,
 * RFC 9215, R 1323565.1.020-2018 6.4.5 "KExp15"/"KImp15")
 */

#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <gost/errors.h>
#include <gost/asn1.h>
#include <gost/crypto.h>
#include <gost/keyexpimp.h>
#include <gost/cryptopro.h>
#include <gost/provider.h>
#include <gost/codecs.h>
#include <gost/compat.h>

#define OSSL_ASYM_CIPHER_PARAM_UKM OSSL_KDF_PARAM_UKM
#define OSSL_ASYM_CIPHER_PARAM_OPERATION OSSL_KEM_PARAM_OPERATION

/* Algorithm name constants for initializing OSSL_ALGORITHM */
#define ALG_NAME_GOST2001      \
    SN_id_GostR3410_2001 ":"   \
    OID_id_GostR3410_2001

#define ALG_NAME_GOST2001DH    \
    SN_id_GostR3410_2001DH ":" \
    OID_id_GostR3410_2001DH

#define ALG_NAME_GOST2012_256  \
    SN_id_GostR3410_2012_256 ":" \
    OID_id_GostR3410_2012_256

#define ALG_NAME_GOST2012_512  \
    SN_id_GostR3410_2012_512 ":" \
    OID_id_GostR3410_2012_512


typedef struct {
    const GOST_keyexp_scheme *alg; /* selected scheme */
    PROVIDER_CTX *provctx;       /* provider context */
    GOST_KEY *key;               /* own key: private (decrypt) or peer's public (encrypt) */
    unsigned char ukm[GOST_ASYM_UKM_CAP]; /* 8 bytes (legacy) or 32 bytes (2018 KExp15) */
    size_t ukm_len;              /* 0 if not (yet) set */
    int operation;               /* 1 once OSSL_ASYM_CIPHER_PARAM_OPERATION has been set */
} GOST_ASYM_CIPHER_CTX;

/*
 * Forward declarations of all generic OSSL_DISPATCH functions, to make sure
 * they are correctly defined further down; all four OSSL_ALGORITHM entries
 * in GOST_prov_asym_cipher share this single dispatch table.
 */
static OSSL_FUNC_asym_cipher_newctx_fn gost_asym_newctx;
static OSSL_FUNC_asym_cipher_freectx_fn gost_asym_freectx;
static OSSL_FUNC_asym_cipher_encrypt_init_fn gost_asym_encrypt_init;
static OSSL_FUNC_asym_cipher_encrypt_fn gost_asym_encrypt;
static OSSL_FUNC_asym_cipher_decrypt_init_fn gost_asym_decrypt_init;
static OSSL_FUNC_asym_cipher_decrypt_fn gost_asym_decrypt;
static OSSL_FUNC_asym_cipher_set_ctx_params_fn gost_asym_set_ctx_params;
static OSSL_FUNC_asym_cipher_settable_ctx_params_fn gost_asym_settable_ctx_params;
static OSSL_FUNC_asym_cipher_get_ctx_params_fn gost_asym_get_ctx_params;
static OSSL_FUNC_asym_cipher_gettable_ctx_params_fn gost_asym_gettable_ctx_params;

/*
 * CMS KeyTransRecipientInfo.keyEncryptionAlgorithm, exchanged with
 * libcrypto as "algorithm-id" (crypto/cms/cms_prov.c in the patched tree).
 * KExp15 (Р 1323565.1.025-2019 8.2.1, 8.4.1), GOST R 34.10-2012 keys only:
 *   id-gostr3412-2015-{magma,kuznyechik}-wrap-kexp15,
 *   GostR3410-12-KEG-Parameters ::= SEQUENCE { algorithm OBJECT IDENTIFIER }
 *   -- id-tc26-agreement-gost-3410-12-256/512 by the key size.
 * The legacy scheme leaves it unset: RFC 4490 10.1 wants the recipient's
 * public key algorithm verbatim, which libcrypto copies from the certificate.
 */
static int gost_asym_agreement_nid(const GOST_KEY *key)
{
    switch (key->type) {
    case NID_id_GostR3410_2012_256:
        return NID_id_tc26_agreement_gost_3410_2012_256;
    case NID_id_GostR3410_2012_512:
        return NID_id_tc26_agreement_gost_3410_2012_512;
    default:
        return NID_undef;
    }
}

static int gost_asym_kexp15_nid(const GOST_keyexp_scheme *alg)
{
    switch (alg->cipher_nid) {
    case NID_magma_ctr:
        return NID_magma_kexp15;
    case NID_grasshopper_ctr:
        return NID_kuznyechik_kexp15;
    default:
        return NID_undef;
    }
}

static int gost_asym_get_algorithm_id(GOST_ASYM_CIPHER_CTX *ctx, OSSL_PARAM *p)
{
    int kexp_nid = gost_asym_kexp15_nid(ctx->alg);
    int agree_nid;
    STACK_OF(ASN1_TYPE) *seq = NULL;
    ASN1_TYPE *oid = NULL;
    ASN1_STRING *keg = NULL;
    X509_ALGOR *alg = NULL;
    unsigned char *der = NULL;
    int derlen, ret = OSSL_ERR;

    if (kexp_nid == NID_undef)
        return OSSL_OK;
    if (ctx->key == NULL
        || (agree_nid = gost_asym_agreement_nid(ctx->key)) == NID_undef) {
        GOST_error(GOST_R_INVALID_CIPHER);
        return OSSL_ERR;
    }

    if ((seq = sk_ASN1_TYPE_new_null()) == NULL
        || (oid = ASN1_TYPE_new()) == NULL)
        goto end;
    ASN1_TYPE_set(oid, V_ASN1_OBJECT, OBJ_nid2obj(agree_nid));
    if (!sk_ASN1_TYPE_push(seq, oid))
        goto end;
    oid = NULL;
    if ((derlen = i2d_ASN1_SEQUENCE_ANY(seq, &der)) <= 0
        || (keg = ASN1_STRING_new()) == NULL)
        goto end;
    ASN1_STRING_set0(keg, der, derlen);
    der = NULL;
    if ((alg = X509_ALGOR_new()) == NULL
        || !X509_ALGOR_set0(alg, OBJ_nid2obj(kexp_nid), V_ASN1_SEQUENCE, keg))
        goto end;
    keg = NULL;
    if ((derlen = i2d_X509_ALGOR(alg, &der)) <= 0
        || !OSSL_PARAM_set_octet_string(p, der, (size_t)derlen))
        goto end;
    ret = OSSL_OK;

end:
    if (ret != OSSL_OK)
        GOST_error(ERR_R_ASN1_LIB);
    OPENSSL_free(der);
    X509_ALGOR_free(alg);
    ASN1_STRING_free(keg);
    ASN1_TYPE_free(oid);
    sk_ASN1_TYPE_pop_free(seq, ASN1_TYPE_free);
    return ret;
}

/* Decrypt: a KExp15 keyEncryptionAlgorithm selects that scheme, anything
 * else is the recipient's public key algorithm (legacy scheme). */
static int gost_asym_set_algorithm_id(GOST_ASYM_CIPHER_CTX *ctx,
                                      const OSSL_PARAM *p)
{
    const void *der = NULL;
    size_t derlen = 0;
    const unsigned char *pp;
    X509_ALGOR *alg = NULL;
    STACK_OF(ASN1_TYPE) *seq = NULL;
    const ASN1_TYPE *oid;
    int cipher_nid, agree_nid, ret = OSSL_ERR;

    if (!OSSL_PARAM_get_octet_string_ptr(p, &der, &derlen))
        return OSSL_ERR;
    pp = der;
    if ((alg = d2i_X509_ALGOR(NULL, &pp, (long)derlen)) == NULL) {
        GOST_error(GOST_R_INVALID_CIPHER_PARAMS);
        return OSSL_ERR;
    }

    switch (OBJ_obj2nid(alg->algorithm)) {
    case NID_magma_kexp15:
        cipher_nid = NID_magma_ctr;
        break;
    case NID_kuznyechik_kexp15:
        cipher_nid = NID_grasshopper_ctr;
        break;
    default:
        ret = OSSL_OK;
        goto end;
    }

    /* GostR3410-12-KEG-Parameters must name the KEG of the recipient key */
    if (ctx->key == NULL
        || (agree_nid = gost_asym_agreement_nid(ctx->key)) == NID_undef
        || alg->parameter == NULL
        || alg->parameter->type != V_ASN1_SEQUENCE)
        goto bad;
    pp = ASN1_STRING_get0_data(alg->parameter->value.sequence);
    seq = d2i_ASN1_SEQUENCE_ANY(NULL, &pp,
                                ASN1_STRING_get_length(alg->parameter->value.sequence));
    if (seq == NULL || sk_ASN1_TYPE_num(seq) != 1
        || (oid = sk_ASN1_TYPE_value(seq, 0))->type != V_ASN1_OBJECT
        || OBJ_obj2nid(oid->value.object) != agree_nid)
        goto bad;

    ctx->alg = gost_keyexp_scheme(cipher_nid);
    ctx->operation = 1;
    ret = OSSL_OK;
    goto end;

bad:
    GOST_error(GOST_R_INVALID_CIPHER_PARAMS);
end:
    sk_ASN1_TYPE_pop_free(seq, ASN1_TYPE_free);
    X509_ALGOR_free(alg);
    return ret;
}

static const OSSL_PARAM *gost_asym_gettable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM gettable[] = {
        OSSL_PARAM_octet_string(OSSL_ASYM_CIPHER_PARAM_UKM, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_EXCHANGE_PARAM_KDF_UKM, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_OPERATION, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ALGORITHM_ID, NULL, 0),
        OSSL_PARAM_END
    };

    (void)cctx;     /* mark as unused */
    (void)provctx;  /* mark as unused */
    return gettable;
}

static int gost_asym_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    GOST_ASYM_CIPHER_CTX *ctx = (GOST_ASYM_CIPHER_CTX *)vctx;
    OSSL_PARAM *p;

    if (ctx == NULL)
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_ASYM_CIPHER_PARAM_UKM);
    if (p == NULL)
        p = OSSL_PARAM_locate(params, OSSL_EXCHANGE_PARAM_KDF_UKM);
    if (p != NULL) {
        if (ctx->ukm_len == 0)
            return OSSL_ERR;
        if (!OSSL_PARAM_set_octet_string(p, ctx->ukm, ctx->ukm_len))
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_ASYM_CIPHER_PARAM_OPERATION);
    if (p != NULL) {
        const char *name = OBJ_nid2sn(ctx->alg->cipher_nid);
        if (name == NULL || !OSSL_PARAM_set_utf8_string(p, name))
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_ALGORITHM_ID);
    if (p != NULL && gost_asym_get_algorithm_id(ctx, p) != OSSL_OK)
        return OSSL_ERR;

    return OSSL_OK;
}

static const OSSL_PARAM *gost_asym_settable_ctx_params(void *cctx, void *provctx)
{
    static const OSSL_PARAM settable[] = {
        OSSL_PARAM_octet_string(OSSL_ASYM_CIPHER_PARAM_UKM, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_EXCHANGE_PARAM_KDF_UKM, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_OPERATION, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_CIPHER, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ALGORITHM_ID, NULL, 0),
        OSSL_PARAM_END
    };

    (void)cctx;     /* mark as unused */
    (void)provctx;  /* mark as unused */
    return settable;
}

static int gost_asym_set_cipher(GOST_ASYM_CIPHER_CTX *ctx, const char *cipher_name)
{
    const GOST_keyexp_scheme *alg;
    int nid;

    if (cipher_name == NULL)
        return OSSL_ERR;

    nid = OBJ_sn2nid(cipher_name);
    if (nid == NID_undef)
        nid = OBJ_txt2nid(cipher_name);

    alg = gost_keyexp_scheme(nid);
    if (alg == NULL) {
        GOST_error(GOST_R_INVALID_CIPHER);
        return OSSL_ERR;
    }

    ctx->alg = alg;
    ctx->operation = 1;
    return OSSL_OK;
}

static const GOST_keyexp_scheme *resolve_asym_cipher(const char *cipher)
{
    int nid = OBJ_sn2nid(cipher);
    if (nid == NID_undef)
        nid = OBJ_txt2nid(cipher);

    switch (nid) {
    case NID_magma_ctr:
    case NID_magma_ctr_acpkm:
    case NID_magma_ctr_acpkm_omac:
        return gost_keyexp_scheme(NID_magma_ctr);
    case NID_grasshopper_ctr: /* == NID_kuznyechik_ctr */
    case NID_kuznyechik_ctr_acpkm:
    case NID_kuznyechik_ctr_acpkm_omac:
        return gost_keyexp_scheme(NID_grasshopper_ctr);
    case NID_id_Gost28147_89:
    case NID_gost89_cnt:
    case NID_gost89_cnt_12:
    case NID_gost89_cbc:
        return gost_keyexp_scheme(NID_id_Gost28147_89);
    default:
        return NULL;
    }
}

static int gost_asym_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    GOST_ASYM_CIPHER_CTX *ctx = (GOST_ASYM_CIPHER_CTX *)vctx;
    const OSSL_PARAM *p;

    if (ctx == NULL)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

    /* "kdf-ukm" as well: libssl may pass the TLS UKM under that name
     * (openssl/openssl#29921), as libcrypto's CMS does for key exchange */
    p = OSSL_PARAM_locate_const(params, OSSL_ASYM_CIPHER_PARAM_UKM);
    if (p == NULL)
        p = OSSL_PARAM_locate_const(params, OSSL_EXCHANGE_PARAM_KDF_UKM);
    if (p != NULL) {
        const void *tmp = NULL;
        size_t tmplen = 0;

        if (!OSSL_PARAM_get_octet_string_ptr(p, &tmp, &tmplen))
            return OSSL_ERR;

        /* tmp points into params[]'s own backing storage (no allocation
         * happened above) -- must not be freed here. */
        if (tmplen != GOST_LEGACY_UKM_LEN && tmplen != GOST_ASYM_UKM_CAP) {
            GOST_error(GOST_R_UKM_NOT_SET);
            return OSSL_ERR;
        }

        memcpy(ctx->ukm, tmp, tmplen);
        ctx->ukm_len = tmplen;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_ASYM_CIPHER_PARAM_OPERATION);
    if (p != NULL) {
        const char *cipher_name = NULL;
        if (!OSSL_PARAM_get_utf8_string_ptr(p, &cipher_name) || cipher_name == NULL)
            return OSSL_ERR;

        if (gost_asym_set_cipher(ctx, cipher_name) != OSSL_OK)
            return OSSL_ERR;
    }

    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ALGORITHM_ID);
    if (p != NULL && gost_asym_set_algorithm_id(ctx, p) != OSSL_OK)
        return OSSL_ERR;

    /*
     * If the operation is not set, try to infer it from the cipher name --
     * e.g. the CMS content cipher. KExp15 is defined for GOST R 34.10-2012
     * keys only; a 2001 key stays with the legacy scheme.
     */
    if (ctx->operation == 0
        && (ctx->key == NULL || gost_asym_agreement_nid(ctx->key) != NID_undef)) {
        p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_CIPHER);
        if (p != NULL) {
            const char *cipher_name = NULL;
            const GOST_keyexp_scheme *alg;

            if (!OSSL_PARAM_get_utf8_string_ptr(p, &cipher_name) || cipher_name == NULL)
                return OSSL_ERR;

            if ((alg = resolve_asym_cipher(cipher_name)) != NULL) {
                 /* not marked operation: still overridable */
                ctx->alg = alg;
            }
        }
    }

    return OSSL_OK;
}

static void *gost_asym_newctx(void *provctx)
{
    GOST_ASYM_CIPHER_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx != NULL) {
        ctx->provctx = (PROVIDER_CTX *)provctx;
        ctx->alg = gost_keyexp_scheme(NID_id_Gost28147_89); /* default algorithm */
    }
    return ctx;
}

static void gost_asym_freectx(void *vctx)
{
    GOST_ASYM_CIPHER_CTX *ctx = (GOST_ASYM_CIPHER_CTX *)vctx;
    if (ctx != NULL) {
        GOST_KEY_free(ctx->key);
        OPENSSL_clear_free(ctx, sizeof(*ctx));
    }
}

static int gost_asym_encrypt_init(void *vctx, void *vkey,
                                  const OSSL_PARAM params[])
{
    GOST_ASYM_CIPHER_CTX *ctx = (GOST_ASYM_CIPHER_CTX *)vctx;
    const GOST_KEY *src = (const GOST_KEY *)vkey;

    if (ctx == NULL || src == NULL)
        return OSSL_ERR;

    GOST_KEY_free(ctx->key);
    ctx->key = GOST_KEY_dupex(src,
                              OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
                              | OSSL_KEYMGMT_SELECT_PUBLIC_KEY);
    if (ctx->key == NULL)
        return OSSL_ERR;

    if (params != NULL && !gost_asym_set_ctx_params(vctx, params))
        return OSSL_ERR;

    return OSSL_OK;
}

static int gost_asym_decrypt_init(void *vctx, void *vkey,
                                  const OSSL_PARAM params[])
{
    GOST_ASYM_CIPHER_CTX *ctx = (GOST_ASYM_CIPHER_CTX *)vctx;
    const GOST_KEY *src = (const GOST_KEY *)vkey;

    if (ctx == NULL || src == NULL)
        return OSSL_ERR;

    GOST_KEY_free(ctx->key);
    ctx->key = GOST_KEY_dupex(src,
                              OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS
                              | OSSL_KEYMGMT_SELECT_PRIVATE_KEY);
    if (ctx->key == NULL)
        return OSSL_ERR;

    if (params != NULL && !gost_asym_set_ctx_params(vctx, params))
        return OSSL_ERR;

    return OSSL_OK;
}

/*
 * Legacy CryptoPro key transport (GOST R 34.10-2001/2012, RFC 4357 6.3-6.5):
 * VKO shared secret wraps the CEK with keyWrapCryptoPro(), packed into a
 * GOST_KEY_TRANSPORT structure.
 */

/* sbox used to wrap the CEK depends on the recipient's key type, not on
 * ctx->alg (the legacy scheme has no "cipher" ctx param of its own). */
static int gost_asym_legacy_sbox_nid(int key_type)
{
    switch (key_type) {
    case NID_id_GostR3410_2001:
    case NID_id_GostR3410_2001DH:
        return NID_id_Gost28147_89_CryptoPro_A_ParamSet;
    default:
        return NID_id_tc26_gost_28147_param_Z;
    }
}

static inline int gost_asym_encrypt_2001_size(GOST_ASYM_CIPHER_CTX *ctx,
                                              int sbox_nid, size_t *outlen)
{
    GOST_KEY_TRANSPORT *gkt = NULL;
    unsigned char zero_iv[GOST_LEGACY_UKM_LEN] = { 0 };
    unsigned char zero_key[GOST_CEK_LEN] = { 0 };
    unsigned char zero_mac[GOST_LEGACY_MAC_LEN] = { 0 };
    int derlen;

    if ((gkt = GOST_KEY_TRANSPORT_new()) == NULL) {
        GOST_error(ERR_R_ASN1_LIB);
        return OSSL_ERR;
    }

    if (!ASN1_OCTET_STRING_set(gkt->key_agreement_info->eph_iv,
                               zero_iv, sizeof(zero_iv))
        || !ASN1_OCTET_STRING_set(gkt->key_info->encrypted_key,
                                  zero_key, sizeof(zero_key))
        || !ASN1_OCTET_STRING_set(gkt->key_info->imit,
                                  zero_mac, sizeof(zero_mac))
        || (gkt->key_agreement_info->ephem_key = X509_PUBKEY_new()) == NULL
        || !gost_pub_encode_x509(gkt->key_agreement_info->ephem_key, ctx->key)) {
        GOST_error(ERR_R_ASN1_LIB);
        GOST_KEY_TRANSPORT_free(gkt);
        return OSSL_ERR;
    }
    ASN1_OBJECT_free(gkt->key_agreement_info->cipher);
    gkt->key_agreement_info->cipher = OBJ_nid2obj(sbox_nid);

    derlen = i2d_GOST_KEY_TRANSPORT(gkt, NULL);
    GOST_KEY_TRANSPORT_free(gkt);

    if (derlen <= 0) {
        GOST_error(ERR_R_ASN1_LIB);
        return OSSL_ERR;
    }
     
    *outlen = (size_t)derlen;
    return OSSL_OK;
}

static int gost_asym_encrypt_2001(GOST_ASYM_CIPHER_CTX *ctx,
                                  unsigned char *out, size_t *outlen,
                                  size_t outsize,
                                  const unsigned char *key, size_t keylen)
{
    GOST_KEY_TRANSPORT *gkt = NULL;
    GOST_KEY *eph = NULL;
    GOST_ECDHE_CTX kctx;
    const struct gost_cipher_info *param;
    unsigned char shared[GOST_VKO_LEGACY_SHARED_LEN];
    unsigned char wrapped[GOST_LEGACY_WRAPPED_LEN];
    gost_ctx cctx;
    int derlen;
    int sbox_nid;
    int ret = OSSL_ERR;

    if (keylen != GOST_CEK_LEN) {
        GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
        return OSSL_ERR;
    }

    sbox_nid = gost_asym_legacy_sbox_nid(ctx->key->type);

    param = get_encryption_params_by_nid(sbox_nid);
    if (param == NULL)
        return OSSL_ERR;

    if (out == NULL)
        return gost_asym_encrypt_2001_size(ctx, sbox_nid, outlen);

    /* Operate directly on ctx->ukm (like gost_asym_encrypt_2018() already
     * does) rather than a local copy, so a freshly-generated UKM is also
     * visible afterwards via gost_asym_get_ctx_params(). */
    if (ctx->ukm_len != ctx->alg->ukm_len) {
        if (RAND_bytes(ctx->ukm, ctx->alg->ukm_len) <= 0) {
            GOST_error(GOST_R_RNG_ERROR);
            return OSSL_ERR;
        }
        ctx->ukm_len = ctx->alg->ukm_len;
    }

    eph = GOST_KEY_new_ephemeral(ctx->provctx, ctx->key->type, ctx->key->group);
    if (eph == NULL) {
        GOST_error(GOST_R_ERROR_COMPUTING_SHARED_KEY);
        return OSSL_ERR;
    }

    memset(&kctx, 0, sizeof(kctx));
    kctx.provctx = ctx->provctx;
    kctx.key = eph;
    kctx.peer = ctx->key;
    kctx.ukm = ctx->ukm;
    kctx.ukmlen = ctx->alg->ukm_len;

    if (!pkey_gost_ec_derive(&kctx, shared, sizeof(shared), outlen)
        || *outlen != sizeof(shared)) {
        GOST_error(GOST_R_ERROR_COMPUTING_SHARED_KEY);
        goto err;
    }

    gost_init(&cctx, param->sblock);
    if (!keyWrapCryptoPro(&cctx, shared, ctx->ukm, key, wrapped)) {
        GOST_error(GOST_R_ERROR_COMPUTING_SHARED_KEY);
        goto err;
    }

    gkt = GOST_KEY_TRANSPORT_new();
    if (gkt == NULL
        || !ASN1_OCTET_STRING_set(gkt->key_agreement_info->eph_iv, ctx->ukm,
                                  ctx->ukm_len)
        || !ASN1_OCTET_STRING_set(gkt->key_info->encrypted_key,
                                  wrapped + ctx->ukm_len, GOST_CEK_LEN)
        || !ASN1_OCTET_STRING_set(gkt->key_info->imit,
                                  wrapped + ctx->ukm_len + GOST_CEK_LEN,
                                  GOST_LEGACY_MAC_LEN)
        || (gkt->key_agreement_info->ephem_key = X509_PUBKEY_new()) == NULL
        || !gost_pub_encode_x509(gkt->key_agreement_info->ephem_key, eph)) {
        GOST_error(ERR_R_ASN1_LIB);
        goto err;
    }
    ASN1_OBJECT_free(gkt->key_agreement_info->cipher);
    gkt->key_agreement_info->cipher = OBJ_nid2obj(sbox_nid);

    derlen = i2d_GOST_KEY_TRANSPORT(gkt, NULL);
    if (derlen <= 0) {
        GOST_error(ERR_R_ASN1_LIB);
        goto err;
    }

    if (outsize < (size_t)derlen) {
        GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
        goto err;
    }

    if ((derlen = i2d_GOST_KEY_TRANSPORT(gkt, &out)) <= 0) {
        GOST_error(ERR_R_ASN1_LIB);
        goto err;
    }
    *outlen = (size_t)derlen;
    ret = OSSL_OK;

err:
    /* cctx holds the masked KEK and its masks; cleansing is harmless on the
     * paths that never reached gost_init() */
    gost_destroy(&cctx);
    OPENSSL_cleanse(shared, sizeof(shared));
    GOST_KEY_TRANSPORT_free(gkt);
    GOST_KEY_free(eph);
    return ret;
}

static int gost_asym_decrypt_2001(GOST_ASYM_CIPHER_CTX *ctx,
                                  unsigned char *out, size_t *outlen,
                                  const unsigned char *in, size_t inlen)
{
    const unsigned char *p = in;
    GOST_KEY_TRANSPORT *gkt = NULL;
    EVP_PKEY *eph_evp = NULL;
    GOST_KEY *eph = NULL;
    GOST_ECDHE_CTX kctx;
    const struct gost_cipher_info *param;
    unsigned char shared[GOST_VKO_LEGACY_SHARED_LEN];
    unsigned char wrapped[GOST_LEGACY_WRAPPED_LEN];
    gost_ctx cctx;
    size_t shared_len = 0;
    int ret = OSSL_ERR;

    gkt = d2i_GOST_KEY_TRANSPORT(NULL, &p, (long)inlen);
    if (gkt == NULL) {
        GOST_error(GOST_R_ERROR_PARSING_KEY_TRANSPORT_INFO);
        return OSSL_ERR;
    }

    if (gkt->key_info == NULL || gkt->key_agreement_info == NULL
        || gkt->key_agreement_info->ephem_key == NULL
        || gkt->key_agreement_info->eph_iv == NULL
        || gkt->key_info->encrypted_key == NULL
        || gkt->key_info->imit == NULL
        || ASN1_STRING_get_length(gkt->key_agreement_info->eph_iv) != GOST_LEGACY_UKM_LEN
        || ASN1_STRING_get_length(gkt->key_info->encrypted_key) != GOST_CEK_LEN
        || ASN1_STRING_get_length(gkt->key_info->imit) != GOST_LEGACY_MAC_LEN) {
        GOST_error(GOST_R_ERROR_PARSING_KEY_TRANSPORT_INFO);
        goto err;
    }

    param = get_encryption_params_by_nid(OBJ_obj2nid(gkt->key_agreement_info->cipher));
    if (param == NULL) {
        GOST_error(GOST_R_INVALID_CIPHER_PARAM_OID);
        goto err;
    }

    eph_evp = X509_PUBKEY_get(gkt->key_agreement_info->ephem_key);
    eph = GOST_KEY_from_pubkey(ctx->provctx, eph_evp);
    if (eph == NULL) {
        GOST_error(GOST_R_INCOMPATIBLE_PEER_KEY);
        goto err;
    }

    memset(&kctx, 0, sizeof(kctx));
    kctx.provctx = ctx->provctx;
    kctx.key = ctx->key;
    kctx.peer = eph;
    kctx.ukm = (unsigned char *)ASN1_STRING_get0_data(gkt->key_agreement_info->eph_iv);
    kctx.ukmlen = ctx->alg->ukm_len;

    if (!pkey_gost_ec_derive(&kctx, shared, sizeof(shared), &shared_len)
        || shared_len != sizeof(shared)) {
        GOST_error(GOST_R_ERROR_COMPUTING_SHARED_KEY);
        goto err;
    }

    memcpy(wrapped, kctx.ukm, GOST_LEGACY_UKM_LEN);
    memcpy(wrapped + GOST_LEGACY_UKM_LEN,
           ASN1_STRING_get0_data(gkt->key_info->encrypted_key), GOST_CEK_LEN);
    memcpy(wrapped + GOST_LEGACY_UKM_LEN + GOST_CEK_LEN,
           ASN1_STRING_get0_data(gkt->key_info->imit), GOST_LEGACY_MAC_LEN);

    gost_init(&cctx, param->sblock);
    if (!keyUnwrapCryptoPro(&cctx, shared, wrapped, out)) {
        GOST_error(GOST_R_BAD_MAC);
        goto err;
    }

    *outlen = GOST_CEK_LEN;
    ret = OSSL_OK;

err:
    gost_destroy(&cctx);    /* see gost_asym_encrypt_2001() */
    OPENSSL_cleanse(shared, sizeof(shared));
    EVP_PKEY_free(eph_evp);
    GOST_KEY_free(eph);
    GOST_KEY_TRANSPORT_free(gkt);
    return ret;
}

static inline int gost_asym_encrypt_2018_size(GOST_ASYM_CIPHER_CTX *ctx,
                                              size_t *outlen)
{
    PSKeyTransport_gost *pst = NULL;
    size_t exp_size = GOST_CEK_LEN + ctx->alg->mac_len;
    unsigned char zero_exp[GOST_CEK_LEN + GOST_KEXP15_MAX_MAC_LEN] = { 0 };
    unsigned char zero_ukm[GOST_ASYM_UKM_CAP] = { 0 };
    int derlen;

    pst = PSKeyTransport_gost_new();
    if (pst == NULL) {
        GOST_error(ERR_R_ASN1_LIB);
        return OSSL_ERR;
    }

    if (!ASN1_OCTET_STRING_set(pst->psexp, zero_exp, (int)exp_size)
        || (pst->ukm = ASN1_OCTET_STRING_new()) == NULL
        || !ASN1_OCTET_STRING_set(pst->ukm, zero_ukm, (int)ctx->alg->ukm_len)
        || !gost_pub_encode_x509(pst->ephem_key, ctx->key)) {
        GOST_error(ERR_R_ASN1_LIB);
        PSKeyTransport_gost_free(pst);
        return OSSL_ERR;
    }

    derlen = i2d_PSKeyTransport_gost(pst, NULL);
    PSKeyTransport_gost_free(pst);

    if (derlen <= 0) {
        GOST_error(ERR_R_ASN1_LIB);
        return OSSL_ERR;
    }
    *outlen = (size_t)derlen;
    return OSSL_OK;
}

/*
 * 2018 key transport (R 1323565.1.020-2018 6.4.5, KEG + KExp15/KImp15):
 * a 64-byte export key pair (mac_key || cipher_key) is derived via KEG from
 * the VKO shared secret, then gost_kexp15()/gost_kimp15() (keyexpimp.c)
 * wrap/unwrap the CEK. Packed into a PSKeyTransport_gost structure.
 */
static int gost_asym_encrypt_2018(GOST_ASYM_CIPHER_CTX *ctx,
                                  unsigned char *out, size_t *outlen,
                                  size_t outsize,
                                  const unsigned char *key, size_t keylen)
{
    PSKeyTransport_gost *pst = NULL;
    GOST_KEY *eph = NULL;
    GOST_ECDHE_CTX kctx;
    unsigned char expkeys[GOST_KEG_EXPKEYS_LEN];
    unsigned char exp_buf[GOST_CEK_LEN + GOST_KEXP15_MAX_MAC_LEN]; /* CEK + max mac_len */
    size_t exp_len = sizeof(exp_buf);
    size_t shared_len = 0;
    int derlen;
    int ret = OSSL_ERR;

    if (keylen != GOST_CEK_LEN) {
        GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
        return OSSL_ERR;
    }

    if (ctx->alg->mac_nid == NID_undef) {
        GOST_error(GOST_R_INVALID_CIPHER);
        return OSSL_ERR;
    }

    if (out == NULL)
        return gost_asym_encrypt_2018_size(ctx, outlen);

    if (ctx->ukm_len != ctx->alg->ukm_len) {
        if (RAND_bytes(ctx->ukm, ctx->alg->ukm_len) <= 0) {
            GOST_error(GOST_R_RNG_ERROR);
            return OSSL_ERR;
        }
        ctx->ukm_len = ctx->alg->ukm_len;
    }

    eph = GOST_KEY_new_ephemeral(ctx->provctx, ctx->key->type, ctx->key->group);
    if (eph == NULL) {
        GOST_error(GOST_R_ERROR_COMPUTING_EXPORT_KEYS);
        return OSSL_ERR;
    }

    memset(&kctx, 0, sizeof(kctx));
    kctx.provctx = ctx->provctx;
    kctx.key = eph;
    kctx.peer = ctx->key;
    kctx.ukm = ctx->ukm;
    kctx.ukmlen = ctx->ukm_len;

    if (!pkey_gost_ec_derive(&kctx, expkeys, sizeof(expkeys), &shared_len)
        || shared_len != sizeof(expkeys)) {
        GOST_error(GOST_R_ERROR_COMPUTING_EXPORT_KEYS);
        goto err;
    }

    if (!gost_kexp15(key, keylen, ctx->alg->cipher_nid,
                     expkeys + GOST_KEG_CIPHER_KEY_OFFSET,
                     ctx->alg->mac_nid, expkeys + GOST_KEG_MAC_KEY_OFFSET,
                     ctx->ukm + ctx->ukm_len - GOST_KEXP15_NONCE_TAIL_LEN,
                     ctx->alg->nonce_len, exp_buf, &exp_len)) {
        GOST_error(GOST_R_CANNOT_PACK_EPHEMERAL_KEY);
        goto err;
    }

    pst = PSKeyTransport_gost_new();
    if (pst == NULL
        || !ASN1_OCTET_STRING_set(pst->psexp, exp_buf, (int)exp_len)
        || (pst->ukm = ASN1_OCTET_STRING_new()) == NULL
        || !ASN1_OCTET_STRING_set(pst->ukm, ctx->ukm, (int)ctx->ukm_len)
        || !gost_pub_encode_x509(pst->ephem_key, eph)) {
        GOST_error(ERR_R_ASN1_LIB);
        goto err;
    }

    derlen = i2d_PSKeyTransport_gost(pst, NULL);
    if (derlen <= 0) {
        GOST_error(ERR_R_ASN1_LIB);
        goto err;
    }

    if (outsize < (size_t)derlen) {
        GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
        goto err;
    }

    if ((derlen = i2d_PSKeyTransport_gost(pst, &out)) <= 0) {
        GOST_error(ERR_R_ASN1_LIB);
        goto err;
    }
    *outlen = (size_t)derlen;
    ret = OSSL_OK;

err:
    OPENSSL_cleanse(expkeys, sizeof(expkeys));
    OPENSSL_cleanse(exp_buf, sizeof(exp_buf));
    PSKeyTransport_gost_free(pst);
    GOST_KEY_free(eph);
    return ret;
}

static int gost_asym_decrypt_2018(GOST_ASYM_CIPHER_CTX *ctx,
                                  unsigned char *out, size_t *outlen,
                                  const unsigned char *in, size_t inlen)
{
    const unsigned char *p = in;
    PSKeyTransport_gost *pst = NULL;
    EVP_PKEY *eph_evp = NULL;
    GOST_KEY *eph = NULL;
    GOST_ECDHE_CTX kctx;
    unsigned char expkeys[GOST_KEG_EXPKEYS_LEN];
    size_t shared_len = 0;
    int ret = OSSL_ERR;

    if (ctx->alg->mac_nid == NID_undef)
        return OSSL_ERR;

    pst = d2i_PSKeyTransport_gost(NULL, &p, (long)inlen);
    if (pst == NULL || pst->ephem_key == NULL || pst->psexp == NULL
        || ASN1_STRING_get_length(pst->psexp)
           != GOST_CEK_LEN + ctx->alg->mac_len) {
        GOST_error(GOST_R_ERROR_PARSING_KEY_TRANSPORT_INFO);
        goto err;
    }

    /* Prefer an explicitly configured UKM (e.g. transported out-of-band,
     * as in the original TLS-only PSKeyTransport); fall back to the one
     * embedded in the structure otherwise. */
    if (ctx->ukm_len != ctx->alg->ukm_len) {
        if (pst->ukm == NULL
            || ASN1_STRING_get_length(pst->ukm) != ctx->alg->ukm_len) {
            GOST_error(GOST_R_UKM_NOT_SET);
            goto err;
        }
        memcpy(ctx->ukm, ASN1_STRING_get0_data(pst->ukm), ctx->alg->ukm_len);
        ctx->ukm_len = ctx->alg->ukm_len;
    }

    eph_evp = X509_PUBKEY_get(pst->ephem_key);
    eph = GOST_KEY_from_pubkey(ctx->provctx, eph_evp);
    if (eph == NULL) {
        GOST_error(GOST_R_INCOMPATIBLE_PEER_KEY);
        goto err;
    }

    memset(&kctx, 0, sizeof(kctx));
    kctx.provctx = ctx->provctx;
    kctx.key = ctx->key;
    kctx.peer = eph;
    kctx.ukm = ctx->ukm;
    kctx.ukmlen = ctx->alg->ukm_len;

    if (!pkey_gost_ec_derive(&kctx, expkeys, sizeof(expkeys), &shared_len)
        || shared_len != sizeof(expkeys)) {
        GOST_error(GOST_R_ERROR_COMPUTING_EXPORT_KEYS);
        goto err;
    }

    if (!gost_kimp15(ASN1_STRING_get0_data(pst->psexp),
                     ASN1_STRING_get_length(pst->psexp),
                     ctx->alg->cipher_nid,
                     expkeys + GOST_KEG_CIPHER_KEY_OFFSET,
                     ctx->alg->mac_nid, expkeys + GOST_KEG_MAC_KEY_OFFSET,
                     ctx->ukm + ctx->ukm_len - GOST_KEXP15_NONCE_TAIL_LEN,
                     ctx->alg->nonce_len, out)) {
        GOST_error(GOST_R_CANNOT_UNPACK_EPHEMERAL_KEY);
        goto err;
    }

    *outlen = GOST_CEK_LEN;
    ret = OSSL_OK;

err:
    OPENSSL_cleanse(expkeys, sizeof(expkeys));
    EVP_PKEY_free(eph_evp);
    GOST_KEY_free(eph);
    PSKeyTransport_gost_free(pst);
    return ret;
}

static int gost_asym_encrypt(void *vctx,
                             unsigned char *out, size_t *outlen,
                             size_t outsize,
                             const unsigned char *key, size_t keylen)
{
    GOST_ASYM_CIPHER_CTX *ctx = (GOST_ASYM_CIPHER_CTX *)vctx;

    if (ctx == NULL || ctx->key == NULL || outlen == NULL)
        return OSSL_ERR;

    if (out == NULL) {
        if (key == NULL) {
            GOST_error(ERR_R_PASSED_NULL_PARAMETER);
            return OSSL_ERR;
        }
        if (keylen != GOST_CEK_LEN) {
            GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
            return OSSL_ERR;
        }
    }

    if (ctx->alg->mac_nid == NID_undef)
        return gost_asym_encrypt_2001(ctx, out, outlen, outsize, key, keylen);

    return gost_asym_encrypt_2018(ctx, out, outlen, outsize, key, keylen);
}

static int gost_asym_decrypt(void *vctx,
                             unsigned char *out, size_t *outlen,
                             size_t outsize,
                             const unsigned char *in, size_t inlen)
{
    GOST_ASYM_CIPHER_CTX *ctx = (GOST_ASYM_CIPHER_CTX *)vctx;

    if (ctx == NULL || ctx->key == NULL || outlen == NULL || in == NULL)
        return OSSL_ERR;

    if (out == NULL) {
        *outlen = GOST_CEK_LEN;
        return OSSL_OK;
    }

    if (outsize < GOST_CEK_LEN) {
        GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
        return OSSL_ERR;
    }

    if (ctx->alg->mac_nid == NID_undef)
        return gost_asym_decrypt_2001(ctx, out, outlen, in, inlen);

    return gost_asym_decrypt_2018(ctx, out, outlen, in, inlen);
}

typedef void (*fptr_t)(void);
static const OSSL_DISPATCH gost_asym_cipher_functions[] = {
    { OSSL_FUNC_ASYM_CIPHER_NEWCTX, (fptr_t)gost_asym_newctx },
    { OSSL_FUNC_ASYM_CIPHER_FREECTX, (fptr_t)gost_asym_freectx },
    { OSSL_FUNC_ASYM_CIPHER_ENCRYPT_INIT, (fptr_t)gost_asym_encrypt_init },
    { OSSL_FUNC_ASYM_CIPHER_ENCRYPT, (fptr_t)gost_asym_encrypt },
    { OSSL_FUNC_ASYM_CIPHER_DECRYPT_INIT, (fptr_t)gost_asym_decrypt_init },
    { OSSL_FUNC_ASYM_CIPHER_DECRYPT, (fptr_t)gost_asym_decrypt },
    { OSSL_FUNC_ASYM_CIPHER_GET_CTX_PARAMS, (fptr_t)gost_asym_get_ctx_params },
    { OSSL_FUNC_ASYM_CIPHER_GETTABLE_CTX_PARAMS, (fptr_t)gost_asym_gettable_ctx_params },
    { OSSL_FUNC_ASYM_CIPHER_SET_CTX_PARAMS, (fptr_t)gost_asym_set_ctx_params },
    { OSSL_FUNC_ASYM_CIPHER_SETTABLE_CTX_PARAMS, (fptr_t)gost_asym_settable_ctx_params },
    OSSL_DISPATCH_END
};

const OSSL_ALGORITHM GOST_prov_asym_cipher[] = {
    { ALG_NAME_GOST2001, PROPERTY_DEFINITION, gost_asym_cipher_functions,
      "GOST R 34.10-2001 key transport" },
    { ALG_NAME_GOST2001DH, PROPERTY_DEFINITION, gost_asym_cipher_functions,
      "GOST R 34.10-2001 key transport" },
    { ALG_NAME_GOST2012_256, PROPERTY_DEFINITION, gost_asym_cipher_functions,
      "GOST R 34.10-2012 key transport" },
    { ALG_NAME_GOST2012_512, PROPERTY_DEFINITION, gost_asym_cipher_functions,
      "GOST R 34.10-2012 key transport" },
    { NULL, NULL, NULL, NULL }
};

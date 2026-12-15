/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <gost/asn1.h>
#include <gost/crypto.h>
#include <gost/ec.h>
#include <gost/errors.h>
#include <gost/provider.h>
#include <gost/compat.h>

/* KeyAgreeRecipientInfo.ukm, TK26CMS 6.1 / RFC 4357 5.3 */
#define GOST_KARI_UKM_LEN 8
/* ... and for KEG + KExp15, Р 1323565.1.025-2019 8.4.1 */
#define GOST_KARI_KEG_UKM_LEN 32

/*
 * Algorithm name for OSSL_ALGORITHM. One key exchange serves every GOST key
 * type: keymgmt (keymgmt/keymgmt.c) answers "ECDHE" to
 * query_operation_name(OSSL_OP_KEYEXCH) for gost2001, gost2001dh and
 * gost2012_256/512, and EVP_PKEY_derive_init() fetches it by that name
 * (as in gost-engine).
 *
 * No synonyms on purpose: OpenSSL keeps names of all operations in one
 * namemap, so a synonym equal to a keymgmt name (e.g. "GOST2001") would
 * make all names here synonyms of that key type too (EVP_PKEY_is_a()).
 *
 * Key agreement OIDs are not algorithm names either. TC 26 assigns (OID
 * registry of TC 26, not RFC 4357/9215):
 *   id-tc26-agreement-gost-3410-12-256  1.2.643.7.1.1.6.1
 *   id-tc26-agreement-gost-3410-12-512  1.2.643.7.1.1.6.2
 * chosen by the size of the recipient's GOST R 34.10-2012 key
 * (ecdhe_agreement_nid()). They name the agreement inside an
 * AlgorithmIdentifier, never a key exchange to fetch:
 *   - CMS KeyAgreeRecipientInfo.keyEncryptionAlgorithm: VKO + CryptoPro
 *     Key Wrap (TK26CMS 6.1; Р 50.1.112-2016 6 for PKCS#12), see
 *     ecdhe_get_algorithm_id() below;
 *   - the algorithm field of GostR3410-12-KEG-Parameters, the parameters of
 *     id-gostr3412-2015-{magma,kuznyechik}-wrap-kexp15: KEG + KExp15 with
 *     Magma/Kuznyechik content (Р 1323565.1.025-2019 8.2.1, 8.4.1), see
 *     ecdhe_get_kexp15_algorithm_id().
 * Both are exchanged with libcrypto as the "algorithm-id" parameter.
 * VKO GOST R 34.10-2001 (RFC 4357, 5.2) has no OID of its own
 * (1.2.643.2.2.36.0 is the XchA curve parameter set).
 */
#define KEYEXCH_ALG_NAME "ECDHE"

#define KEY_DUP_SELECTIONS \
    OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS | OSSL_KEYMGMT_SELECT_PRIVATE_KEY

#define PEER_DUP_SELECTIONS \
    OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS | OSSL_KEYMGMT_SELECT_PUBLIC_KEY

/*
 * Forward declarations of all generic OSSL_DISPATCH functions, to make sure
 * they are correctly defined further down.
 */
static OSSL_FUNC_keyexch_newctx_fn ecdhe_newctx;
static OSSL_FUNC_keyexch_init_fn ecdhe_init;
static OSSL_FUNC_keyexch_set_peer_fn ecdhe_set_peer;
static OSSL_FUNC_keyexch_derive_fn ecdhe_derive;
static OSSL_FUNC_keyexch_freectx_fn ecdhe_freectx;
static OSSL_FUNC_keyexch_dupctx_fn ecdhe_dupctx;
static OSSL_FUNC_keyexch_set_ctx_params_fn ecdhe_set_ctx_params;
static OSSL_FUNC_keyexch_settable_ctx_params_fn ecdhe_settable_ctx_params;
static OSSL_FUNC_keyexch_get_ctx_params_fn ecdhe_get_ctx_params;
static OSSL_FUNC_keyexch_gettable_ctx_params_fn ecdhe_gettable_ctx_params;

static void *ecdhe_newctx(void *provctx)
{
    GOST_ECDHE_CTX *ctx = OPENSSL_zalloc(sizeof(GOST_ECDHE_CTX));
    if (ctx != NULL)
        ctx->provctx = (PROVIDER_CTX *)provctx;
    return ctx;
}

static int ecdhe_init(void *vctx, void *vkey_data, const OSSL_PARAM params[])
{
    GOST_ECDHE_CTX *ctx = (GOST_ECDHE_CTX *)vctx;
    const GOST_KEY *key = (const GOST_KEY*)vkey_data;

    if (ctx == NULL || key == NULL)
        return OSSL_ERR;

    GOST_KEY_free(ctx->key);
    ctx->key = GOST_KEY_dupex(key, KEY_DUP_SELECTIONS);
    if (ctx->key == NULL)
        return OSSL_ERR;

    if (ecdhe_set_ctx_params(ctx, params) != OSSL_OK)
        return OSSL_ERR;
        
    return OSSL_OK;
}

static int ecdhe_set_peer(void *vctx, void *provkey)
{
    GOST_ECDHE_CTX *ctx = (GOST_ECDHE_CTX *)vctx;
    GOST_KEY *peer = (GOST_KEY *)provkey;

    if (ctx == NULL || ctx->key == NULL)
        return OSSL_ERR;

    if (peer == NULL || peer->pub.point == NULL)
        return OSSL_ERR;

    if (GOST_KEY_match(ctx->key, peer,
            OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) != OSSL_OK)
        return OSSL_ERR;

    GOST_KEY_free(ctx->peer);
    ctx->peer = GOST_KEY_dupex(peer, PEER_DUP_SELECTIONS);
    if (ctx->peer == NULL)
        return OSSL_ERR;

    return OSSL_OK;
}

static void ecdhe_freectx(void *vctx)
{
    GOST_ECDHE_CTX *ctx = (GOST_ECDHE_CTX *)vctx;

    if (ctx != NULL) {
        GOST_KEY_free(ctx->key);
        GOST_KEY_free(ctx->peer);
        OPENSSL_clear_free(ctx->ukm, ctx->ukmlen);
        OPENSSL_free(ctx);
    }
}

static void *ecdhe_dupctx(void *vctx)
{
    GOST_ECDHE_CTX *ctx = (GOST_ECDHE_CTX *)vctx;
    GOST_ECDHE_CTX *ret;

    if (ctx == NULL)
        return NULL;

    ret = OPENSSL_zalloc(sizeof(*ret));
    if (ret == NULL)
        return NULL;

    if (ctx->key != NULL) {
        ret->key = GOST_KEY_dupex(ctx->key, KEY_DUP_SELECTIONS);
        if (ret->key == NULL) {
            OPENSSL_free(ret);
            return NULL;
        }
    }

    if (ctx->peer != NULL) {
        ret->peer = GOST_KEY_dupex(ctx->peer, PEER_DUP_SELECTIONS);
        if (ret->peer == NULL) {
            goto err;
        }
    }
    
    /* Duplicate UKM data if present */
    if (ctx->ukm != NULL && ctx->ukmlen > 0) {
        ret->ukmlen = ctx->ukmlen;
        ret->ukm = OPENSSL_memdup(ctx->ukm,
                                  ctx->ukmlen);
        if (ret->ukm == NULL)
            goto err;
    }

    ret->provctx = ctx->provctx;
    ret->kari_kexp15_nid = ctx->kari_kexp15_nid;
    return ret;
 
 err:
    ecdhe_freectx(ret);
    return NULL;    
}

static int ecdhe_derive(void *vctx, unsigned char *secret,
                        size_t *secretlen, size_t outlen)
{
    GOST_ECDHE_CTX *ctx = (GOST_ECDHE_CTX *)vctx;
    int ok;

    if (ctx == NULL || ctx->key == NULL || ctx->peer == NULL)
        return OSSL_ERR;

    if (secretlen == NULL)
        return OSSL_ERR;

    /* KExp15 is keyed by KEG, i.e. a 32-octet UKM (pkey_gost_ec_derive()) */
    if (ctx->kari_kexp15_nid != NID_undef
        && (ctx->ukm == NULL || ctx->ukmlen != GOST_KARI_KEG_UKM_LEN)) {
        GOST_error(GOST_R_UKM_NOT_SET);
        return OSSL_ERR;
    }

    ok = (ctx->ukm == NULL) ?
        gost_ec_derive_raw(ctx, secret, outlen, secretlen) :
        pkey_gost_ec_derive(ctx, secret, outlen, secretlen);

    return ok ? OSSL_OK : OSSL_ERR;
}

/*
 * Р 1323565.1.025-2019 8.4.1: content encrypted with Magma/Kuznyechik is
 * keyed by KEG + KExp15 of the same cipher, anything else by VKO + CryptoPro
 * Key Wrap (TK26CMS 6.1).
 */
static int ecdhe_kexp15_nid(const char *cipher)
{
    int nid = OBJ_sn2nid(cipher);

    if (nid == NID_undef)
        nid = OBJ_txt2nid(cipher);
    switch (nid) {
    case NID_magma_ctr:
    case NID_magma_ctr_acpkm:
    case NID_magma_ctr_acpkm_omac:
        return NID_magma_kexp15;
    case NID_grasshopper_ctr:
    case NID_kuznyechik_ctr_acpkm:
    case NID_kuznyechik_ctr_acpkm_omac:
        return NID_kuznyechik_kexp15;
    default:
        return NID_undef;
    }
}

static int ecdhe_agreement_nid(const GOST_KEY *key)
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

/*
 * Decrypt: the received keyEncryptionAlgorithm. KExp15 needs
 * GostR3410-12-KEG-Parameters naming the KEG of the recipient key; for
 * VKO + CryptoPro Key Wrap the algorithm is that of the recipient key.
 */
static int ecdhe_set_algorithm_id(GOST_ECDHE_CTX *ctx, const OSSL_PARAM *p)
{
    const void *der = NULL;
    size_t derlen = 0;
    const unsigned char *pp;
    X509_ALGOR *alg = NULL;
    STACK_OF(ASN1_TYPE) *seq = NULL;
    const ASN1_TYPE *oid;
    int nid, agree_nid, ret = OSSL_ERR;

    if (!OSSL_PARAM_get_octet_string_ptr(p, &der, &derlen))
        return OSSL_ERR;
    pp = der;
    if (ctx->key == NULL
        || (agree_nid = ecdhe_agreement_nid(ctx->key)) == NID_undef
        || (alg = d2i_X509_ALGOR(NULL, &pp, (long)derlen)) == NULL)
        goto end;

    nid = OBJ_obj2nid(alg->algorithm);
    if (nid == agree_nid) {
        ctx->kari_kexp15_nid = NID_undef;
        ret = OSSL_OK;
        goto end;
    }
    if ((nid != NID_magma_kexp15 && nid != NID_kuznyechik_kexp15)
        || alg->parameter == NULL
        || alg->parameter->type != V_ASN1_SEQUENCE)
        goto end;
    pp = ASN1_STRING_get0_data(alg->parameter->value.sequence);
    seq = d2i_ASN1_SEQUENCE_ANY(NULL, &pp,
                                ASN1_STRING_get_length(alg->parameter->value.sequence));
    if (seq == NULL || sk_ASN1_TYPE_num(seq) != 1
        || (oid = sk_ASN1_TYPE_value(seq, 0))->type != V_ASN1_OBJECT
        || OBJ_obj2nid(oid->value.object) != agree_nid)
        goto end;
    ctx->kari_kexp15_nid = nid;
    ret = OSSL_OK;

end:
    if (ret != OSSL_OK)
        GOST_error(GOST_R_INVALID_CIPHER_PARAMS);
    sk_ASN1_TYPE_pop_free(seq, ASN1_TYPE_free);
    X509_ALGOR_free(alg);
    return ret;
}

static int ecdhe_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
    GOST_ECDHE_CTX *ctx = (GOST_ECDHE_CTX *)vctx;
    const OSSL_PARAM *p;

    if (ctx == NULL)
        return OSSL_ERR;

    if (params == NULL)
        return OSSL_OK;

    /*
     * Two different names carry the same UKM in the wild: 
     * "ukm" (OSSL_KDF_PARAM_UKM), used by our own TLS 1.3 VKO code path, and
     * "kdf-ukm" (OSSL_EXCHANGE_PARAM_KDF_UKM), which is what libcrypto's
     * generic CMS KeyAgreeRecipientInfo code (crypto/cms/cms_kari.c) and
     * EVP_PKEY_CTX_set1_kdf_ukm() actually set. Accept both so CMS-style
     * callers don't silently derive a shared secret without the UKM.
     */
    p = OSSL_PARAM_locate_const(params, OSSL_KDF_PARAM_UKM);
    if (p == NULL)
        p = OSSL_PARAM_locate_const(params, OSSL_EXCHANGE_PARAM_KDF_UKM);
    if (p != NULL) {
        void *tmp_ukm = NULL;
        size_t tmp_ukmlen;

        if (!OSSL_PARAM_get_octet_string(p, &tmp_ukm, 0, &tmp_ukmlen))
            return OSSL_ERR;
        OPENSSL_free(ctx->ukm);
        ctx->ukm = tmp_ukm;
        ctx->ukmlen = tmp_ukmlen;
    }

    /* CMS content cipher (crypto/cms/cms_prov.c), see ecdhe_get_algorithm_id() */
    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_CIPHER);
    if (p != NULL) {
        const char *name = NULL;

        if (!OSSL_PARAM_get_utf8_string_ptr(p, &name) || name == NULL)
            return OSSL_ERR;
        ctx->kari_kexp15_nid = ecdhe_kexp15_nid(name);
    }

    p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ALGORITHM_ID);
    if (p != NULL && ecdhe_set_algorithm_id(ctx, p) != OSSL_OK)
        return OSSL_ERR;

    return OSSL_OK;
}

static const OSSL_PARAM *ecdhe_settable_ctx_params(ossl_unused void *vpecdhctx,
                                           ossl_unused void *provctx)
{
    static const OSSL_PARAM settable_ctx_params[] = {
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_UKM, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_EXCHANGE_PARAM_KDF_UKM, NULL, 0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_CIPHER, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ALGORITHM_ID, NULL, 0),
        OSSL_PARAM_END
    };
    return settable_ctx_params;
}

/* Wraps |der| as the SEQUENCE parameter of an AlgorithmIdentifier */
static X509_ALGOR *ecdhe_algor_with_seq(int nid, unsigned char *der, int derlen)
{
    X509_ALGOR *alg = X509_ALGOR_new();
    ASN1_STRING *seq = ASN1_STRING_new();

    if (alg == NULL || seq == NULL) {
        X509_ALGOR_free(alg);
        ASN1_STRING_free(seq);
        OPENSSL_free(der);
        return NULL;
    }
    ASN1_STRING_set0(seq, der, derlen);
    if (!X509_ALGOR_set0(alg, OBJ_nid2obj(nid), V_ASN1_SEQUENCE, seq)) {
        ASN1_STRING_free(seq);
        X509_ALGOR_free(alg);
        return NULL;
    }
    return alg;
}

/* Unless a UKM of |len| octets was set, a random one is generated, for the
 * caller to read back as "kdf-ukm" */
static int ecdhe_set_random_ukm(GOST_ECDHE_CTX *ctx, size_t len)
{
    if (ctx->ukm != NULL && ctx->ukmlen == len)
        return OSSL_OK;
    OPENSSL_clear_free(ctx->ukm, ctx->ukmlen);
    ctx->ukmlen = 0;
    if ((ctx->ukm = OPENSSL_malloc(len)) == NULL)
        return OSSL_ERR;
    if (RAND_bytes(ctx->ukm, (int)len) <= 0) {
        OPENSSL_free(ctx->ukm);
        ctx->ukm = NULL;
        GOST_error(GOST_R_RNG_ERROR);
        return OSSL_ERR;
    }
    ctx->ukmlen = len;
    return OSSL_OK;
}

/*
 * Р 1323565.1.025-2019 8.4.1: KEG (32-octet UKM, derive() then gives the
 * 64-octet export key pair) and KExp15 with
 *   id-gostr3412-2015-{magma,kuznyechik}-wrap-kexp15,
 *   GostR3410-12-KEG-Parameters ::= SEQUENCE { algorithm OBJECT IDENTIFIER }
 *   -- id-tc26-agreement-gost-3410-12-256/512 by the key size.
 * The algorithm itself is the key wrap cipher (ciphers/kexp15.c).
 */
static int ecdhe_get_kexp15_algorithm_id(GOST_ECDHE_CTX *ctx, int agree_nid,
                                         OSSL_PARAM *p)
{
    STACK_OF(ASN1_TYPE) *seq = NULL;
    ASN1_TYPE *oid = NULL;
    X509_ALGOR *alg = NULL;
    unsigned char *der = NULL;
    int derlen, ret = OSSL_ERR;

    if (ecdhe_set_random_ukm(ctx, GOST_KARI_KEG_UKM_LEN) != OSSL_OK)
        return OSSL_ERR;

    if ((seq = sk_ASN1_TYPE_new_null()) == NULL
        || (oid = ASN1_TYPE_new()) == NULL)
        goto end;
    ASN1_TYPE_set(oid, V_ASN1_OBJECT, OBJ_nid2obj(agree_nid));
    if (!sk_ASN1_TYPE_push(seq, oid))
        goto end;
    oid = NULL;
    if ((derlen = i2d_ASN1_SEQUENCE_ANY(seq, &der)) <= 0)
        goto end;
    /* ecdhe_algor_with_seq() takes |der| over, also on failure */
    alg = ecdhe_algor_with_seq(ctx->kari_kexp15_nid, der, derlen);
    der = NULL;
    if (alg == NULL
        || (derlen = i2d_X509_ALGOR(alg, &der)) <= 0
        || !OSSL_PARAM_set_octet_string(p, der, (size_t)derlen))
        goto end;
    ret = OSSL_OK;

end:
    if (ret != OSSL_OK)
        GOST_error(ERR_R_ASN1_LIB);
    OPENSSL_free(der);
    X509_ALGOR_free(alg);
    ASN1_TYPE_free(oid);
    sk_ASN1_TYPE_pop_free(seq, ASN1_TYPE_free);
    return ret;
}

/*
 * CMS KeyAgreeRecipientInfo.keyEncryptionAlgorithm (TK26CMS 6.1,
 * Р 50.1.112-2016 6), exchanged with libcrypto as "algorithm-id"
 * (crypto/cms/cms_prov.c in the patched tree):
 *   id-tc26-agreement-gost-3410-12-256/512 with parameters
 *   KeyWrapAlgorithm { id-Gost28147-89-CryptoPro-KeyWrap,
 *                      Gost28147-89-KeyWrapParameters { encryptionParamSet } }.
 * The agreement is VKO with an 8-octet UKM. With Magma/Kuznyechik content
 * KEG + KExp15 is used instead, see ecdhe_get_kexp15_algorithm_id().
 */
static int ecdhe_get_algorithm_id(GOST_ECDHE_CTX *ctx, OSSL_PARAM *p)
{
    const struct gost_cipher_info *info;
    GOST28147_KEYWRAP_PARAMS *kp = NULL;
    X509_ALGOR *wrap = NULL, *alg = NULL;
    unsigned char *der = NULL;
    int derlen, agree_nid, ret = OSSL_ERR;

    if (ctx->key == NULL)
        return OSSL_ERR;
    if ((agree_nid = ecdhe_agreement_nid(ctx->key)) == NID_undef) {
        GOST_error(ERR_R_UNSUPPORTED);
        return OSSL_ERR;
    }

    if (ctx->kari_kexp15_nid != NID_undef)
        return ecdhe_get_kexp15_algorithm_id(ctx, agree_nid, p);
    if (ecdhe_set_random_ukm(ctx, GOST_KARI_UKM_LEN) != OSSL_OK)
        return OSSL_ERR;

    if ((info = get_encryption_params(ctx->provctx, NID_undef)) == NULL
        || (kp = GOST28147_KEYWRAP_PARAMS_new()) == NULL)
        goto end;
    ASN1_OBJECT_free(kp->encryption_param_set);
    kp->encryption_param_set = OBJ_nid2obj(info->nid);

    if ((derlen = i2d_GOST28147_KEYWRAP_PARAMS(kp, &der)) <= 0)
        goto end;
    /* ecdhe_algor_with_seq() takes |der| over, also on failure */
    wrap = ecdhe_algor_with_seq(NID_id_Gost28147_89_CryptoPro_KeyWrap,
                                der, derlen);
    der = NULL;
    if (wrap == NULL || (derlen = i2d_X509_ALGOR(wrap, &der)) <= 0)
        goto end;
    alg = ecdhe_algor_with_seq(agree_nid, der, derlen);
    der = NULL;
    if (alg == NULL)
        goto end;
    if ((derlen = i2d_X509_ALGOR(alg, &der)) <= 0
        || !OSSL_PARAM_set_octet_string(p, der, (size_t)derlen))
        goto end;
    ret = OSSL_OK;

end:
    if (ret != OSSL_OK)
        GOST_error(ERR_R_ASN1_LIB);
    OPENSSL_free(der);
    X509_ALGOR_free(alg);
    X509_ALGOR_free(wrap);
    GOST28147_KEYWRAP_PARAMS_free(kp);
    return ret;
}

static int ecdhe_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
    GOST_ECDHE_CTX *ctx = (GOST_ECDHE_CTX *)vctx;
    OSSL_PARAM *p;

    if (ctx == NULL)
        return OSSL_ERR;

    /* Before "ukm": it may generate the UKM */
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_ALGORITHM_ID);
    if (p != NULL && ecdhe_get_algorithm_id(ctx, p) != OSSL_OK)
        return OSSL_ERR;

    p = OSSL_PARAM_locate(params, OSSL_KDF_PARAM_UKM);
    if (p == NULL)
        p = OSSL_PARAM_locate(params, OSSL_EXCHANGE_PARAM_KDF_UKM);
    if (p != NULL) {
        if (ctx->ukm == NULL || ctx->ukmlen == 0)
            return OSSL_ERR;
        if (!OSSL_PARAM_set_octet_string(p, ctx->ukm, ctx->ukmlen))
            return OSSL_ERR;
    }

    return OSSL_OK;
}

static const OSSL_PARAM *ecdhe_gettable_ctx_params(ossl_unused void *vpecdhctx,
                                                    ossl_unused void *provctx)
{
    static const OSSL_PARAM gettable_ctx_params[] = {
        OSSL_PARAM_octet_string(OSSL_KDF_PARAM_UKM, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_EXCHANGE_PARAM_KDF_UKM, NULL, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ALGORITHM_ID, NULL, 0),
        OSSL_PARAM_END
    };
    return gettable_ctx_params;
}

static const OSSL_DISPATCH ecdh_keyexch_functions[] = {
    { OSSL_FUNC_KEYEXCH_NEWCTX, (void (*)(void))ecdhe_newctx },
    { OSSL_FUNC_KEYEXCH_INIT, (void (*)(void))ecdhe_init },
    { OSSL_FUNC_KEYEXCH_DERIVE, (void (*)(void))ecdhe_derive },
    { OSSL_FUNC_KEYEXCH_SET_PEER, (void (*)(void))ecdhe_set_peer },
    { OSSL_FUNC_KEYEXCH_FREECTX, (void (*)(void))ecdhe_freectx },
    { OSSL_FUNC_KEYEXCH_DUPCTX, (void (*)(void))ecdhe_dupctx },
    { OSSL_FUNC_KEYEXCH_SET_CTX_PARAMS, (void (*)(void))ecdhe_set_ctx_params },
    { OSSL_FUNC_KEYEXCH_SETTABLE_CTX_PARAMS,
      (void (*)(void))ecdhe_settable_ctx_params },
    { OSSL_FUNC_KEYEXCH_GET_CTX_PARAMS, (void (*)(void))ecdhe_get_ctx_params },
    { OSSL_FUNC_KEYEXCH_GETTABLE_CTX_PARAMS,
      (void (*)(void))ecdhe_gettable_ctx_params },
    OSSL_DISPATCH_END
};

/*
Provided key exchange algorithm: ECDHE @ gost, VKO (and KEG) for all GOST keys.

1. VKO GOST R 34.10-2012 (256-bit), RFC 7836 4.3
Agreement OID (CMS keyEncryptionAlgorithm): 1.2.643.7.1.1.6.1
Uses Streebog-256 as the KDF.

2. VKO GOST R 34.10-2012 (512-bit), RFC 7836 4.3
Agreement OID (CMS keyEncryptionAlgorithm): 1.2.643.7.1.1.6.2
With an 8-byte UKM the KEK is derived with Streebog-256 as well
(see pkey_gost_ec_derive() in ec/derive.c).

3. VKO GOST R 34.10-2001, RFC 4357 5.2
No OID of its own (1.2.643.2.2.36.0 is the XchA curve parameter set,
not an algorithm). Legacy: based on the 2001 standard and the deprecated
GOST R 34.11-94 hash.
*/
const OSSL_ALGORITHM GOST_prov_keyexch[] = {
    { 
        KEYEXCH_ALG_NAME, PROPERTY_DEFINITION, ecdh_keyexch_functions,
        "GOST R 34.10-2012 Key Agreement"
    },
    { NULL, NULL, NULL, NULL }
};


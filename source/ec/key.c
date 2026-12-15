/*
 * Copyright (c) 2005-2006 Cryptocom LTD
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on gost_ameth.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <gost/errors.h>
#include "ec_local.h"

#define GOST_MAX_ECDH_LEN 128

GOST_KEY *GOST_KEY_new(void *provctx, int type)
{
    GOST_KEY *key = OPENSSL_zalloc(sizeof(*key));
    if (key == NULL)
        return NULL;

    key->type = type;
    key->provctx = (PROVIDER_CTX*)provctx;

    return key;
}

void GOST_KEY_free(GOST_KEY *key)
{
    if (key != NULL) {
        EC_POINT_free(key->pub.point);
        BN_clear_free(key->pkey);
        EC_GROUP_free(key->group);
        OPENSSL_clear_free(key, sizeof(*key));
    }
}

const EC_POINT *GOST_KEY_get_public(const GOST_KEY *key)
{
    if (key == NULL)
        return NULL;
    return key->pub.point;
}

const BIGNUM *GOST_KEY_get_private(const GOST_KEY *key)
{
    if (key == NULL)
        return NULL;
    return key->pkey;
}

const EC_GROUP *GOST_KEY_get_group(const GOST_KEY *key)
{
    if (key == NULL)
        return NULL;
    return key->group;
}

/* sets key group */
int GOST_KEY_set_group(GOST_KEY *key, int paramset)
{
    const EC_GROUP *grp;
    if (key == NULL || key->provctx == NULL)
        return OSSL_ERR;

    /* check key type */
    if (!gost_paramset_check(paramset, key->type))
        return OSSL_ERR;

    grp = GOST_GROUPS_find(key->provctx->groups, paramset);
    if (grp == NULL)
        return OSSL_ERR;
    
    EC_GROUP_free(key->group);
    key->group = EC_GROUP_dup(grp);
    if (key->group == NULL)
        return OSSL_ERR;

    return OSSL_OK;
}

GOST_KEY *GOST_KEY_load(const void *reference, size_t size)
{
    GOST_KEY *key = NULL;
    if (reference == NULL || size != sizeof(key))
        return NULL;

    /* The contents of the reference is the address to our object */
    key = *(GOST_KEY **)reference;
    /* We grabbed, so we detach it */
    *(GOST_KEY **)reference = NULL;
    return key;
}

int GOST_KEY_get_bits(const GOST_KEY *key)
{
    if (key == NULL || key->group == NULL)
        return 0;

    return EC_GROUP_get_degree(key->group);
}

int GOST_KEY_signature_size(const GOST_KEY *key)
{
    if (key == NULL)
        return 0;

    switch (key->type) {
    case NID_id_GostR3410_2001:
    case NID_id_GostR3410_2001DH:
    case NID_id_GostR3410_2012_256:
        return 64;
    case NID_id_GostR3410_2012_512:
        return 128;
    }

    return 0; /* Invalid key type */
}

/* You should modify this function when add new derive algorithm */
int GOST_KEY_keyexch_size(const GOST_KEY *key)
{
    if (key == NULL)
        return 0;
    return GOST_MAX_ECDH_LEN >> 1;
}

const char *GOST_KEY_get_digest_name(const GOST_KEY *key)
{
    if (key == NULL)
        return NULL;
    
    switch (key->type) {
    case NID_id_GostR3410_2001:
    case NID_id_GostR3410_2001DH:
        return SN_id_GostR3411_94;

    case NID_id_GostR3410_2012_256:
        return SN_id_GostR3411_2012_256;

    case NID_id_GostR3410_2012_512:
        return SN_id_GostR3411_2012_512;
    }

    return NULL;
}

int GOST_KEY_get_digest_nid(const GOST_KEY *key)
{
    if (key == NULL)
        return NID_undef;
    
    switch (key->type) {
    case NID_id_GostR3410_2001:
    case NID_id_GostR3410_2001DH:
        return NID_id_GostR3411_94;

    case NID_id_GostR3410_2012_256:
        return NID_id_GostR3411_2012_256;

    case NID_id_GostR3410_2012_512:
        return NID_id_GostR3411_2012_512;
    }

    return NID_undef;
}

int GOST_KEY_set_public_key(GOST_KEY *key, const EC_POINT *point)
{
    if (key == NULL || point == NULL)
        return OSSL_ERR;

    EC_POINT_free(key->pub.point);
    key->pub.point = EC_POINT_dup(point, key->group);
    key->pub.in_subgroup = 0; /* not known: callers that know set it */
    if (key->pub.point == NULL)
        return OSSL_ERR;

    return OSSL_OK;
}

static int GOST_KEY_set0_private_key(GOST_KEY *key, BIGNUM *priv_key)
{
    const BIGNUM *order = NULL;
    if (key == NULL)
        return OSSL_ERR;

    order = EC_GROUP_get0_order(key->group);
    if (order == NULL || BN_is_zero(order))
        return OSSL_ERR; /* This should never happen */

    BN_clear_free(key->pkey);
    key->pkey = NULL;

    if (priv_key == NULL) {
        return OSSL_ERR;
    }
    BN_set_flags(priv_key, BN_FLG_CONSTTIME);

    key->pkey = priv_key;
    return OSSL_OK;
}

static int get_selection(int flags) {
    int selection = 0;
    if (flags & KEY_CHECK_PARAMSET)
        selection |= OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS;
    if (flags & KEY_CHECK_PUBLIC)
        selection |= OSSL_KEYMGMT_SELECT_PUBLIC_KEY;
    if (flags & KEY_CHECK_PRIVATE)
        selection |= OSSL_KEYMGMT_SELECT_PRIVATE_KEY;
    return selection;
}

int GOST_KEY_set_private_key(GOST_KEY *key, const BIGNUM *priv_key, int flags)
{
    BIGNUM *tmp = NULL;
    int selection;

    if (key == NULL || priv_key == NULL)
        return OSSL_ERR;

    tmp = BN_dup(priv_key);
    if (tmp == NULL)
        return OSSL_ERR;

    if (GOST_KEY_set0_private_key(key, tmp) != OSSL_OK) {
        BN_clear_free(tmp);
        return OSSL_ERR;
    }

    if (flags & KEY_COMPUTE_PUBLIC) {
        if (gost_ec_compute_public(key) != OSSL_OK) {
            return OSSL_ERR;
        }
    }

    if ((selection = get_selection(flags)) != 0) {
        return GOST_KEY_validate(key, selection, 0);
    }

    return OSSL_OK;
}

GOST_KEY *GOST_KEY_dupex(const GOST_KEY *key, int selection)
{
    GOST_KEY *ret = NULL;
    if (key == NULL || key->group == NULL ||
        (selection & OSSL_KEYMGMT_SELECT_ALL) == 0)
        return NULL;

    ret = GOST_KEY_new(key->provctx, key->type);
    if (ret == NULL)
        return NULL;

    /* always copy group */
    ret->group = EC_GROUP_dup(key->group);
    if (ret->group == NULL) 
        goto err;

    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        if (GOST_KEY_set_public_key(ret, key->pub.point) != OSSL_OK) 
            goto err;
        ret->pub.in_subgroup = key->pub.in_subgroup;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        if (GOST_KEY_set_private_key(ret, key->pkey, 0) != OSSL_OK)
            goto err;
    }

    return ret; /* success */
err:
    GOST_KEY_free(ret);
    return NULL;
}

GOST_KEY *GOST_KEY_dup(const GOST_KEY *key)
{
    GOST_KEY *ret = NULL;
    if (key == NULL || key->group == NULL)
        return NULL;

    ret = GOST_KEY_new(key->provctx, key->type);
    if (ret == NULL)
        return NULL;

    /* always copy group */
    ret->group = EC_GROUP_dup(key->group);
    if (ret->group == NULL) 
        goto err;

    if (key->pub.point != NULL) {
        if (GOST_KEY_set_public_key(ret, key->pub.point) != OSSL_OK)
            goto err;
        ret->pub.in_subgroup = key->pub.in_subgroup;
    }

    if (key->pkey != NULL && 
        GOST_KEY_set_private_key(ret, key->pkey, 0) != OSSL_OK)
        goto err;

    return ret; /* success */
err:
    GOST_KEY_free(ret);
    return NULL;
}

int GOST_KEY_match(const GOST_KEY *a, const GOST_KEY *b, int selection)
{
    if (a == NULL || b == NULL)
        return 0;

    /* always check groups */
    if (a->group == NULL || b->group == NULL)
        return 0;

    if (EC_GROUP_cmp(a->group, b->group, NULL) != 0)
        return 0;

    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        if (a->pub.point == NULL || b->pub.point == NULL)
            return 0;
        if (EC_POINT_cmp(a->group, a->pub.point, b->pub.point, NULL) != 0)
            return 0;
    }

    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        if (a->pkey == NULL || b->pkey == NULL)
            return 0;
        if (BN_cmp(a->pkey, b->pkey) != 0)
            return 0;
    }

    return 1; /* match */
}

static int GOST_KEY_public_check(const GOST_KEY *key, BN_CTX *ctx)
{
    BIGNUM *x, *y, *p, *order;
    
    if (key->pub.point == NULL || key->group == NULL)
        return OSSL_ERR;

    if ((x = BN_CTX_get(ctx)) == NULL ||
        (y = BN_CTX_get(ctx)) == NULL ||
        (p = BN_CTX_get(ctx)) == NULL ||
        (order = BN_CTX_get(ctx)) == NULL) {

        return OSSL_ERR;
    }

    if (EC_POINT_is_at_infinity(key->group, key->pub.point) ||
        EC_POINT_is_on_curve(key->group, key->pub.point, ctx) <= 0 ||
        !EC_POINT_get_affine_coordinates(key->group, key->pub.point,
                                         x, y, ctx) ||
        !EC_GROUP_get_curve(key->group, p, NULL, NULL, ctx) ||
        (BN_cmp(x, p) >= 0 || BN_cmp(y, p) >= 0) ||
        !EC_GROUP_get_order(key->group, order, NULL) ||
        (BN_cmp(order, BN_value_one()) <= 0) ||
        (!key->pub.in_subgroup &&
         gost_ec_point_in_subgroup(key->group, key->pub.point, ctx)
             != OSSL_OK)) {
    
        return OSSL_ERR;
    }

    return OSSL_OK;
}

static int GOST_KEY_private_check(const GOST_KEY *key, BN_CTX *ctx)
{
    BIGNUM *order;

    if (key->pkey == NULL || key->group == NULL)
        return OSSL_ERR;

    if ((order = BN_CTX_get(ctx)) == NULL)
        return OSSL_ERR;

    if (!EC_GROUP_get_order(key->group, order, NULL) ||
        BN_cmp(key->pkey, BN_value_one()) < 0 || 
        BN_cmp(key->pkey, order) >= 0) {

        return OSSL_ERR;
    }

    return OSSL_OK;
}

static int GOST_KEY_keypair_check(const GOST_KEY *key, BN_CTX *ctx)
{
    EC_POINT *tmp_key;
    int ret = OSSL_ERR;

    if (key->group == NULL || key->pub.point == NULL || key->pkey == NULL)
        return OSSL_ERR;
    
    if ((tmp_key = EC_POINT_new(key->group)) == NULL)
        return OSSL_ERR;

    if (EC_POINT_mul(key->group, tmp_key, key->pkey, NULL, NULL, ctx) &&
        EC_POINT_cmp(key->group, key->pub.point, tmp_key, ctx) == 0) {
        
        ret = OSSL_OK;
    }

    EC_POINT_free(tmp_key);
    return ret;
}

int GOST_KEY_validate(const GOST_KEY *key, int selection, int checktype)
{
    BN_CTX *ctx = NULL;
    int ret = OSSL_ERR;
    (void)checktype; /* mark as unused */

    if (key == NULL)
        return OSSL_ERR;

    if ((ctx = BN_CTX_new()) == NULL)
        return OSSL_ERR;

    BN_CTX_start(ctx);

    /* check domain parameters */
    if (selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) {
        if (key->group == NULL || !EC_GROUP_check(key->group, ctx))
            goto exit;
    }

    /* check public key */
    if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
        if (GOST_KEY_public_check(key, ctx) != OSSL_OK)
            goto exit;
    }

    /* check private key */
    if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        if (GOST_KEY_private_check(key, ctx) != OSSL_OK)
            goto exit;        
    }
    
    /* check key pair */
    if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == OSSL_KEYMGMT_SELECT_KEYPAIR) {
        if (GOST_KEY_keypair_check(key, ctx) != OSSL_OK)
            goto exit;
    }

    ret = OSSL_OK;  /* success */

exit:
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return ret;
}

/* Is this the NID of one of the GOST key types (GostR3410-2001[DH] or
 * GostR3410-2012-256/512) this provider's KEYMGMT implements? */
int is_gost_pkey_nid(int pkey_nid)
{
    switch (pkey_nid) {
    case NID_id_GostR3410_2001:
    case NID_id_GostR3410_2001DH:
    case NID_id_GostR3410_2012_256:
    case NID_id_GostR3410_2012_512:
        return 1;
    default:
        return 0;
    }
}

/*
 * Rebuilds a GOST_KEY (domain parameters + public key only) out of a peer's
 * ephemeral EVP_PKEY, as decoded from a wire SubjectPublicKeyInfo via
 * X509_PUBKEY_get(). Uses only non-deprecated OpenSSL 3.x EVP_PKEY
 * introspection (no EC_KEY accessors).
 */
GOST_KEY *GOST_KEY_from_pubkey(PROVIDER_CTX *provctx, const EVP_PKEY *pkey)
{
    unsigned char pub[256];
    size_t publen = 0;
    int type, group_nid;
    GOST_KEY *ret = NULL;

    if (pkey == NULL || provctx == NULL)
        return NULL;

    /*
     * EVP_PKEY_base_id()/EVP_PKEY_type() rely on a legacy ASN1 method (ameth)
     * NID association that a pure-provider key (no legacy bridge) doesn't
     * have -- they return NID_undef here. EVP_PKEY_get0_type_name() works
     * for both legacy and provider-native keys.
     */
    {
        const char *tname = EVP_PKEY_get0_type_name(pkey);

        if (tname == NULL)
            return NULL;
        type = OBJ_sn2nid(tname);
    }
    if (!is_gost_pkey_nid(type))
        return NULL;

    /* Get group name and convert to NID */
    {
        char group[80];
        size_t glen = 0;
        if (!EVP_PKEY_get_group_name(pkey, group, sizeof(group), &glen))
            return NULL;
        group_nid = OBJ_sn2nid(group);
        if (group_nid == NID_undef)
            return NULL;
    }

    if (!EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                         pub, sizeof(pub), &publen))
        return NULL;

    ret = GOST_KEY_new(provctx, type);
    if (ret == NULL)
        return NULL;

    /* GOST curves aren't in EC's builtin named-curve registry (no
     * EC_GROUP_new_by_curve_name support); look them up via this
     * provider's own GOST_GROUPS table instead. */
    if (GOST_KEY_set_group(ret, group_nid) != OSSL_OK)
        goto err;

    /* OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY for a GOST key is already in
     * GOST's own raw (little-endian X||Y) point format -- the same format
     * gost_set_raw_pub_key() expects, not X9.62
     * octet-point encoding. */
    if (gost_set_raw_pub_key(ret, pub, publen) != OSSL_OK)
        goto err;

    return ret;

err:
    GOST_KEY_free(ret);
    return NULL;
}

/* Fresh ephemeral keypair on the same curve as `group` (RFC 4357 6.1 /
 * R 1323565.1.020-2018 6.4.5: the sender always contributes an ephemeral
 * key unless it reuses its own static key -- static-key reuse is not
 * implemented by any current caller, only the ephemeral path CMS senders
 * normally use). */
GOST_KEY *GOST_KEY_new_ephemeral(PROVIDER_CTX *provctx, int type,
                                 const EC_GROUP *group)
{
    GOST_KEY *eph = GOST_KEY_new(provctx, type);

    if (eph == NULL)
        return NULL;

    eph->group = EC_GROUP_dup(group);
    if (eph->group == NULL || gost_ec_keygen(eph) != OSSL_OK) {
        GOST_KEY_free(eph);
        return NULL;
    }

    return eph;
}

/*
 * Raw key representation of GOST R 34.10: the private key and the
 * public point coordinates (X || Y) as little-endian octet strings of
 * the field size. Used by the key encoders/decoders (source/encode/)
 * and by keymgmt import/export.
 *
 * Every public key from outside the provider comes in here: a
 * SubjectPublicKeyInfo (certificates, CMS, peer keys), the encoded public
 * key parameter (TLS key shares) and the ephemeral keys of key transport.
 * Only the encoding gost_get_raw_pub_key() writes is accepted: exactly
 * twice the field size, coordinates below p, a point of the curve in the
 * subgroup of order q. On failure the key is left as it was.
 */
int gost_set_raw_pub_key(GOST_KEY *key, const unsigned char *buf, size_t buflen)
{
    BN_CTX *ctx = NULL;
    BIGNUM *x = NULL, *y = NULL;
    const BIGNUM *p;
    EC_POINT *point = NULL;
    size_t half;
    int ret = OSSL_ERR;

    /* check pointer */
    if (key == NULL || key->pkey != NULL || buf == NULL)
        return OSSL_ERR;

    if (key->group == NULL || (p = EC_GROUP_get0_field(key->group)) == NULL)
        return OSSL_ERR;

    /* check buffer length: X || Y, each of the field size */
    half = (size_t)(EC_GROUP_get_degree(key->group) + 7) >> 3;
    if (half == 0 || buflen != half << 1) {
        GOST_error(GOST_R_INVALID_PUBLIC_KEY_ENCODING);
        return OSSL_ERR;
    }

    if ((ctx = BN_CTX_new()) == NULL)
        return OSSL_ERR;

    BN_CTX_start(ctx);

    if ((x = BN_CTX_get(ctx)) == NULL ||
        (y = BN_CTX_get(ctx)) == NULL) {
        goto end;
    }
    
    if (!BN_lebin2bn(buf, (int)half, x) ||
        !BN_lebin2bn(buf + half, (int)half, y)) {
        goto end;
    }

    /* one encoding per point: X + p would give the same point */
    if (BN_cmp(x, p) >= 0 || BN_cmp(y, p) >= 0) {
        GOST_error(GOST_R_INVALID_PUBLIC_KEY_ENCODING);
        goto end;
    }

    if ((point = EC_POINT_new(key->group)) == NULL)
        goto end;

    /* fails for a point not on the curve */
    if (!EC_POINT_set_affine_coordinates(key->group, point, x, y, ctx)) {
        GOST_error(GOST_R_INVALID_PUBLIC_KEY_ENCODING);
        goto end;
    }

    if (gost_ec_point_in_subgroup(key->group, point, ctx) != OSSL_OK) {
        GOST_error(GOST_R_PUBLIC_KEY_NOT_IN_SUBGROUP);
        goto end;
    }

    EC_POINT_free(key->pub.point);
    key->pub.point = point;
    key->pub.in_subgroup = 1;
    point = NULL;
    ret = OSSL_OK;

end:
    EC_POINT_free(point);
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return ret;
}

int gost_get_raw_priv_key(const GOST_KEY *key, unsigned char **out, int *outlen)
{
    unsigned char *buf = out ? *out : NULL;
    int half;

    if (key == NULL || outlen == NULL)
        return OSSL_ERR;

    if (key->pkey == NULL || key->group == NULL)
        return OSSL_ERR;

    half = (EC_GROUP_get_degree(key->group) + 7) >> 3;
    if (half == 0) {
        return OSSL_ERR;
    }
    if (out == NULL) {
        *outlen = half;
        return OSSL_OK;
    }

    if (buf == NULL) {
        /* Allocate buffer if not provided by caller */
        if ((buf = OPENSSL_secure_malloc((size_t)half)) == NULL) {
            return OSSL_ERR;
        }
        *outlen = half;
    } else {
         /* If buffer is provided by caller, check its size */
        if (*outlen < half) {
            *outlen = half;
            return OSSL_ERR;
        }
    }

    if (BN_bn2lebinpad(key->pkey, buf, half) != half) {
        if (*out == NULL) {
            OPENSSL_secure_free(buf);
        }
        return OSSL_ERR;
    }

    *out = buf;
    return OSSL_OK;
}

int gost_get_raw_pub_key(const GOST_KEY *key, unsigned char **out, size_t *outlen)
{
    BIGNUM *X = NULL, *Y = NULL;
    unsigned char *buf = out ? *out : NULL;
    size_t keylen;
    int half, ret = OSSL_ERR;

    if (key == NULL || outlen == NULL)
        return OSSL_ERR;

    if (key->pub.point == NULL || key->group == NULL)
        return OSSL_ERR;

    half = (EC_GROUP_get_degree(key->group) + 7) >> 3;
    if (half == 0) {
        return OSSL_ERR;
    }
    keylen = (size_t)half << 1;
    if (out == NULL) {
        *outlen = keylen;
        return OSSL_OK;
    }

    if (buf == NULL) {
        /* Allocate buffer if not provided by caller */
        if ((buf = OPENSSL_zalloc(keylen)) == NULL) {
            return OSSL_ERR;
        }
        *outlen = keylen;
    } else {
         /* If buffer is provided by caller, check its size */
        if (*outlen < keylen) {
            *outlen = keylen;
            return OSSL_ERR;
        }
    }
    
    if ((X = BN_new()) == NULL ||
        (Y = BN_new()) == NULL ||
        !EC_POINT_get_affine_coordinates(key->group, key->pub.point,
                                         X, Y, NULL)) {
        goto end;
    }

    if (BN_bn2lebinpad(X, buf, half) != half ||
        BN_bn2lebinpad(Y, buf + half, half) != half) {
        goto end;
    }
    *out = buf;
    ret = OSSL_OK;

end:
    if (*out == NULL) {
        OPENSSL_free(buf);
    }
    BN_free(Y);
    BN_free(X);
    return ret;
}

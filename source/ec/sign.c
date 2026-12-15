/*
 * Copyright (c) 2005-2013 Cryptocom LTD
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on gost_ec_sign.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * Implementation of GOST R 34.10-2001
 */

#include <openssl/ecdsa.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <string.h>
#include <gost/errors.h>
#include "ec_local.h"

EC_GROUP *ec_group_create(const R3410_ec_params *paramset)
{
    BIGNUM *p = NULL, *q = NULL, *a = NULL, *b = NULL, *x = NULL,
           *y = NULL, *cofactor = NULL;
    EC_GROUP *grp = NULL;
    EC_POINT *P = NULL;
    BN_CTX *ctx = NULL;
    int result = OSSL_ERR;

    if ((ctx = BN_CTX_new()) == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        return NULL;
    }

    BN_CTX_start(ctx);
    if ((p = BN_CTX_get(ctx)) == NULL ||
        (q = BN_CTX_get(ctx)) == NULL ||
        (a = BN_CTX_get(ctx)) == NULL ||
        (b = BN_CTX_get(ctx)) == NULL ||
        (x = BN_CTX_get(ctx)) == NULL ||
        (y = BN_CTX_get(ctx)) == NULL ||
        (cofactor = BN_CTX_get(ctx)) == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto end;
    }

    if (!BN_hex2bn(&p, paramset->p) ||
        !BN_hex2bn(&a, paramset->a) ||
        !BN_hex2bn(&b, paramset->b)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto end;
    }

    grp = EC_GROUP_new_curve_GFp(p, a, b, ctx);
    if (!grp) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto end;
    }

    if ((P = EC_POINT_new(grp)) == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto end;
    }

    if (!BN_hex2bn(&x, paramset->x) ||
        !BN_hex2bn(&y, paramset->y) ||
        !EC_POINT_set_affine_coordinates(grp, P, x, y, ctx)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto end;
    }

    if (!BN_hex2bn(&q, paramset->q) ||
        !BN_hex2bn(&cofactor, paramset->cofactor) ||
        !EC_GROUP_set_generator(grp, P, q, cofactor)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto end;
    }
    EC_GROUP_set_curve_name(grp, paramset->nid);
    result = OSSL_OK; /* success */

 end:
    EC_POINT_free(P);
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);

    if (result == OSSL_ERR) {
        EC_GROUP_free(grp);
        return NULL;
    }
    return grp;
}

static inline int bignum_write(const BIGNUM *bn, unsigned char *buf, int len)
{
    int bytes = BN_num_bytes(bn);
    if (bytes > len)
        return 0;

    memset(buf, 0, len);
    BN_bn2bin(bn, buf + len - bytes);
    return 1;
}

/*
 * Computes gost_ec signature
 */
int gost_ec_sign(const GOST_KEY *key,
                 const unsigned char *tbs, size_t tbslen,
                 unsigned char *sig, size_t *siglen, size_t sigsize)
{
    const EC_GROUP *group;
    const BIGNUM *priv_key;
    BN_CTX *ctx;
    BIGNUM *md, *order, *e, *r, *s, *x, *tmp, *tmp2, *k;
    EC_POINT *point = NULL;
    int half, ret = OSSL_ERR;

    if (siglen == NULL || tbs == NULL || key == NULL) {
        GOST_error(ERR_R_PASSED_NULL_PARAMETER);
        return OSSL_ERR;
    }
    group = key->group;
    priv_key = key->pkey;
    if (group == NULL || priv_key == NULL) {
        GOST_error(GOST_R_KEY_IS_NOT_INITIALIZED);
        return OSSL_ERR;
    }

    half = GOST_KEY_signature_size(key);
    if (half <= 0) {
        *siglen = 0;
        GOST_error(GOST_R_KEY_IS_NOT_INITIALIZED);
        return OSSL_ERR;
    }

    /* required signature length */
    *siglen = (size_t)half;
    if (sig == NULL)
        return OSSL_OK;
    if (sigsize < (size_t)half) {
        GOST_error(GOST_R_OUTPUT_BUFFER_TOO_SMALL);
        return OSSL_ERR;
    }
    /* half of signature size is size of each signature part */
    half >>= 1;
    if (tbslen != (size_t)half) {
        GOST_error(ERR_R_INTERNAL_ERROR); /* GOST_R_INVALID_DIGEST_LENGTH */
        return OSSL_ERR;
    }

    if ((ctx = BN_CTX_secure_new()) == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        return OSSL_ERR;
    }

    BN_CTX_start(ctx);
    md = BN_lebin2bn(tbs, tbslen, NULL);
    if (md == NULL)
        goto err;

    order = BN_CTX_get(ctx);
    if (!order || !EC_GROUP_get_order(group, order, ctx)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto err;
    }
    e = BN_CTX_get(ctx);
    if (!e || !BN_mod(e, md, order, ctx)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto err;
    }
#ifdef DEBUG_SIGN
    fprintf(stderr, "digest as bignum=");
    BN_print_fp(stderr, md);
    fprintf(stderr, "\ndigest mod q=");
    BN_print_fp(stderr, e);
    fprintf(stderr, "\n");
#endif
    if (BN_is_zero(e) && !BN_one(e)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto err;
    }

    k = BN_CTX_get(ctx);
    x = BN_CTX_get(ctx);
    r = BN_CTX_get(ctx);
    s = BN_CTX_get(ctx);
    tmp = BN_CTX_get(ctx);
    tmp2 = BN_CTX_get(ctx);    
    if (k == NULL || x == NULL || r == NULL
        || s == NULL || tmp == NULL || tmp2 == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto err;
    }

    point = EC_POINT_new(group);
    if (point == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto err;
    }

    do {
        do {
            if (!BN_priv_rand_range(k, order)) {
                GOST_error(GOST_R_RNG_ERROR);
                goto err;
            }
            if (!gost_ec_point_mul(group, point, k, NULL, NULL, ctx)) {
                GOST_error(ERR_R_EC_LIB);
                goto err;
            }
            if (!EC_POINT_get_affine_coordinates(group, point, x, NULL, ctx)) {
                GOST_error(ERR_R_EC_LIB);
                goto err;
            }

            if (!BN_nnmod(r, x, order, ctx)) {
                GOST_error(ERR_R_INTERNAL_ERROR);
                goto err;
            }
        } while (BN_is_zero(r));

        /* s =  (r*priv_key+k*e) mod order */
        if (!BN_mod_mul(tmp, priv_key, r, order, ctx)
            || !BN_mod_mul(tmp2, k, e, order, ctx)
            || !BN_mod_add(s, tmp, tmp2, order, ctx)) {
            GOST_error(ERR_R_INTERNAL_ERROR);
            goto err;
        }
    } while (BN_is_zero(s));

    if (!bignum_write(s, sig, half)
        || !bignum_write(r, sig + half, half)) {
         
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto err;
    }

    ret = OSSL_OK; /* success */
err:
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    BN_free(md);
    EC_POINT_free(point);

    return ret;
}

/*
 * Verifies gost ec signature
 *
 */
int gost_ec_verify(const GOST_KEY *key,
                   const unsigned char *sig, size_t siglen,
                   const unsigned char *tbs, size_t tbslen)
{
    const EC_GROUP *group;
    const EC_POINT *pub_key;
    BN_CTX *ctx;
    BIGNUM *md, *order, *s, *r, *e, *v, *X, *tmp, *z1, *z2;
    EC_POINT *point = NULL;
    int half, ret = OSSL_ERR;

    if (key == NULL || tbs == NULL || sig == NULL) {
        GOST_error(ERR_R_PASSED_NULL_PARAMETER);
        return OSSL_ERR;
    }

    group = key->group;
    pub_key = key->pubkey;
    half = GOST_KEY_signature_size(key);
    if (group == NULL || pub_key == NULL || half <= 0) {
        GOST_error(GOST_R_KEY_IS_NOT_INITIALIZED);
        return OSSL_ERR;
    }
    if (siglen != (size_t)half) {
        GOST_error(ERR_R_INTERNAL_ERROR); /* GOST_R_INVALID_SIGNATURE_LENGTH */
        return OSSL_ERR;
    }

    /*
     * Every way a public key gets into a GOST_KEY checks this already
     * (pubkey_in_subgroup); a key that came another way is checked here.
     */
    if (!key->pubkey_in_subgroup
        && gost_ec_point_in_subgroup(group, pub_key, NULL) != OSSL_OK) {
        GOST_error(GOST_R_PUBLIC_KEY_NOT_IN_SUBGROUP);
        return OSSL_ERR;
    }

    half >>= 1;
    if (tbslen != (size_t)half) {
        GOST_error(ERR_R_INTERNAL_ERROR); /* GOST_R_INVALID_DIGEST_LENGTH */
        return OSSL_ERR;
    }

    if ((ctx = BN_CTX_new()) == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        return OSSL_ERR;
    }

    BN_CTX_start(ctx);
    md = BN_lebin2bn(tbs, tbslen, NULL);
    if (md == NULL)
        goto err;

    order = BN_CTX_get(ctx);
    if (!order || !EC_GROUP_get_order(group, order, ctx)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto err;
    }

    if ((s = BN_CTX_get(ctx)) == NULL
        || BN_bin2bn(sig, half, s) == NULL
        || BN_is_zero(s) || BN_is_negative(s) || BN_ucmp(s, order) >= 0) {
        GOST_error(GOST_R_SIGNATURE_PARTS_GREATER_THAN_Q);
        goto err;
    }

    if ((r = BN_CTX_get(ctx)) == NULL
        || BN_bin2bn(sig + half, half, r) == NULL
        || BN_is_zero(r) || BN_is_negative(r) || BN_ucmp(r, order) >= 0) {
        GOST_error(GOST_R_SIGNATURE_PARTS_GREATER_THAN_Q);
        goto err;
    }

    e = BN_CTX_get(ctx);
    if (e == NULL ||!BN_mod(e, md, order, ctx)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto err;
    }

#ifdef DEBUG_SIGN
    fprintf(stderr, "digest as bignum: ");
    BN_print_fp(stderr, md);
    fprintf(stderr, "\ndigest mod q: ");
    BN_print_fp(stderr, e);
#endif

    if (BN_is_zero(e) && !BN_one(e)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto err;
    }

    v = BN_CTX_get(ctx);
    z1 = BN_CTX_get(ctx);
    z2 = BN_CTX_get(ctx);
    tmp = BN_CTX_get(ctx);
    X = BN_CTX_get(ctx);
    if (v == NULL || z1 == NULL || z2 == NULL
        || tmp == NULL || X == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto err;
    }

    if (BN_mod_inverse(v, e, order, ctx) == NULL
        || !BN_mod_mul(z1, s, v, order, ctx)
        || !BN_sub(tmp, order, r)
        || !BN_mod_mul(z2, tmp, v, order, ctx)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto err;
    }
#ifdef DEBUG_SIGN
    fprintf(stderr, "\nInverted digest value: ");
    BN_print_fp(stderr, v);
    fprintf(stderr, "\nz1: ");
    BN_print_fp(stderr, z1);
    fprintf(stderr, "\nz2: ");
    BN_print_fp(stderr, z2);
#endif
    point = EC_POINT_new(group);
    if (point == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto err;
    }
    if (!gost_ec_point_mul(group, point, z1, pub_key, z2, ctx)
        || !EC_POINT_get_affine_coordinates(group, point, X, NULL, ctx)) {
        GOST_error(ERR_R_EC_LIB);
        goto err;
    }
    if (!BN_mod(tmp, X, order, ctx)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto err;
    }
#ifdef DEBUG_SIGN
    fprintf(stderr, "\nX=");
    BN_print_fp(stderr, X);
    fprintf(stderr, "\nX mod q=");
    BN_print_fp(stderr, tmp);
    fprintf(stderr, "\n");
#endif
    if (BN_cmp(tmp, r) != 0) {
        GOST_error(GOST_R_SIGNATURE_MISMATCH);
    } else {
        ret = OSSL_OK; /* success */
    }
err:
    EC_POINT_free(point);
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    BN_free(md);
    return ret;
}

/*
 * Computes GOST R 34.10-2001 public key
 * or GOST R 34.10-2012 public key
 *
 */
int gost_ec_compute_public(GOST_KEY *key)
{
    EC_POINT *pub_key = NULL;
    BN_CTX *ctx = NULL;
    int ok = OSSL_ERR;

    if (key == NULL || key->group == NULL || key->pkey == NULL) {
        GOST_error(GOST_R_KEY_IS_NOT_INITIALIZED);
        return OSSL_ERR;
    }

    ctx = BN_CTX_secure_new();
    if (!ctx) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        return OSSL_ERR;
    }

    BN_CTX_start(ctx);
    pub_key = EC_POINT_new(key->group);
    if (!pub_key) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto err;
    }

    if (!gost_ec_point_mul(key->group, pub_key, key->pkey, NULL, NULL, ctx)) {
        GOST_error(ERR_R_EC_LIB);
        goto err;
    }
    if (!GOST_KEY_set_public_key(key, pub_key)) {
        GOST_error(ERR_R_EC_LIB);
        goto err;
    }
    key->pubkey_in_subgroup = 1; /* d*P */
    ok = OSSL_OK;
 err:
    if (pub_key)
        EC_POINT_free(pub_key);
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    return ok;
}

/*
 * Is point, a point of the curve, in the subgroup of order q generated by
 * the base point P (q*point == O)? A GOST R 34.10 public key Q = d*P always
 * is. On the parameter sets with cofactor h > 1 (tc26-256-paramSetA,
 * tc26-512-paramSetC, h = 4) the curve also has points of order 2 and 4
 * and their sums with subgroup points, for which there is no private key;
 * a signature is easily forged under such a "public key"
 * (GHSA-c92j-m65q-j326 of gost-engine). With h = 1 every point of the
 * curve is in the subgroup and there is nothing to compute.
 *
 * EC_POINT_mul(), not gost_ec_point_mul(): the ECCKiila m*Q backend also
 * multiplies by the cofactor (for VKO), which takes every point of the
 * curve into the subgroup, so the check would pass for any point.
 */
int gost_ec_point_in_subgroup(const EC_GROUP *group, const EC_POINT *point,
                              BN_CTX *ctx)
{
    const BIGNUM *order, *cofactor;
    EC_POINT *t;
    int ret = OSSL_ERR;

    if (group == NULL || point == NULL
        || EC_POINT_is_at_infinity(group, point))
        return OSSL_ERR;

    cofactor = EC_GROUP_get0_cofactor(group);
    if (cofactor != NULL && BN_is_one(cofactor))
        return OSSL_OK;

    order = EC_GROUP_get0_order(group);
    if (order == NULL || BN_is_zero(order))
        return OSSL_ERR;

    if ((t = EC_POINT_new(group)) == NULL)
        return OSSL_ERR;
    if (EC_POINT_mul(group, t, NULL, point, order, ctx)
        && EC_POINT_is_at_infinity(group, t))
        ret = OSSL_OK;
    EC_POINT_free(t);
    return ret;
}

int gost_ec_point_mul(const EC_GROUP *group, EC_POINT *r, const BIGNUM *n,
                      const EC_POINT *q, const BIGNUM *m, BN_CTX *ctx)
{
    if (group == NULL || r == NULL || ctx == NULL)
        return 0;

    if (m != NULL && n != NULL) {
        /* verification */
        if (q == NULL)
            return 0;
        switch(EC_GROUP_get_curve_name(group)) {
            case NID_id_GostR3410_2001_CryptoPro_A_ParamSet:
            case NID_id_GostR3410_2001_CryptoPro_XchA_ParamSet:
            case NID_id_tc26_gost_3410_2012_256_paramSetB:
                return point_mul_two_id_GostR3410_2001_CryptoPro_A_ParamSet(group, r, n, q, m, ctx);
            case NID_id_GostR3410_2001_CryptoPro_B_ParamSet:
            case NID_id_tc26_gost_3410_2012_256_paramSetC:
                return point_mul_two_id_GostR3410_2001_CryptoPro_B_ParamSet(group, r, n, q, m, ctx);
            case NID_id_GostR3410_2001_CryptoPro_C_ParamSet:
            case NID_id_GostR3410_2001_CryptoPro_XchB_ParamSet:
            case NID_id_tc26_gost_3410_2012_256_paramSetD:
                return point_mul_two_id_GostR3410_2001_CryptoPro_C_ParamSet(group, r, n, q, m, ctx);
            case NID_id_GostR3410_2001_TestParamSet:
                return point_mul_two_id_GostR3410_2001_TestParamSet(group, r, n, q, m, ctx);
            case NID_id_tc26_gost_3410_2012_256_paramSetA:
                return point_mul_two_id_tc26_gost_3410_2012_256_paramSetA(group, r, n, q, m, ctx);
            case NID_id_tc26_gost_3410_2012_512_paramSetA:
                return point_mul_two_id_tc26_gost_3410_2012_512_paramSetA(group, r, n, q, m, ctx);
            case NID_id_tc26_gost_3410_2012_512_paramSetB:
                return point_mul_two_id_tc26_gost_3410_2012_512_paramSetB(group, r, n, q, m, ctx);
            case NID_id_tc26_gost_3410_2012_512_paramSetC:
                return point_mul_two_id_tc26_gost_3410_2012_512_paramSetC(group, r, n, q, m, ctx);
            default:
                return EC_POINT_mul(group, r, n, q, m, ctx);
        }
    } else if (n != NULL) {
        /* mul g */
        switch(EC_GROUP_get_curve_name(group)) {
            case NID_id_GostR3410_2001_CryptoPro_A_ParamSet:
            case NID_id_GostR3410_2001_CryptoPro_XchA_ParamSet:
            case NID_id_tc26_gost_3410_2012_256_paramSetB:
                return point_mul_g_id_GostR3410_2001_CryptoPro_A_ParamSet(group, r, n, ctx);
            case NID_id_GostR3410_2001_CryptoPro_B_ParamSet:
            case NID_id_tc26_gost_3410_2012_256_paramSetC:
                return point_mul_g_id_GostR3410_2001_CryptoPro_B_ParamSet(group, r, n, ctx);
            case NID_id_GostR3410_2001_CryptoPro_C_ParamSet:
            case NID_id_GostR3410_2001_CryptoPro_XchB_ParamSet:
            case NID_id_tc26_gost_3410_2012_256_paramSetD:
                return point_mul_g_id_GostR3410_2001_CryptoPro_C_ParamSet(group, r, n, ctx);
            case NID_id_GostR3410_2001_TestParamSet:
                return point_mul_g_id_GostR3410_2001_TestParamSet(group, r, n, ctx);
            case NID_id_tc26_gost_3410_2012_256_paramSetA:
                return point_mul_g_id_tc26_gost_3410_2012_256_paramSetA(group, r, n, ctx);
            case NID_id_tc26_gost_3410_2012_512_paramSetA:
                return point_mul_g_id_tc26_gost_3410_2012_512_paramSetA(group, r, n, ctx);
            case NID_id_tc26_gost_3410_2012_512_paramSetB:
                return point_mul_g_id_tc26_gost_3410_2012_512_paramSetB(group, r, n, ctx);
            case NID_id_tc26_gost_3410_2012_512_paramSetC:
                return point_mul_g_id_tc26_gost_3410_2012_512_paramSetC(group, r, n, ctx);
            default:
                return EC_POINT_mul(group, r, n, q, m, ctx);
        }
    } else if (m != NULL) {
        if (q == NULL)
            return 0;
        /* mul */
        switch(EC_GROUP_get_curve_name(group)) {
            case NID_id_GostR3410_2001_CryptoPro_A_ParamSet:
            case NID_id_GostR3410_2001_CryptoPro_XchA_ParamSet:
            case NID_id_tc26_gost_3410_2012_256_paramSetB:
                return point_mul_id_GostR3410_2001_CryptoPro_A_ParamSet(group, r, q, m, ctx);
            case NID_id_GostR3410_2001_CryptoPro_B_ParamSet:
            case NID_id_tc26_gost_3410_2012_256_paramSetC:
                return point_mul_id_GostR3410_2001_CryptoPro_B_ParamSet(group, r, q, m, ctx);
            case NID_id_GostR3410_2001_CryptoPro_C_ParamSet:
            case NID_id_GostR3410_2001_CryptoPro_XchB_ParamSet:
            case NID_id_tc26_gost_3410_2012_256_paramSetD:
                return point_mul_id_GostR3410_2001_CryptoPro_C_ParamSet(group, r, q, m, ctx);
            case NID_id_GostR3410_2001_TestParamSet:
                return point_mul_id_GostR3410_2001_TestParamSet(group, r, q, m, ctx);
            case NID_id_tc26_gost_3410_2012_256_paramSetA:
                return point_mul_id_tc26_gost_3410_2012_256_paramSetA(group, r, q, m, ctx);
            case NID_id_tc26_gost_3410_2012_512_paramSetA:
                return point_mul_id_tc26_gost_3410_2012_512_paramSetA(group, r, q, m, ctx);
            case NID_id_tc26_gost_3410_2012_512_paramSetB:
                return point_mul_id_tc26_gost_3410_2012_512_paramSetB(group, r, q, m, ctx);
            case NID_id_tc26_gost_3410_2012_512_paramSetC:
                return point_mul_id_tc26_gost_3410_2012_512_paramSetC(group, r, q, m, ctx);
            default:
                return EC_POINT_mul(group, r, n, q, m, ctx);
        }
    }
    return 0;
}

/*
 *
 * Generates GOST R 34.10-2001
 * or GOST R 34.10-2012 keypair
 *
 */
int gost_ec_keygen(GOST_KEY *key)
{
    BIGNUM *order = NULL, *d = NULL;
    int ok = OSSL_ERR;

    if (key == NULL || key->group == NULL) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        return OSSL_ERR;
    }

    order = BN_new();
    d = BN_secure_new();
    if (!order || !d) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto end;
    }

    if (!EC_GROUP_get_order(key->group, order, NULL)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto end;
    }

    do {
        if (!BN_priv_rand_range(d, order)) {
            GOST_error(GOST_R_RNG_ERROR);
            goto end;
        }
    } while (BN_is_zero(d));

    if (!GOST_KEY_set_private_key(key, d, KEY_COMPUTE_PUBLIC)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto end;
    }

    ok = OSSL_OK;
 end:
    if (d)
        BN_free(d);
    if (order)
        BN_free(order);

    return ok;
}

/*
 * Copyright (c) 2005-2013 Cryptocom LTD
 * Copyright (c) 2018,2020 Dmitry Belyavskiy <beldmit@gmail.com>
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on gost_ec_keyx.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * VKO 34.10-2001 key exchange and GOST R 34.10-2001
 * based PKCS7/SMIME support.
 */

#include <openssl/buffer.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/rand.h>
#include <assert.h>
#include <string.h>
#include <gost/errors.h>
#include <gost/kdf.h>
#include "ec_local.h"

static void *internal_compute_ecdh(const EC_POINT *pub,
                                   const GOST_KEY *priv,
                                   const unsigned char *ukm,
                                   size_t ukm_size,
                                   size_t *outlen)
{
    const EC_GROUP *grp = priv ? priv->group : NULL;
    unsigned char *out = NULL;
    BIGNUM *X = NULL, *Y = NULL;
    EC_POINT *point = NULL;
    BN_CTX *ctx = NULL;
    int halflen;

    if (grp == NULL || priv->pkey == NULL) {
        GOST_error(GOST_R_KEY_PARAMETERS_MISSING);
        return NULL;
    }
    if (pub == NULL || ukm == NULL) {
        GOST_error(GOST_R_UKM_NOT_SET);
        return NULL;
    }

    if ((ctx = BN_CTX_secure_new()) == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        return NULL;
    }

    BN_CTX_start(ctx);
    X = BN_CTX_get(ctx);
    Y = BN_CTX_get(ctx);
    point = EC_POINT_new(grp);
    if (X == NULL || Y == NULL || point == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto err;
    }

    if (BN_lebin2bn(ukm, ukm_size, X) == NULL) {
        GOST_error(GOST_R_UKM_NOT_SET);
        goto err;
    }

    if (!BN_mod_mul(X, X, priv->pkey, EC_GROUP_get0_order(grp), ctx))
        goto err;

    if (!gost_ec_point_mul(grp, point, NULL, pub, X, ctx)) {
        GOST_error(GOST_R_ERROR_POINT_MUL);
        goto err;
    }
    if (!EC_POINT_get_affine_coordinates(grp, point, X, Y, ctx)) {
        GOST_error(ERR_R_EC_LIB);
        goto err;
    }

    halflen = (EC_GROUP_get_degree(grp) + 7) >> 3;
    if ((out = OPENSSL_malloc(2 * halflen)) == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto err;
    }
    
    /*
     * Serialize elliptic curve point same way as we do it when saving key
     */
    if ((BN_bn2lebinpad(X, out, halflen) < 0)
        || (BN_bn2lebinpad(Y, out + halflen, halflen) < 0)) {
        OPENSSL_clear_free(out, 2 * halflen);
        out = NULL;
        goto err;
    }

    /* success */
    *outlen = (size_t)(2 * halflen);

err:
    BN_CTX_end(ctx);
    BN_CTX_free(ctx);
    EC_POINT_free(point);
    return out;
}

int gost_ec_derive_raw(GOST_ECDHE_CTX *ctx, unsigned char *out,
                       size_t outsize, size_t *outlen)
{
    static const unsigned char default_ukm[] = { 1 };
    unsigned char *full;
    size_t fulllen = 0, halflen;

    if (ctx == NULL || outlen == NULL || ctx->key == NULL || ctx->peer == NULL) {
        GOST_error(ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

    if (out == NULL) {
        const EC_GROUP *grp = ctx->key->group;

        if (grp == NULL) {
            GOST_error(GOST_R_KEY_PARAMETERS_MISSING);
            return 0;
        }
        *outlen = (size_t)((EC_GROUP_get_degree(grp) + 7) >> 3);
        return 1;
    }

    full = internal_compute_ecdh(GOST_KEY_get_public(ctx->peer), ctx->key,
                                 default_ukm, sizeof(default_ukm), &fulllen);
    if (full == NULL)
        return 0;

    halflen = fulllen / 2;
    if (outsize < halflen) {
        OPENSSL_clear_free(full, fulllen);
        return 0;
    }

    memcpy(out, full, halflen);
    OPENSSL_clear_free(full, fulllen);
    *outlen = halflen;
    return 1;
}

/* Implementation of CryptoPro VKO 34.10-2001/2012 algorithm */
static int VKO_compute_key(const EC_POINT *pub, const GOST_KEY *priv,
                           const unsigned char *ukm, const size_t ukm_size,
                           const char *mdname,
                           unsigned char *out, size_t len)
{
    unsigned char *secret = NULL;
    size_t secret_len = 0;
    EVP_MD_CTX *mdctx = NULL;
    EVP_MD *md;
    int ret = 0, mdlen;

    if (mdname == NULL) {
        GOST_error(GOST_R_INVALID_DIGEST_TYPE);
        return 0;
    }
    if ((md = EVP_MD_fetch(NULL, mdname, NULL)) == NULL) {
        GOST_error(GOST_R_INVALID_DIGEST_TYPE);
        return 0;
    }

    /* check shared size */
    if ((mdlen = EVP_MD_size(md)) <= 0) {
        GOST_error(GOST_R_INVALID_DIGEST_TYPE);
        goto err;
    }
    if (len < (size_t)mdlen) {
        GOST_error(GOST_R_OUTPUT_BUFFER_TOO_SMALL);
        goto err;
    }

    secret = internal_compute_ecdh(pub, priv, ukm, ukm_size, &secret_len);
    if (secret == NULL) {
        goto err;
    }

    if ((mdctx = EVP_MD_CTX_new()) == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto err;
    }
    
    if (!EVP_DigestInit_ex2(mdctx, md, NULL)
        || !EVP_DigestUpdate(mdctx, secret, secret_len)
        || !EVP_DigestFinal_ex(mdctx, out, NULL)) {
        GOST_error(ERR_R_EVP_LIB);
        goto err;
    }
    ret = mdlen;

 err:
    EVP_MD_CTX_free(mdctx);
    EVP_MD_free(md);
    OPENSSL_clear_free(secret, secret_len);

    return ret;
}

/*
 * KEG Algorithm described in R 1323565.1.020-2018 6.4.5.1.
 * keyout expected to be 64 bytes
 * */
static int gost_keg(const EC_POINT *pub, const GOST_KEY *priv,
                    const unsigned char *ukm, size_t ukm_size,
                    unsigned char *keyout, size_t outlen)
{
    const char *mdname = GOST_KEY_get_digest_name(priv);
    unsigned char real_ukm[16];

    assert(keyout != NULL && outlen >= 64);

    if (pub == NULL || mdname == NULL) {
        GOST_error(ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

    if (ukm == NULL || ukm_size < 16) {
        GOST_error(GOST_R_UKM_NOT_SET);
        return 0;
    }

    /* Adjust UKM */
    memset(real_ukm, 0, sizeof(real_ukm));
    if (memcmp(ukm, real_ukm, sizeof(real_ukm)) == 0) {
        real_ukm[sizeof(real_ukm) - 1] = 1;
    } else {
        memcpy(real_ukm, ukm, sizeof(real_ukm));
        BUF_reverse(real_ukm, NULL, sizeof(real_ukm));
    }

    switch (priv->type) {
    case NID_id_GostR3410_2012_512:
        return VKO_compute_key(pub, priv, real_ukm, sizeof(real_ukm),
                               mdname, keyout, outlen);

    case NID_id_GostR3410_2012_256:
        {
            unsigned char tmpkey[32];
            size_t keylen = 64;

            if (ukm_size < 24) {
                GOST_error(GOST_R_UKM_NOT_SET);
                return 0;
            }

            if (!VKO_compute_key(pub, priv, real_ukm, sizeof(real_ukm),
                                 mdname, tmpkey, sizeof(tmpkey))) {
                return 0;
            }

            if (!gost_kdftree2012_256(tmpkey, sizeof(tmpkey), NULL, 0,
                                      ukm + 16, 8, 1,
                                      keyout, keylen)) {
                keylen = 0;
            }

            OPENSSL_cleanse(tmpkey, sizeof(tmpkey));
            return (int)keylen;
        }
    default:
        return 0;
    }
}

/*
 * EVP_PKEY_METHOD callback derive.
 * Implements VKO R 34.10-2001/2012 algorithms
 */
int pkey_gost_ec_derive(GOST_ECDHE_CTX *ctx,
                        unsigned char *out, size_t outsize,
                        size_t *outlen)
{
    int ret = 0;
    /*
     * Public key of peer in the ctx field peerkey
     * Our private key in the ctx pkey
     * ukm is in the algorithm specific context data
     */
    if (ctx == NULL || outlen == NULL) {
        GOST_error(ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    }

    if (ctx->ukm == NULL) {
        GOST_error(GOST_R_UKM_NOT_SET);
        return 0;
    }

    if (ctx->key == NULL || ctx->peer == NULL) {
        GOST_error(GOST_R_NO_PEER_KEY);
        return 0;
    }

    /*
     * shared_ukm_size = 8 stands for pre-2018 cipher suites
     * It means 32 bytes of key length, 8 byte UKM, 32-bytes hash
     *
     * shared_ukm_size = 32 stands for post-2018 cipher suites
     * It means 64 bytes of shared_key, 16 bytes of UKM and either
     * 64 bytes of hash or 64 bytes of TLSTREE output
     * */

    switch (ctx->ukmlen) {
    case 8:
        if (out == NULL) {
            ret = 32;
        } else {
            int dgst_nid = GOST_KEY_get_digest_nid(ctx->key);
            if (dgst_nid == NID_id_GostR3411_2012_512)
                dgst_nid = NID_id_GostR3411_2012_256;

            ret = VKO_compute_key(GOST_KEY_get_public(ctx->peer), ctx->key,
                                  ctx->ukm, ctx->ukmlen, OBJ_nid2sn(dgst_nid),
                                  out, outsize);
        }
        break;

    case 32:
        if (out == NULL) {
            ret = 64;
        } else {
            ret = gost_keg(GOST_KEY_get_public(ctx->peer), ctx->key,
                           ctx->ukm, ctx->ukmlen, out, outsize);
        }
        break;

    default:
        /* UKM length must be 8 (pre-2018) or 32 (post-2018) bytes */
        GOST_error(GOST_R_UKM_NOT_SET);
        break;
    }

    if (ret <= 0) {
        *outlen = 0;
        return 0;
    }

    *outlen = (size_t)ret;
    return 1;
}

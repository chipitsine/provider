/*
 * Copyright (c) 2006 Cryptocom LTD
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on gost_lcl.h of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * Declarations private to the EC module (source/ec/). What the
 * rest of the provider uses is in include/gost/ec.h.
 */

#ifndef GOST_EC_LOCAL_H
# define GOST_EC_LOCAL_H

# include <openssl/bn.h>
# include <openssl/ec.h>
# include <gost/ec.h>

/* ========================= params.c ======================= */

/* Curve parameters as hex strings */
typedef struct r3410_ec_st {
    int nid;
    char *a;
    char *b;
    char *p;
    char *q;
    char *x;
    char *y;
    char *cofactor;
} R3410_ec_params;

typedef struct group_node_st GROUP_NODE;

struct group_node_st {
    EC_GROUP *group;
    GROUP_NODE *next;
};

struct gost_groups_st {
    int count;
    GROUP_NODE *groups;
};

/* ========================= keygen.c ======================= */

struct gost_gen_ctx_st {
    int type;
    int paramset_nid; /* group id */
    int flags;
    PROVIDER_CTX *provctx;
};

/* ============================ ecckiila ========================= */
/*
 * Entry points of the ECCKiila point multiplication backends (see
 * ecckiila/README.md). The only caller is gost_ec_point_mul(), which
 * picks the backend by curve. For each curve <a>:
 *   point_mul_g_<a>    r = n*G          (constant time)
 *   point_mul_<a>      r = m*q          (constant time, clears the
 *                                         cofactor for h = 4 curves)
 *   point_mul_two_<a>  r = n*G + m*q    (variable time, verify only)
 */
# define CURVEDEF(a) \
int point_mul_##a(const EC_GROUP *group, EC_POINT *r, const EC_POINT *q, \
                  const BIGNUM *m, BN_CTX *ctx); \
int point_mul_g_##a(const EC_GROUP *group, EC_POINT *r, const BIGNUM *n, \
                    BN_CTX *ctx); \
int point_mul_two_##a(const EC_GROUP *group, EC_POINT *r, const BIGNUM *n, \
                      const EC_POINT *q, const BIGNUM *m, BN_CTX *ctx);

CURVEDEF(id_GostR3410_2001_CryptoPro_A_ParamSet)
CURVEDEF(id_GostR3410_2001_CryptoPro_B_ParamSet)
CURVEDEF(id_GostR3410_2001_CryptoPro_C_ParamSet)
CURVEDEF(id_GostR3410_2001_TestParamSet)
CURVEDEF(id_tc26_gost_3410_2012_256_paramSetA)
CURVEDEF(id_tc26_gost_3410_2012_512_paramSetA)
CURVEDEF(id_tc26_gost_3410_2012_512_paramSetB)
CURVEDEF(id_tc26_gost_3410_2012_512_paramSetC)

# undef CURVEDEF

/* ========================= params.c ==================== */

int gost_paramset_str_to_nid(int key_type, const char *value);
int gost_paramset_check(int nid, int key_type);

/* ========================= sign.c ====================== */

EC_GROUP *ec_group_create(const R3410_ec_params *paramset);
int gost_ec_compute_public(GOST_KEY *key);
/*
 * r = n*G + m*q with the ECCKiila backend of the curve when there is
 * one (point_mul_*() above), EC_POINT_mul() otherwise
 */
int gost_ec_point_mul(const EC_GROUP *group, EC_POINT *r, const BIGNUM *n,
                      const EC_POINT *q, const BIGNUM *m, BN_CTX *ctx);
/* q*point == O: point (on the curve) is in the subgroup of order q */
int gost_ec_point_in_subgroup(const EC_GROUP *group, const EC_POINT *point,
                              BN_CTX *ctx);

#endif /* GOST_EC_LOCAL_H */

/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * GOST R 34.10-2001/2012 elliptic curve module (source/ec/):
 * what the rest of the provider uses -- keys, key generation,
 * signature, key agreement, curve parameter sets.
 * NOT part of the public API and not installed. Requires OpenSSL.
 * Declarations private to source/ec/ are in source/ec/ec_local.h.
 *
 * Each section names the source file that defines what it
 * declares.
 */

#ifndef GOST_EC_H
#define GOST_EC_H

#include <stddef.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <gost/provider.h>

typedef struct gost_groups_st GOST_GROUPS;
typedef struct gost_key_st GOST_KEY;
typedef struct gost_gen_ctx_st GOST_GEN_CTX;
typedef struct gost_ecdhe_ctx_st GOST_ECDHE_CTX;

/**********************************************************************
 *    source/ec/params.c: curve parameter sets                        *
 **********************************************************************/

/* Cache of the EC_GROUPs of all supported curves (opaque) */
GOST_GROUPS *GOST_GROUPS_init(void);
void GOST_GROUPS_cleanup(GOST_GROUPS *ctx);
const EC_GROUP *GOST_GROUPS_find(const GOST_GROUPS *ctx, int nid);

/**********************************************************************
 *    source/ec/key.c: keys                                           *
 **********************************************************************/

/* GOST_KEY additional flags */
#define KEY_COMPUTE_PUBLIC 1
#define KEY_CHECK_PARAMSET 2
#define KEY_CHECK_PUBLIC 4
#define KEY_CHECK_PRIVATE 8
#define KEY_CHECK_PAIR (KEY_CHECK_PUBLIC | KEY_CHECK_PRIVATE)
#define KEY_CHECK_ALL (KEY_CHECK_PAIR | KEY_CHECK_PARAMSET)

struct gost_key_st {
    int type;
    EC_GROUP *group; /* group parameters */
    /*
     * The public key point and whether it is known to lie in the subgroup
     * of order q. It is known when the point is computed from the private
     * key or checked on import (gost_set_raw_pub_key()), so
     * gost_ec_verify() checks only points that came another way.
     */
    struct {
        EC_POINT *point; /* public key value */
        int in_subgroup; /* 1: known to be in the subgroup, 0: not known */
    } pub; /* public key */
    BIGNUM *pkey; /* private key */
    /*
     * provider context (needed for fetching parameters and random data
     * for key generation)
     */
    PROVIDER_CTX *provctx;
};

int is_gost_pkey_nid(int pkey_nid);
GOST_KEY *GOST_KEY_new(void *provctx, int type);
void GOST_KEY_free(GOST_KEY *key);
GOST_KEY *GOST_KEY_load(const void *reference, size_t size);
GOST_KEY *GOST_KEY_dup(const GOST_KEY *key);
GOST_KEY *GOST_KEY_dupex(const GOST_KEY *key, int selection);
const EC_POINT *GOST_KEY_get_public(const GOST_KEY *key);
const BIGNUM *GOST_KEY_get_private(const GOST_KEY *key);
const EC_GROUP *GOST_KEY_get_group(const GOST_KEY *key);
int GOST_KEY_set_group(GOST_KEY *key, int paramset);
int GOST_KEY_set_public_key(GOST_KEY *key, const EC_POINT *point);
int GOST_KEY_set_private_key(GOST_KEY *key, const BIGNUM *priv_key,
    int flags);
int GOST_KEY_get_bits(const GOST_KEY *key);
int GOST_KEY_get_digest_nid(const GOST_KEY *key);
const char *GOST_KEY_get_digest_name(const GOST_KEY *key);
int GOST_KEY_keyexch_size(const GOST_KEY *key);
int GOST_KEY_signature_size(const GOST_KEY *key);
int GOST_KEY_match(const GOST_KEY *a, const GOST_KEY *b, int selection);
int GOST_KEY_validate(const GOST_KEY *key, int selection, int checktype);
GOST_KEY *GOST_KEY_from_pubkey(PROVIDER_CTX *provctx, const EVP_PKEY *pkey);
GOST_KEY *GOST_KEY_new_ephemeral(PROVIDER_CTX *provctx, int type,
    const EC_GROUP *group);

/*
 * Raw key representation: private key and public point (X || Y) as
 * little-endian octet strings of the field size
 */
int gost_set_raw_pub_key(GOST_KEY *key, const unsigned char *buf,
    size_t buflen);
int gost_get_raw_pub_key(const GOST_KEY *key, unsigned char **out,
    size_t *outlen);
int gost_get_raw_priv_key(const GOST_KEY *key, unsigned char **out,
    int *outlen);

/**********************************************************************
 *    source/ec/keygen.c: key generation                              *
 **********************************************************************/

/* Key generation context (opaque) */
GOST_GEN_CTX *GOST_GEN_CTX_new(void *provctx, int type, int selection);
void GOST_GEN_CTX_free(GOST_GEN_CTX *ctx);
int GOST_GEN_CTX_get_paramset(const GOST_GEN_CTX *ctx);
int GOST_GEN_CTX_set_paramset_str(GOST_GEN_CTX *ctx, const char *paramset);
int GOST_GEN_CTX_set_template(GOST_GEN_CTX *ctx, const GOST_KEY *tmpl);
GOST_KEY *GOST_GEN_CTX_generate(GOST_GEN_CTX *ctx);

/**********************************************************************
 *    source/ec/derive.c: key agreement, VKO / KEG                    *
 **********************************************************************/

/* key exchange context */
struct gost_ecdhe_ctx_st {
    GOST_KEY *key;
    GOST_KEY *peer;
    PROVIDER_CTX *provctx;

    /* User key material */
    unsigned char *ukm;
    size_t ukmlen;

    /*
     * CMS KeyAgreeRecipientInfo key wrap chosen by the content cipher:
     * NID_magma_kexp15/NID_kuznyechik_kexp15, or NID_undef for the
     * CryptoPro Key Wrap (exchange/keyexch.c)
     */
    int kari_kexp15_nid;
};

int pkey_gost_ec_derive(GOST_ECDHE_CTX *ctx,
    unsigned char *out, size_t outsize,
    size_t *outlen);
/*
 * Raw (EC)DHE, no UKM required -- for TLS 1.3 GOST groups, see
 * derive.c for why this is not just pkey_gost_ec_derive() with
 * a default UKM plugged in.
 */
int gost_ec_derive_raw(GOST_ECDHE_CTX *ctx,
    unsigned char *out, size_t outsize,
    size_t *outlen);

/**********************************************************************
 *    source/ec/sign.c: key generation and signature                  *
 **********************************************************************/

int gost_ec_keygen(GOST_KEY *key);
int gost_ec_sign(const GOST_KEY *key,
    const unsigned char *tbs, size_t tbslen,
    unsigned char *sig, size_t *siglen, size_t sigsize);
int gost_ec_verify(const GOST_KEY *key,
    const unsigned char *sig, size_t siglen,
    const unsigned char *tbs, size_t tbslen);

#endif /* GOST_EC_H */

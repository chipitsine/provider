/*
 * Copyright (c) 2019 Dmitry Belyavskiy <beldmit@gmail.com>
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on gost_tls12_additional_kexpimp.c (formerly gost_keyexpimp.c)
 * of gost-engine (https://github.com/gost-engine/engine).
 */

#include <string.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <gost/errors.h>
#include <gost/keyexpimp.h>
#include <gost/crypto.h>

/*
 * GOST key transport schemes, see <gost/keyexpimp.h>. Used by
 * gost_kexp15()/gost_kimp15() below and by the ASYM_CIPHER/KEM
 * implementations (asymciphers/a_cipher.c, kem/kem.c).
 */
static const GOST_keyexp_scheme gost_keyexp_legacy = {
    NID_id_Gost28147_89, /* cipher nid */
    NID_undef,           /* mac nid */
    GOST_LEGACY_MAC_LEN, /* mac len */
    0,                   /* nonce len */
    GOST_LEGACY_UKM_LEN  /* ukm len */
};

static const GOST_keyexp_scheme gost_keyexp_magma_ctr = {
    NID_magma_ctr,             /* cipher nid */
    NID_magma_mac,             /* mac nid */
    8,                         /* mac len */
    4,                         /* nonce len */
    GOST_ASYM_UKM_CAP          /* ukm len */
};

static const GOST_keyexp_scheme gost_keyexp_grasshopper_ctr = {
    NID_grasshopper_ctr,       /* cipher nid */
    NID_grasshopper_mac,       /* mac nid */
    GOST_KEXP15_MAX_MAC_LEN,   /* mac len */
    GOST_KEXP15_NONCE_TAIL_LEN,/* nonce len */
    GOST_ASYM_UKM_CAP          /* ukm len */
};

const GOST_keyexp_scheme *gost_keyexp_scheme(int cipher_nid)
{
    switch (cipher_nid) {
    case NID_id_Gost28147_89:
        return &gost_keyexp_legacy;
    case NID_magma_ctr:
        return &gost_keyexp_magma_ctr;
    case NID_grasshopper_ctr:
        return &gost_keyexp_grasshopper_ctr;
    default:
        return NULL;
    }
}

static int calculate_mac(int nid, const unsigned char *mac_key,
                         const unsigned char *iv, size_t ivlen,
                         const unsigned char *shared, size_t shared_len,
                         unsigned char *out, size_t outlen) {
    OSSL_PARAM params[] = {
        OSSL_PARAM_size_t(OSSL_MAC_PARAM_SIZE, &outlen),
        OSSL_PARAM_END
    };
    EVP_MAC *mac = NULL;
    EVP_MAC_CTX* ctx = NULL;
    int ret = 0;

    mac = EVP_MAC_fetch(NULL, OBJ_nid2sn(nid), NULL);
    if (mac == NULL) {
        GOST_error(GOST_R_INVALID_MAC_PARAMS);
        return 0;
    }

    ctx = EVP_MAC_CTX_new(mac);
    if (ctx == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto err;
    }
    
    if (!EVP_MAC_init(ctx, mac_key, GOST_MAC_KEYLEN, params)
        || !EVP_MAC_update(ctx, iv, ivlen)
        || !EVP_MAC_update(ctx, shared, shared_len)
        || !EVP_MAC_final(ctx, out, &outlen, outlen)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto err;
    }

    ret = 1;

err:
    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    return ret;
}

/*
 * Function expects that out is a preallocated buffer of length
 * defined as sum of shared_len and mac length defined by mac_nid
 * */
int gost_kexp15(const unsigned char *shared, size_t shared_len,
                int cipher_nid, const unsigned char *cipher_key,
                int mac_nid, const unsigned char *mac_key,
                const unsigned char *iv, size_t ivlen,
                unsigned char *out, size_t *outlen)
{
    const GOST_keyexp_scheme *alg = gost_keyexp_scheme(cipher_nid);
    unsigned char oiv[16], mac[GOST_KEXP15_MAX_MAC_LEN];
    size_t maclen;

    EVP_CIPHER_CTX *ctx = NULL;
    EVP_CIPHER *cipher = NULL;

    int out_shared = 0;
    int out_mac = 0;
    int out_final = 0;
    int ret = 0;

    if (alg == NULL || alg->mac_nid == NID_undef) {
        GOST_error(GOST_R_INVALID_CIPHER);
        return 0;
    }
    maclen = alg->mac_len;

    if (outlen == NULL || shared_len + maclen > *outlen) {
        GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }

    if (ivlen > sizeof(oiv)) {
        GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }

    /* we expect IV of half length */
    memset(oiv, 0, sizeof(oiv));
    memcpy(oiv, iv, ivlen);

    if (!calculate_mac(mac_nid, mac_key, iv, ivlen,
                       shared, shared_len, mac, maclen))
        return 0;

    cipher = EVP_CIPHER_fetch(NULL, OBJ_nid2sn(cipher_nid), NULL);
    if (cipher == NULL) {
        GOST_error(GOST_R_CIPHER_NOT_FOUND);
        goto err;
    }

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto err;
    }

    /* encode shared and mac */
    if (!EVP_CipherInit_ex2(ctx, cipher, cipher_key, oiv, 1, NULL)
        || !EVP_CipherUpdate(ctx, out, &out_shared, shared, (int)shared_len)
        || !EVP_CipherUpdate(ctx, out + out_shared, &out_mac, mac, (int)maclen)
        || !EVP_CipherFinal_ex(ctx, out + out_shared + out_mac, &out_final)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto err;
    }

    *outlen = (size_t)(out_shared + out_mac + out_final);
    ret = 1;

 err:
    OPENSSL_cleanse(mac, maclen);
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);

    return ret;
}

/*
 * Function expects that shared_key is a preallocated buffer
 * with length defined as expkeylen + mac_len defined by mac_nid
 * Expects a size of 32 bytes for shared_key
 * */
int gost_kimp15(const unsigned char *expkey, size_t expkeylen,
                int cipher_nid, const unsigned char *cipher_key,
                int mac_nid, const unsigned char *mac_key,
                const unsigned char *iv, size_t ivlen,
                unsigned char *shared_key)
{
    const GOST_keyexp_scheme *alg = gost_keyexp_scheme(cipher_nid);
    unsigned char oiv[16], mac[GOST_KEXP15_MAX_MAC_LEN];
    unsigned char aux[GOST_MAC_KEYLEN + 32];
    size_t maclen;

    EVP_CIPHER_CTX *ctx = NULL;
    EVP_CIPHER *cipher = NULL;

    int ret = 0;
    int len;

    if (alg == NULL || alg->mac_nid == NID_undef) {
        GOST_error(GOST_R_INVALID_CIPHER);
        return 0;
    }
    maclen = alg->mac_len;

    if (expkeylen > sizeof(aux)) {
        GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }

    if (ivlen > sizeof(oiv)) {
        GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }

    /* we expect IV of half length */
    memset(oiv, 0, sizeof(oiv));
    memcpy(oiv, iv, ivlen);

    cipher = EVP_CIPHER_fetch(NULL, OBJ_nid2sn(cipher_nid), NULL);
    if (cipher == NULL) {
        GOST_error(GOST_R_CIPHER_NOT_FOUND);
        return 0;
    }

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        goto err;
    }

    if (!EVP_CipherInit_ex2(ctx, cipher, cipher_key, oiv, 0, NULL)
        || !EVP_CipherUpdate(ctx, aux, &len, expkey, (int)expkeylen)
        || !EVP_CipherFinal_ex(ctx, aux + len, &len)) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        goto err;
    }
    
    /*Now we have shared key and mac in aux[] */
    if (!calculate_mac(mac_nid, mac_key, iv, ivlen,
                       aux, GOST_MAC_KEYLEN, mac, maclen))
        goto err;

    /* check mac */
    if (CRYPTO_memcmp(mac, aux + GOST_MAC_KEYLEN, maclen) != 0) {
        GOST_error(GOST_R_BAD_MAC);
        goto err;
    }

    /* copy shared key */
    memcpy(shared_key, aux, GOST_MAC_KEYLEN);
    ret = 1;

 err:
    OPENSSL_cleanse(aux, sizeof(aux));
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return ret;
}

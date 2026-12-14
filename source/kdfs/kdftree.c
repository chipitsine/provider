/*
 * Copyright (c) 2019 Dmitry Belyavskiy <beldmit@gmail.com>
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on gost_tls12_additional_kdftree.c and
 * gost_tls12_additional_tlstree.c (formerly gost_keyexpimp.c)
 * of gost-engine (https://github.com/gost-engine/engine).
 */

/*
 * KDF_TREE_GOSTR3411_2012_256 (R 50.1.113-2016 4.5) and TLSTREE
 * per-record key diversification (R 1323565.1.020-2018 / R 50.1.
 * 113-2016) built on top of it.
 */

#include <stdint.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <gost/errors.h>
#include <gost/kdf.h>
#include "kdf_local.h"

#define GOST_KDF_TREE_BLKSIZE 32

static const char kdf_tree_label[] = "kdf tree";

static inline void put_uint32_be(uint32_t val, unsigned char *out) {
    out[0] = (unsigned char)((val >> 24) & 0xFF);
    out[1] = (unsigned char)((val >> 16) & 0xFF);
    out[2] = (unsigned char)((val >> 8)  & 0xFF);
    out[3] = (unsigned char)(val & 0xFF);
}

int gost_kdftree2012_256(const unsigned char *key, size_t keylen,
                         const unsigned char *label, size_t label_len,
                         const unsigned char *seed, size_t seed_len,
                         const size_t representation,
                         unsigned char *out, size_t outlen)
{
    EVP_MAC_CTX *ctx = NULL;
    EVP_MAC *mac = NULL;
    int ret = 0;

    mac = EVP_MAC_fetch(NULL, OSSL_MAC_NAME_HMAC, NULL);
    if (mac == NULL) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        return 0;
    }

    ctx = EVP_MAC_CTX_new(mac);
    EVP_MAC_free(mac);
    if (ctx == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        return 0;
    }
     
    ret = gost_kdftree2012_256_ctx(ctx, key, keylen, label, label_len,
                                   seed, seed_len, representation,
                                   out, outlen);
    EVP_MAC_CTX_free(ctx);
    return ret;
}

int gost_kdftree2012_256_ctx(EVP_MAC_CTX *ctx,
                             const unsigned char *key, size_t keylen,
                             const unsigned char *label, size_t label_len,
                             const unsigned char *seed, size_t seed_len,
                             const size_t representation,
                             unsigned char *out, size_t outlen)
{
    const OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_MAC_PARAM_DIGEST,
                               SN_id_GostR3411_2012_256, 0),
        OSSL_PARAM_END
    };
    unsigned char repbe[4], lenbe[4];
    unsigned char *rep_ptr, *len_ptr, zero = 0;
    size_t lenbe_len, out_len;
    uint32_t i;

    /* check arguments*/
    if (ctx == NULL || key == NULL || keylen == 0
        || seed == NULL || seed_len == 0
        || representation == 0 || representation > 4
        || out == NULL || outlen == 0 || outlen > (UINT32_MAX >> 3) 
        ||(outlen % GOST_KDF_TREE_BLKSIZE != 0)) {
        GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }

    if (label == NULL || label_len == 0) {
        label = (const unsigned char *)kdf_tree_label;
        label_len = sizeof(kdf_tree_label) - 1;
    }

    /* Length in bits, encoded as big-endian. */
    put_uint32_be(outlen << 3, lenbe);
    if (lenbe[0])
        lenbe_len = 4;
    else if (lenbe[1])
        lenbe_len = 3;
    else if (lenbe[2])
        lenbe_len = 2;
    else
        lenbe_len = 1;

    rep_ptr = repbe + (4 - representation);
    len_ptr = lenbe + (4 - lenbe_len);
    for (i = 1; outlen > 0; i++) {
        put_uint32_be(i, repbe);

        if (!EVP_MAC_init(ctx, key, keylen, params)
            || !EVP_MAC_update(ctx, rep_ptr, representation)
            || !EVP_MAC_update(ctx, label, label_len)
            || !EVP_MAC_update(ctx, &zero, sizeof(zero))
            || !EVP_MAC_update(ctx, seed, seed_len)
            || !EVP_MAC_update(ctx, len_ptr, lenbe_len)
            || !EVP_MAC_final(ctx, out, &out_len, GOST_KDF_TREE_BLKSIZE)
            || out_len != GOST_KDF_TREE_BLKSIZE) {
            GOST_error(ERR_R_INTERNAL_ERROR);
            return 0;
        }

        out += GOST_KDF_TREE_BLKSIZE;
        outlen -= GOST_KDF_TREE_BLKSIZE;
    }

    return 1;
}

static inline int gost_tlstree(const unsigned char *in, size_t inlen,
                               const unsigned char *tlsseq, size_t seqlen,
                               uint64_t seed1, uint64_t seed2, uint64_t seed3,
                               unsigned char *out, size_t outlen)
{
    EVP_MAC_CTX *ctx = NULL;
    EVP_MAC *mac = NULL;
    unsigned char ko1[32], ko2[32];
    uint64_t seq;
    int ret = 1;

    if (in == NULL || inlen != GOST_KDF_TREE_BLKSIZE
        || tlsseq == NULL || seqlen != sizeof(seq)
        || out == NULL || outlen < GOST_KDF_TREE_BLKSIZE) {
        GOST_error(ERR_R_PASSED_INVALID_ARGUMENT);
        return 0;
    }
       
    mac = EVP_MAC_fetch(NULL, OSSL_MAC_NAME_HMAC, NULL);
    if (mac == NULL) {
        GOST_error(ERR_R_INTERNAL_ERROR);
        return 0;
    }
    
    ctx = EVP_MAC_CTX_new(mac);
    EVP_MAC_free(mac);
    if (ctx == NULL) {
        GOST_error(ERR_R_MALLOC_FAILURE);
        return 0;
    }

#ifndef L_ENDIAN
    BUF_reverse((unsigned char *)&seq, tlsseq, sizeof(seq));
#else
    memcpy(&seq, tlsseq, sizeof(seq));
#endif
    seed1 &= seq;
    seed2 &= seq;
    seed3 &= seq;

    if (!gost_kdftree2012_256_ctx(ctx, in, inlen,
                                  (const unsigned char *)"level1", 6,
                                  (unsigned char *)&seed1, sizeof(seed1), 1,
                                  ko1, sizeof(ko1)) ||
		!gost_kdftree2012_256_ctx(ctx, ko1, sizeof(ko1), 
                                  (const unsigned char *)"level2", 6,
                                  (unsigned char *)&seed2, sizeof(seed2), 1,
                                  ko2, sizeof(ko2)) ||
        !gost_kdftree2012_256_ctx(ctx, ko2, sizeof(ko2),
                                  (const unsigned char *)"level3", 6,
                                  (unsigned char *)&seed3, sizeof(seed3), 1,
                                  out, outlen)) {
		ret = 0; /* error */
    }

    OPENSSL_cleanse(ko1, sizeof(ko1));
    OPENSSL_cleanse(ko2, sizeof(ko2));
    EVP_MAC_CTX_free(ctx);

    return ret;
}

int gost_tlstree_magma_cbc(const unsigned char *in, size_t inlen,
                           const unsigned char *tlsseq, size_t seqlen,
                           unsigned char *out, size_t outlen)
{
    uint64_t seed1, seed2, seed3;
    seed1 = 0x00000000C0FFFFFF;
    seed2 = 0x000000FEFFFFFFFF;
    seed3 = 0x00F0FFFFFFFFFFFF;

    return gost_tlstree(in, inlen, tlsseq, seqlen, seed1, seed2, seed3, out, outlen);
}

int gost_tlstree_magma_mgm(const unsigned char *in, size_t inlen,
                           const unsigned char *tlsseq, size_t seqlen,
                           int mode, unsigned char *out, size_t outlen)
{
    uint64_t seed1, seed2, seed3;
    switch (mode) {
        case TLSTREE_MODE_S:    // TLS_GOSTR341112_256_WITH_MAGMA_MGM_S
            seed1 = 0x000000fcffffffff;
            seed2 = 0x00e0ffffffffffff;
            seed3 = 0xffffffffffffffff;
            break;
        case TLSTREE_MODE_L: // TLS_GOSTR341112_256_WITH_MAGMA_MGM_L
            seed1 = 0x000000000000e0ff;
            seed2 = 0x000000c0ffffffff;
            seed3 = 0x80ffffffffffffff;
            break;
        default:
            return 0;
        }

    return gost_tlstree(in, inlen, tlsseq, seqlen, seed1, seed2, seed3, out, outlen);
}

int gost_tlstree_grasshopper_cbc(const unsigned char *in, size_t inlen,
                                 const unsigned char *tlsseq, size_t seqlen,
                                 unsigned char *out, size_t outlen)
{
    uint64_t seed1, seed2, seed3;
    seed1 = 0x00000000FFFFFFFF;
    seed2 = 0x0000F8FFFFFFFFFF;
    seed3 = 0xC0FFFFFFFFFFFFFF;

    return gost_tlstree(in, inlen, tlsseq, seqlen, seed1, seed2, seed3, out, outlen);
}

int gost_tlstree_grasshopper_mgm(const unsigned char *in, size_t inlen,
                                 const unsigned char *tlsseq, size_t seqlen,
                                 int mode, unsigned char *out, size_t outlen)
{
    uint64_t seed1, seed2, seed3;
    switch (mode) {
        case TLSTREE_MODE_S:    // TLS_GOSTR341112_256_WITH_GRASSHOPPER_MGM_S
            seed1 = 0x000000e0ffffffff;
            seed2 = 0x0000ffffffffffff;
            seed3 = 0xf8ffffffffffffff;
            break;
        case TLSTREE_MODE_L: // TLS_GOSTR341112_256_WITH_GRASSHOPPER_MGM_L
            seed1 = 0x00000000000000f8;
            seed2 = 0x00000000f0ffffff;
            seed3 = 0x00e0ffffffffffff;
            break;
        default:
            return 0;
    }

    return gost_tlstree(in, inlen, tlsseq, seqlen, seed1, seed2, seed3, out, outlen);
}

/*
 * IV of a TLS 1.2 CTR_OMAC record (R 1323565.1.020-2018 formula 9, the
 * CTR_OMAC record protection of RFC 9189):
 * IV_seqnum = (IV + seqnum) mod 2^(n/2), where
 * IV is the n/2-bit (ivlen-byte) IV from the key block. Byte-wise addition
 * with carry over the low ivlen bytes of the sequence number.
 */
void gost_tlstree_record_iv(const unsigned char *iv, size_t ivlen,
                            const unsigned char *tlsseq, unsigned char *out)
{
    size_t off = 8 - ivlen;
    unsigned int carry = 0;
    size_t j;

    for (j = ivlen; j-- > 0;) {
        unsigned int b = iv[j] + tlsseq[off + j] + carry;

        out[j] = (unsigned char)b;
        carry = b >> 8;
    }
}

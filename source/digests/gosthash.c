/*
 * Copyright (c) 2005-2006 Cryptocom LTD
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on gosthash.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * Implementation of GOST R 34.11-94 hash function,
 * uses gost89.c (declared in <gost/crypto.h>).
 */

#include <stdint.h>
#include <string.h>
#include <gost/hash.h>
#include <gost/crypto.h>
#include <gost/math.h>
#include "hashctx.h"

/* GOST R 34.11-94 hash state (algctx of GOST_HASH_CTX, see hashctx.h) */
typedef struct {
    uint64_t len;               /* message length in bytes */
    gost_ctx cipher_ctx;
    int left;
    unsigned char H[32];
    unsigned char S[32];
    unsigned char remainder[32];
} gost_hash_ctx;

/*
 * Following functions are various bit meshing routines used in GOST R
 * 34.11-94 algorithms
 */
static void swap_bytes(unsigned char *w, unsigned char *k)
{
    int i, j;
    for (i = 0; i < 4; i++)
        for (j = 0; j < 8; j++)
            k[i + 4 * j] = w[8 * i + j];

}

/*
 * Transformation A (was A_A): A(y4||y3||y2||y1) = (y1^y2)||y4||y3||y2,
 * where y1 is w[0..7]. w and k may alias: all of w is read into y[]
 * before k is written.
 */
static void circle_xor8(const unsigned char *w, unsigned char *k)
{
    uint64_t y[4];
    memcpy(y, w, 32);
    y[0] ^= y[1];
    memcpy(k, y + 1, 24);
    memcpy(k + 24, y, 8);
}

#define TRANSFORM_3_MAX_ROUNDS 61

/*
 * Transformation psi (was R_R) applied n times in place, n <= 61.
 * data is 16 16-bit words w0..w15; one round shifts the words down by
 * one and appends w0^w1^w2^w3^w12^w15. Instead of shifting, new words
 * are appended to w[], so after n rounds the result is w[n..n+15].
 * Only XOR is used, so the words' in-memory byte order does not matter.
 */
static void transform_3(unsigned char *data, int n)
{
    uint16_t w[16 + TRANSFORM_3_MAX_ROUNDS];
    int i;
    memcpy(w, data, 32);
    for (i = 0; i < n; i++)
        w[i + 16] = w[i] ^ w[i + 1] ^ w[i + 2] ^ w[i + 3] ^ w[i + 12] ^
            w[i + 15];
    memcpy(data, w + n, 32);
}

/* Adds two 32-byte blocks modulo 2**256. */
static void add_blocks32(unsigned char *left, const unsigned char *right)
{
    int i;
    int carry = 0;
    for (i = 0; i < 32; i++) {
        int sum = (int)left[i] + (int)right[i] + carry;
        left[i] = sum & 0xff;
        carry = sum >> 8;
    }
}

/*
 * result = a ^ b for 32-byte blocks, 8 bytes at a time via xor_block64()
 * (include/gost/math.h); result may alias a or b.
 */
static void xor_blocks32(const unsigned char *a, const unsigned char *b,
                         unsigned char *result)
{
    xor_block64(result,      a,      b);
    xor_block64(result + 8,  a + 8,  b + 8);
    xor_block64(result + 16, a + 16, b + 16);
    xor_block64(result + 24, a + 24, b + 24);
}

/*
 *      Calculate H(i+1) = Hash(Hi,Mi)
 *      Where H and M are 32 bytes long
 */
static int hash_step(const gost_ctx *c, unsigned char *H,
                     const unsigned char *M)
{
    unsigned char U[32], W[32], V[32], S[32], Key[32];
    /* Compute first key */
    xor_blocks32(H, M, W);
    swap_bytes(W, Key);
    /* Encrypt first 8 bytes of H with first key */
    gost_encrypt_block(c, Key, H, S);
    /* Compute second key */
    circle_xor8(H, U);
    circle_xor8(M, V);
    circle_xor8(V, V);
    xor_blocks32(U, V, W);
    swap_bytes(W, Key);
    /* encrypt second 8 bytes of H with second key */
    gost_encrypt_block(c, Key, H + 8, S + 8);
    /* compute third key */
    circle_xor8(U, U);
    U[31] = ~U[31];
    U[29] = ~U[29];
    U[28] = ~U[28];
    U[24] = ~U[24];
    U[23] = ~U[23];
    U[20] = ~U[20];
    U[18] = ~U[18];
    U[17] = ~U[17];
    U[14] = ~U[14];
    U[12] = ~U[12];
    U[10] = ~U[10];
    U[8] = ~U[8];
    U[7] = ~U[7];
    U[5] = ~U[5];
    U[3] = ~U[3];
    U[1] = ~U[1];
    circle_xor8(V, V);
    circle_xor8(V, V);
    xor_blocks32(U, V, W);
    swap_bytes(W, Key);
    /* encrypt third 8 bytes of H with third key */
    gost_encrypt_block(c, Key, H + 16, S + 16);
    /* Compute fourth key */
    circle_xor8(U, U);
    circle_xor8(V, V);
    circle_xor8(V, V);
    xor_blocks32(U, V, W);
    swap_bytes(W, Key);
    /* Encrypt last 8 bytes with fourth key */
    gost_encrypt_block(c, Key, H + 24, S + 24);
    transform_3(S, 12);
    xor_blocks32(S, M, S);
    transform_3(S, 1);
    xor_blocks32(S, H, S);
    transform_3(S, 61);
    memcpy(H, S, 32);
    return 1;
}

/*
 * reset state of hash context to begin hashing new message
 */
static int hash94_reset(void *algctx, size_t md_size)
{
    gost_hash_ctx *ctx = (gost_hash_ctx *)algctx;
    (void)md_size; /* GOST R 34.11-94 has a single, fixed output size */
    memset(&(ctx->H), 0, 32);
    memset(&(ctx->S), 0, 32);
    ctx->len = 0;
    ctx->left = 0;
#ifdef OPENSSL_BUILD
    OPENSSL_cleanse(ctx->remainder, sizeof(ctx->remainder));
    gost_destroy(&ctx->cipher_ctx);
#endif
    return 1;
}

static int hash94_update(void *algctx, const unsigned char *block, size_t length)
{
    gost_hash_ctx *ctx = (gost_hash_ctx *)algctx;
    if (ctx->left) {
        /*
         * There are some bytes from previous step
         */
        unsigned int add_bytes = 32 - ctx->left;
        if (add_bytes > length) {
            add_bytes = length;
        }
        memcpy(&(ctx->remainder[ctx->left]), block, add_bytes);
        ctx->left += add_bytes;
        if (ctx->left < 32) {
            return 1;
        }
        block += add_bytes;
        length -= add_bytes;
        hash_step(&ctx->cipher_ctx, ctx->H, ctx->remainder);
        add_blocks32(ctx->S, ctx->remainder);
        ctx->len += 32;
        ctx->left = 0;
    }
    while (length >= 32) {
        hash_step(&ctx->cipher_ctx, ctx->H, block);

        add_blocks32(ctx->S, block);
        ctx->len += 32;
        block += 32;
        length -= 32;
    }
    if (length) {
        memcpy(ctx->remainder, block, ctx->left = length);
    }
    return 1;
}

/*
 * Compute hash value from current state of ctx
 * state of hash ctx becomes invalid and cannot be used for further
 * hashing.
 */
static int hash94_final(void *algctx, unsigned char *out, size_t *outlen,
                        size_t outsize, size_t md_size)
{
    gost_hash_ctx *ctx = (gost_hash_ctx *)algctx;
    uint64_t fin_len = ctx->len;
    unsigned char buf[32];
    unsigned char H[32];
    unsigned char S[32];
    int i;

    if (outsize < md_size)
        return 0;
    memcpy(H, ctx->H, 32);
    memcpy(S, ctx->S, 32);
    if (ctx->left) {
        memset(buf, 0, 32);
        memcpy(buf, ctx->remainder, ctx->left);
        hash_step(&ctx->cipher_ctx, H, buf);
        add_blocks32(S, buf);
        fin_len += ctx->left;
    }
    memset(buf, 0, 32);
    if (fin_len == 0)
        hash_step(&ctx->cipher_ctx, H, buf);
    /*
     * Message length in bits, least significant byte first. fin_len * 8
     * takes up to 67 bits, so its top 3 bits go to buf[8] instead of
     * being shifted out.
     */
    for (i = 0; i < 8; i++)
        buf[i] = (unsigned char)((fin_len << 3) >> (8 * i));
    buf[8] = (unsigned char)(fin_len >> 61);
    hash_step(&ctx->cipher_ctx, H, buf);
    hash_step(&ctx->cipher_ctx, H, S);
    memcpy(out, H, 32);

    if (outlen != NULL)
        *outlen = md_size;
    return 1;
}

/* GOST_HASH_CTX (include/gost/hash.h) binding -- see hashctx.c */

static void *hash94_dup(const void *src_algctx)
{
    gost_hash_ctx *dst = HCTX_ALLOC(sizeof(*dst));

    if (dst == NULL)
        return NULL;
    memcpy(dst, src_algctx, sizeof(*dst));
    return dst;
}

static int hash94_copy(void *dst_algctx, const void *src_algctx)
{
    memcpy(dst_algctx, src_algctx, sizeof(gost_hash_ctx));
    return 1;
}

static void hash94_free(void *algctx)
{
    HCTX_CLEAR_FREE(algctx, sizeof(gost_hash_ctx));
}

static int hash94_init(GOST_HASH_CTX *ctx, const GOST_SBOX *subst_block)
{
    gost_hash_ctx *algctx;

    if (ctx == NULL)
        return 0;
    algctx = HCTX_ALLOC(sizeof(*algctx));
    if (algctx == NULL)
        return 0;

    memset(algctx, 0, sizeof(*algctx));
    gost_init(&algctx->cipher_ctx, subst_block);

    if (ctx->algctx != NULL && ctx->free != NULL)
        ctx->free(ctx->algctx);
    ctx->algctx = algctx;
    ctx->update = hash94_update;
    ctx->final = hash94_final;
    ctx->reset = hash94_reset;
    ctx->dup = hash94_dup;
    ctx->copy = hash94_copy;
    ctx->free = hash94_free;
    ctx->md_size = 32;
    return 1;
}

int GOST_HASH_CTX_init(GOST_HASH_CTX *ctx)
{
    return hash94_init(ctx, &GostR3411_94_CryptoProParamSet);
}

int GOST_HASH_CTX_init_test(GOST_HASH_CTX *ctx)
{
    return hash94_init(ctx, &GostR3411_94_TestParamSet);
}

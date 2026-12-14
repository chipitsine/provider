/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Generic, algorithm-independent math primitives shared across
 * several GOST constructions (MGM mode, GOST 28147-89/Magma/
 * Kuznyechik cipher modes, GOST R 34.11-94).
 */

#ifndef GOST_MATH_H
#define GOST_MATH_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Largest block size (in bytes) the generic gf_mul() below is sized
 * for (128-bit Kuznyechik block). Currently unused -- see below. */
#define GOST_GF_MAX_BLOCK 16

/*
 * Multiplication in GF(2^64) / GF(2^128), big-endian octet-string
 * representation (byte 0 = most significant byte) -- as used by GOST
 * MGM mode (R 1323565.1.026-2019) for Magma (gf_mul64) and Kuznyechik
 * (gf_mul128). The reduction polynomial is fixed per width:
 *   gf_mul64:  x^64  + x^4 + x^3 + x + 1
 *   gf_mul128: x^128 + x^7 + x^2 + x + 1
 *
 * x, y are the two factors; out receives the product. out must not
 * alias x or y. All three are 8-byte (gf_mul64) or 16-byte (gf_mul128)
 * buffers.
 */
void gf_mul64(const unsigned char *x, const unsigned char *y,
              unsigned char *out);
void gf_mul128(const unsigned char *x, const unsigned char *y,
               unsigned char *out);

/*
 * XOR 8 / 16 bytes of src into dst, in place: dst[i] ^= src[i].
 */
static inline void gf_add64(unsigned char *dst, const unsigned char *src)
{
    uint64_t d, s;

    memcpy(&d, dst, 8);
    memcpy(&s, src, 8);
    d ^= s;
    memcpy(dst, &d, 8);
}

static inline void gf_add128(unsigned char *dst, const unsigned char *src)
{
    uint64_t d0, d1, s0, s1;

    memcpy(&d0, dst, 8);
    memcpy(&d1, dst + 8, 8);
    memcpy(&s0, src, 8);
    memcpy(&s1, src + 8, 8);
    d0 ^= s0;
    d1 ^= s1;
    memcpy(dst, &d0, 8);
    memcpy(dst + 8, &d1, 8);
}

/*
 * dst = a ^ b, 8 / 16 bytes. Unlike gf_add64()/gf_add128() (in-place
 * dst ^= src, meant for accumulators like MGM's running sum, where the
 * caller already knows dst and src are distinct), this is safe no
 * matter which of dst/a/b alias each other -- e.g. cipher modes calling
 * with dst == a (in-place encryption, out == in): both operands are
 * read into locals before dst is written.
 */
static inline void xor_block64(unsigned char *dst, const unsigned char *a,
                               const unsigned char *b)
{
    uint64_t wa, wb;

    memcpy(&wa, a, 8);
    memcpy(&wb, b, 8);
    wa ^= wb;
    memcpy(dst, &wa, 8);
}

static inline void xor_block128(unsigned char *dst, const unsigned char *a,
                                const unsigned char *b)
{
    xor_block64(dst, a, b);
    xor_block64(dst + 8, a + 8, b + 8);
}

/*
 * Big-endian increment-by-one of an n-byte counter region, in place,
 * with correct wraparound (0xFF..FF -> 0x00..00). 
 */ 
static inline void ctr_inc(unsigned char *ctr, size_t n)
{
    size_t i;

    for (i = n; i-- > 0; ) {
        if (++ctr[i])
            return;
    }
}

#endif /* GOST_MATH_H */

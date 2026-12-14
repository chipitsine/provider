/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdint.h>
#include <string.h>
#include <gost/math.h>

/*
 * be_load64()/be_store64() assemble/disassemble a big-endian uint64_t
 * byte by byte -- never via a `(uint64_t *)` cast -- so the result is
 * correct on little- and big-endian hosts alike, with no #ifdef and no
 * alignment requirement on the buffer. Private to this file: nothing
 * outside gf_mul64()/gf_mul128() needs them.
 */
static inline uint64_t be_load64(const unsigned char *p)
{
    return ((uint64_t)p[0] << 56) |
           ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) |
           ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) |
           ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] << 8)  |
           ((uint64_t)p[7]);
}

static inline void be_store64(uint64_t v, unsigned char *out)
{
    out[0] = (unsigned char)(v >> 56);
    out[1] = (unsigned char)(v >> 48);
    out[2] = (unsigned char)(v >> 40);
    out[3] = (unsigned char)(v >> 32);
    out[4] = (unsigned char)(v >> 24);
    out[5] = (unsigned char)(v >> 16);
    out[6] = (unsigned char)(v >> 8);
    out[7] = (unsigned char)v;
}

/* Multiplication in GF(2^64), reduction polynomial x^64+x^4+x^3+x+1. */
void gf_mul64(const unsigned char *x, const unsigned char *y,
              unsigned char *out)
{
    uint64_t v, acc = 0;
    size_t i;

    v = be_load64(x);

    /* Scan y from its last (least significant) byte to its first, and
     * within each byte from bit 0 upward -- y's bits overall LSB to
     * MSB, matching the classic shift-and-add binary multiplication. */
    for (i = 8; i-- > 0; ) {
        unsigned char yb = y[i];
        int bit;

        for (bit = 0; bit < 8; bit++) {
            uint64_t mask = (uint64_t)0 - (yb & 1);

            acc ^= v & mask;
            yb = (unsigned char)(yb >> 1);

            {
                uint64_t carry = v >> 63;
                v <<= 1;

                if (carry)
                    v ^= 0x1b;
            }
        }
    }

    be_store64(acc, out);
}

/*
 * Multiplication in GF(2^128), reduction polynomial x^128+x^7+x^2+x+1.
 */
void gf_mul128(const unsigned char *x, const unsigned char *y,
              unsigned char *out)
{
    uint64_t v0, v1;         /* v0 = high 64 bits, v1 = low 64 bits */
    uint64_t acc0 = 0, acc1 = 0;
    int i;

    v0 = be_load64(x);
    v1 = be_load64(x + 8);

    for (i = 16; i-- > 0; ) {
        unsigned char yb = y[i];
        int bit;

        for (bit = 0; bit < 8; bit++) {
            uint64_t mask = (uint64_t)0 - (yb & 1);

            acc0 ^= v0 & mask;
            acc1 ^= v1 & mask;
            yb = (unsigned char)(yb >> 1);

            {
                uint64_t carry = v0 >> 63;
                v0 = (v0 << 1) | (v1 >> 63);
                v1 <<= 1;

                if (carry)
                    v1 ^= 0x87;
            }
        }
    }

    be_store64(acc0, out);
    be_store64(acc1, out + 8);
}

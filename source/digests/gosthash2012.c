/*
 * Copyright (c) 2013 Cryptocom LTD.
 * Author: Alexey Degtyarev <alexey@renatasystems.org>
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on gosthash2012.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * GOST R 34.11-2012 core functions.
 */

#include <string.h>
#include <gost/hash.h>
#include "hashctx.h"

#ifdef __SSE2__
# define __GOST3411_HAS_SSE2__
# if !defined(__x86_64__) && !defined(__e2k__)
/*
 * x86-64 bit Linux and Windows ABIs provide malloc function that returns
 * 16-byte alignment memory buffers required by SSE load/store instructions.
 * Other platforms require special trick for proper gost2012_hash_ctx structure
 * allocation. It will be easier to switch to unaligned loadu/storeu memory
 * access instructions in this case.
 */
#  define UNALIGNED_SIMD_ACCESS
#  pragma message "Use unaligned SIMD memory access"
# endif
#endif

#ifdef __GOST3411_HAS_SSE2__
# if (__GNUC__ < 4) || (__GNUC__ == 4 && __GNUC_MINOR__ < 2)
#  undef __GOST3411_HAS_SSE2__
# endif
#endif

#ifndef L_ENDIAN
# define __GOST3411_BIG_ENDIAN__
#endif

#if defined __GOST3411_HAS_SSE2__
# include "gosthash2012_sse2.h"
#else
# include "gosthash2012_ref.h"
#endif

# if defined(__GNUC__) || defined(__clang__)
#  define RESTRICT __restrict__
# else
#  define RESTRICT
# endif

#ifdef _MSC_VER
# define ALIGN(x) __declspec(align(x))
#else
# define ALIGN(x) __attribute__ ((__aligned__(x)))
#endif

/*
 * The alignment must be on the union type itself: placed before
 * "typedef" it applies only to the typedef name, leaving
 * "union uint512_u" (used below) 8-byte aligned, while the SSE2 code
 * relies on 16 (gost-engine commit 0c1c89a).
 */
union ALIGN(16) uint512_u {
    unsigned long long QWORD[8];
    unsigned char B[64];
};

typedef union uint512_u uint512_u;

#include "gosthash2012_const.h"
#include "gosthash2012_precalc.h"

/* GOST R 34.11-2012 hash context */
typedef struct gost2012_hash_ctx {
    union uint512_u buffer;
    union uint512_u h;
    union uint512_u N;
    union uint512_u Sigma;
    size_t bufsize;
} gost2012_hash_ctx;

#if defined(__x86_64__) || defined(__e2k__)
# ifdef _MSC_VER
#  include <intrin.h>
# else
#  include <x86intrin.h>
# endif
#endif

#if defined(_WIN32) || defined(_WINDOWS)
# define INLINE __inline
#else
# define INLINE inline
#endif

#define BSWAP64(x) \
    (((x & 0xFF00000000000000ULL) >> 56) | \
     ((x & 0x00FF000000000000ULL) >> 40) | \
     ((x & 0x0000FF0000000000ULL) >> 24) | \
     ((x & 0x000000FF00000000ULL) >>  8) | \
     ((x & 0x00000000FF000000ULL) <<  8) | \
     ((x & 0x0000000000FF0000ULL) << 24) | \
     ((x & 0x000000000000FF00ULL) << 40) | \
     ((x & 0x00000000000000FFULL) << 56))

/* Initialize gost2012 hash context structure */
static INLINE void init_gost2012_hash_ctx(gost2012_hash_ctx *CTX,
                                          const unsigned int digest_size)
{
    memset(CTX, 0, sizeof(gost2012_hash_ctx));

    /*
     * IV for 512-bit hash should be 0^512
     * IV for 256-bit hash should be (00000001)^64
     *
     * It's already zeroed when CTX is cleared above, so we only
     * need to set it to 0x01-s for 256-bit hash.
     */
    if (digest_size == 256)
        memset(&CTX->h, 0x01, sizeof(uint512_u));
}

static INLINE void pad(gost2012_hash_ctx *CTX)
{
    memset(&(CTX->buffer.B[CTX->bufsize]), 0, sizeof(CTX->buffer) - CTX->bufsize);
    CTX->buffer.B[CTX->bufsize] = 1;

}

static INLINE void add512(union uint512_u *RESTRICT x,
                          const union uint512_u *RESTRICT y)
{
#ifndef __GOST3411_BIG_ENDIAN__
    unsigned int CF = 0;
    unsigned int i;

# ifdef HAVE_ADDCARRY_U64
    for (i = 0; i < 8; i++)
	CF = _addcarry_u64(CF, x->QWORD[i] , y->QWORD[i], &(x->QWORD[i]));
# else
    for (i = 0; i < 8; i++) {
	const unsigned long long left = x->QWORD[i];
	unsigned long long sum;

	sum = left + y->QWORD[i] + CF;
	/*
	 * (sum == left): is noop, because it's possible only
	 * when `left' is added with `0 + 0' or with `ULLONG_MAX + 1',
	 * in that case `CF' (carry) retain previous value, which is correct,
	 * because when `left + 0 + 0' there was no overflow (thus no carry),
	 * and when `left + ULLONG_MAX + 1' value is wrapped back to
	 * itself with overflow, thus creating carry.
	 *
	 * (sum != left):
	 * if `sum' is not wrapped (sum > left) there should not be carry,
	 * if `sum' is wrapped (sum < left) there should be carry.
	 */
	if (sum != left)
	    CF = (sum < left);
	x->QWORD[i] = sum;
    }
# endif /* !__x86_64__ */
#else /* __GOST3411_BIG_ENDIAN__ */
    const unsigned char *yp;
    unsigned char *xp;
    unsigned int i;
    int buf;

    xp = (unsigned char *)&x[0];
    yp = (const unsigned char *)&y[0];

    buf = 0;
    for (i = 0; i < 64; i++) {
        buf = xp[i] + yp[i] + (buf >> 8);
        xp[i] = (unsigned char)buf & 0xFF;
    }
#endif /* __GOST3411_BIG_ENDIAN__ */
}

static void g(union uint512_u *h, const union uint512_u *RESTRICT N,
              const union uint512_u *RESTRICT m)
{
#ifdef __GOST3411_HAS_SSE2__
    __m128i xmm0, xmm2, xmm4, xmm6; /* XMMR0-quadruple */
    __m128i xmm1, xmm3, xmm5, xmm7; /* XMMR1-quadruple */
    unsigned int i;

    LOAD(N, xmm0, xmm2, xmm4, xmm6);
    XLPS128M(h, xmm0, xmm2, xmm4, xmm6);

    ULOAD(m, xmm1, xmm3, xmm5, xmm7);
    XLPS128R(xmm0, xmm2, xmm4, xmm6, xmm1, xmm3, xmm5, xmm7);

    for (i = 0; i < 11; i++)
        ROUND128(i, xmm0, xmm2, xmm4, xmm6, xmm1, xmm3, xmm5, xmm7);

    XLPS128M((&C[11]), xmm0, xmm2, xmm4, xmm6);
    X128R(xmm0, xmm2, xmm4, xmm6, xmm1, xmm3, xmm5, xmm7);

    X128M(h, xmm0, xmm2, xmm4, xmm6);
    ULOAD(m, xmm1, xmm3, xmm5, xmm7);
    X128R(xmm0, xmm2, xmm4, xmm6, xmm1, xmm3, xmm5, xmm7);

    STORE(h, xmm0, xmm2, xmm4, xmm6);
# ifndef __i386__
    /* Restore the Floating-point status on the CPU */
    /* This is only required on MMX, but EXTRACT32 is using MMX */
    _mm_empty();
# endif
#else
    union uint512_u Ki, data;
    unsigned int i;

    XLPS(h, N, (&data));

    /* Starting E() */
    Ki = data;
    XLPS((&Ki), ((const union uint512_u *)&m[0]), (&data));

    for (i = 0; i < 11; i++)
        ROUND(i, (&Ki), (&data));

    XLPS((&Ki), (&C[11]), (&Ki));
    X((&Ki), (&data), (&data));
    /* E() done */

    X((&data), h, (&data));
    X((&data), m, h);
#endif
}

static INLINE void stage2(gost2012_hash_ctx *CTX, const union uint512_u *data)
{
    g(&(CTX->h), &(CTX->N), data);

    add512(&(CTX->N), &buffer512);
    add512(&(CTX->Sigma), data);
}

static INLINE void stage3(gost2012_hash_ctx *CTX)
{
    pad(CTX);
    g(&(CTX->h), &(CTX->N), &(CTX->buffer));
    add512(&(CTX->Sigma), &CTX->buffer);

    memset(&(CTX->buffer.B[0]), 0, sizeof(uint512_u));
#ifndef __GOST3411_BIG_ENDIAN__
    CTX->buffer.QWORD[0] = CTX->bufsize << 3;
#else
    CTX->buffer.QWORD[0] = BSWAP64(CTX->bufsize << 3);
#endif
    add512(&(CTX->N), &(CTX->buffer));

    g(&(CTX->h), &buffer0, &(CTX->N));
    g(&(CTX->h), &buffer0, &(CTX->Sigma));
}

/* Hash block of arbitrary length */
static int hash12_update(void *algctx, const unsigned char *data, size_t len)
{
    gost2012_hash_ctx *ctx = (gost2012_hash_ctx *)algctx;
    register size_t bufsize = ctx->bufsize;

    if (bufsize == 0) {
        while (len >= 64) {
            memcpy(&ctx->buffer.B[0], data, 64);
            stage2(ctx, &(ctx->buffer));
            data += 64;
            len -= 64;
        }
    }

    while (len) {
        register size_t chunksize = 64 - bufsize;
        if (chunksize > len)
            chunksize = len;

        memcpy(&ctx->buffer.B[bufsize], data, chunksize);

        bufsize += chunksize;
        len -= chunksize;
        data += chunksize;

        if (bufsize == 64) {
            stage2(ctx, &(ctx->buffer) );
            bufsize = 0;
        }
    }
    ctx->bufsize = bufsize;
    return 1;
}

/*
 * Compute hash value from current state of ctx
 * state of hash ctx becomes invalid and cannot be used for further
 * hashing.
 */
static int hash12_final(void *algctx, unsigned char *out, size_t *outlen,
                        size_t outsize, size_t md_size)
{
    gost2012_hash_ctx *ctx = (gost2012_hash_ctx *)algctx;

    if (outsize < md_size)
        return 0;

    stage3(ctx);

    ctx->bufsize = 0;

    if (md_size == 32)
        memcpy(out, &(ctx->h.QWORD[4]), 32);
    else
        memcpy(out, &(ctx->h.QWORD[0]), 64);

    if (outlen != NULL)
        *outlen = md_size;
    return 1;
}

static int hash12_reset(void *algctx, size_t md_size)
{
    init_gost2012_hash_ctx((gost2012_hash_ctx *)algctx,
                           (unsigned int)(md_size * 8));
    return 1;
}

static void *hash12_dup(const void *src_algctx)
{
    gost2012_hash_ctx *dst = HCTX_ALLOC(sizeof(*dst));

    if (dst == NULL)
        return NULL;
    memcpy(dst, src_algctx, sizeof(*dst));
    return dst;
}

static int hash12_copy(void *dst_algctx, const void *src_algctx)
{
    memcpy(dst_algctx, src_algctx, sizeof(gost2012_hash_ctx));
    return 1;
}

static void hash12_free(void *algctx)
{
    HCTX_CLEAR_FREE(algctx, sizeof(gost2012_hash_ctx));
}

int GOST_HASH_CTX_init12(GOST_HASH_CTX *ctx, unsigned int digest_size)
{
    gost2012_hash_ctx *algctx;

    if (ctx == NULL)
        return 0; /* invalid pointer */
    if (digest_size != 256 && digest_size != 512)
        return 0; /* invalid digest size */

    algctx = HCTX_ALLOC(sizeof(*algctx));
    if (algctx == NULL)
        return 0;
    init_gost2012_hash_ctx(algctx, digest_size);

    if (ctx->algctx != NULL && ctx->free != NULL)
        ctx->free(ctx->algctx);
    ctx->algctx = algctx;
    ctx->update = hash12_update;
    ctx->final = hash12_final;
    ctx->reset = hash12_reset;
    ctx->dup = hash12_dup;
    ctx->copy = hash12_copy;
    ctx->free = hash12_free;
    ctx->md_size = digest_size >> 3;
    return 1;
}

/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Algorithm-agnostic dispatch for GOST_HASH_CTX (include/gost/
 * hash.h). Knows nothing about GOST R 34.11-94 or GOST R 34.11-2012
 * internals -- it only owns the handle's lifetime and forwards
 * update/final/reset through the callbacks bound by whichever
 * GOST_HASH_CTX_init*() (gosthash.c / gosthash2012.c) was called.
 */

#include <gost/hash.h>
#include "hashctx.h"

GOST_HASH_CTX *GOST_HASH_CTX_new(void)
{
    GOST_HASH_CTX *ctx = HCTX_ALLOC(sizeof(*ctx));

    if (ctx == NULL)
        return NULL;
    memset(ctx, 0, sizeof(*ctx));
    return ctx;
}

void GOST_HASH_CTX_free(GOST_HASH_CTX *ctx)
{
    if (ctx == NULL)
        return;
    if (ctx->algctx != NULL && ctx->free != NULL)
        ctx->free(ctx->algctx);
    HCTX_CLEAR_FREE(ctx, sizeof(*ctx));
}

GOST_HASH_CTX *GOST_HASH_CTX_dup(const GOST_HASH_CTX *src)
{
    GOST_HASH_CTX *dst;

    if (src == NULL)
        return NULL;
    if (src->algctx != NULL && src->dup == NULL)
        return NULL;

    dst = HCTX_ALLOC(sizeof(*dst));
    if (dst == NULL)
        return NULL;
    *dst = *src;
    if (src->algctx == NULL) {
        dst->algctx = NULL;
    } else {
        dst->algctx = src->dup(src->algctx);
        if (dst->algctx == NULL) {
            HCTX_FREE(dst);
            return NULL;
        }
    }
    return dst;
}

int GOST_HASH_CTX_copy(GOST_HASH_CTX *dst, const GOST_HASH_CTX *src)
{
    void *algctx;

    if (dst == NULL || src == NULL || src->algctx == NULL || src->dup == NULL)
        return 0;

    if (dst->algctx != NULL && dst->copy == src->copy && src->copy != NULL) {
        if (!src->copy(dst->algctx, src->algctx))
            return 0;
        dst->md_size = src->md_size;
        return 1;
    }

    algctx = src->dup(src->algctx);
    if (algctx == NULL)
        return 0;

    if (dst->algctx != NULL && dst->free != NULL)
        dst->free(dst->algctx);

    *dst = *src;
    dst->algctx = algctx;
    return 1;
}

int GOST_HASH_CTX_update(GOST_HASH_CTX *ctx, const unsigned char *data,
                         size_t len)
{
    if (ctx == NULL || ctx->update == NULL)
        return 0;
    return ctx->update(ctx->algctx, data, len);
}

int GOST_HASH_CTX_final(GOST_HASH_CTX *ctx, unsigned char *out,
                        size_t *outlen, size_t outsize)
{
    if (ctx == NULL || ctx->final == NULL || out == NULL)
        return 0;
    return ctx->final(ctx->algctx, out, outlen, outsize, ctx->md_size);
}

int GOST_HASH_CTX_reset(GOST_HASH_CTX *ctx)
{
    if (ctx == NULL || ctx->reset == NULL)
        return 0;
    return ctx->reset(ctx->algctx, ctx->md_size);
}

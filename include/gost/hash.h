/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef GOST_HASH_H
# define GOST_HASH_H

# include <stddef.h>

# if defined(__cplusplus)
extern "C" {
# endif

typedef struct gost_hash_ctx_st GOST_HASH_CTX;

GOST_HASH_CTX *GOST_HASH_CTX_new(void);
GOST_HASH_CTX *GOST_HASH_CTX_dup(const GOST_HASH_CTX *ctx);
int GOST_HASH_CTX_copy(GOST_HASH_CTX *dst, const GOST_HASH_CTX *src);
void GOST_HASH_CTX_free(GOST_HASH_CTX *ctx);

/* GOST R 34.11-94 (RFC 5831). See source/digests/gosthash.c. */
int GOST_HASH_CTX_init(GOST_HASH_CTX *ctx);
/* Test paramset (RFC 4357). See source/digests/gosthash.c. */
int GOST_HASH_CTX_init_test(GOST_HASH_CTX *ctx);
/* GOST R 34.11-2012 (RFC 6986). See source/digests/gosthash2012.c. */
int GOST_HASH_CTX_init12(GOST_HASH_CTX *ctx, unsigned int digest_size);

int GOST_HASH_CTX_update(GOST_HASH_CTX *ctx, const unsigned char *data,
                         size_t len);
int GOST_HASH_CTX_final(GOST_HASH_CTX *ctx, unsigned char *out,
                        size_t *outlen, size_t outsize);
int GOST_HASH_CTX_reset(GOST_HASH_CTX *ctx);

# if defined(__cplusplus)
}
# endif

#endif

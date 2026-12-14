/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Private layout of GOST_HASH_CTX (include/gost/hash.h) -- shared
 * by hashctx.c (algorithm-agnostic dispatch) and by the two
 * algorithm implementations (gosthash.c for GOST R 34.11-94,
 * gosthash2012.c for GOST R 34.11-2012) that bind their own state
 * into it directly. Not part of the public API.
 */

#ifndef HASHCTX_H
# define HASHCTX_H

# include <stddef.h>
# include <stdlib.h>
# include <string.h>

/*
 * gost12sum links gosthash2012.c + this file only, deliberately without
 * OpenSSL::Crypto (see CMakeLists.txt). -DOPENSSL_BUILD is set per-target
 * for everything else (gostsum, the provider) so they get OPENSSL_malloc/
 * OPENSSL_clear_free instead of plain malloc/free+memset.
 */
# ifndef HCTX_ALLOC
#  ifdef OPENSSL_BUILD
#   include <openssl/crypto.h>
#   define HCTX_ALLOC(size) OPENSSL_malloc(size)
#   define HCTX_FREE(ptr) OPENSSL_free(ptr)
#   define HCTX_CLEAR_FREE(ptr, size) OPENSSL_clear_free((ptr), (size))
#  else
#   define HCTX_ALLOC(size) malloc(size)
#   define HCTX_FREE(ptr) free(ptr)
#   define HCTX_CLEAR_FREE(ptr, size) \
    do { \
        if ((ptr) != NULL) \
            memset((ptr), 0, (size)); \
        free(ptr); \
    } while (0)
#  endif
# endif

typedef int (*gost_hash_update_fn)(void *algctx, const unsigned char *data,
                                   size_t len);
/* md_size is the ctx's own GOST_HASH_CTX_st::md_size -- the single place
 * the digest size lives; GOST R 34.11-2012's algctx no longer stores it
 * itself (256/512-bit share the same struct, distinguished only via this
 * parameter). */
typedef int (*gost_hash_final_fn)(void *algctx, unsigned char *out,
                                  size_t *outlen, size_t outsize,
                                  size_t md_size);
typedef int (*gost_hash_reset_fn)(void *algctx, size_t md_size);
/* Allocates a new algctx and copies src into it (e.g. HCTX_ALLOC + memcpy);
 * returns NULL on allocation failure. */
typedef void *(*gost_hash_dup_fn)(const void *src_algctx);
/* Copies src_algctx into dst_algctx, which is already allocated by the
 * same algorithm's dup/init (safe to assume same layout/size). */
typedef int (*gost_hash_copy_fn)(void *dst_algctx, const void *src_algctx);
typedef void (*gost_hash_free_fn)(void *algctx);

struct gost_hash_ctx_st {
    void *algctx;
    gost_hash_update_fn update;
    gost_hash_final_fn final;
    gost_hash_reset_fn reset;
    gost_hash_dup_fn dup;
    gost_hash_copy_fn copy;
    gost_hash_free_fn free;
    size_t md_size;
};

#endif

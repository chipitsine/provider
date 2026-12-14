/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Declarations shared only inside source/kdfs/. OCTET_STRING is a
 * plain owned byte buffer (not ASN.1), wiped on release; defined
 * in kdf_util.c. gost_kdftree2012_256_ctx() is in kdftree.c.
 */

#ifndef GOST_KDF_LOCAL_H
# define GOST_KDF_LOCAL_H

# include <stddef.h>
# include <openssl/types.h>

typedef struct octet_string_st {
     unsigned char *data;
     size_t length;
} OCTET_STRING;

void OCTET_STRING_cleanup(OCTET_STRING *);
int OCTET_STRING_copy(OCTET_STRING *, const OCTET_STRING *);
int OCTET_STRING_empty(OCTET_STRING *);
int OCTET_STRING_set(OCTET_STRING *, const unsigned char *, size_t);
int OCTET_STRING_set_string(OCTET_STRING *, const char *);

/* KDF_TREE_GOSTR3411_2012_256 with a caller-supplied HMAC context
 * (kdftree.c); used by kdf.c and by the TLSTREE code in kdftree.c. */
int gost_kdftree2012_256_ctx(EVP_MAC_CTX *ctx,
                             const unsigned char *key, size_t keylen,
                             const unsigned char *label, size_t label_len,
                             const unsigned char *seed, size_t seed_len,
                             const size_t representation,
                             unsigned char *out, size_t outlen);

#endif /* GOST_KDF_LOCAL_H */

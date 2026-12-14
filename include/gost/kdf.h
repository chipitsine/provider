/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * KDF_TREE_GOSTR3411_2012_256 and TLSTREE key diversification.
 * NOT part of the public API and not installed. Requires OpenSSL.
 *
 * Everything here is defined in source/kdfs/kdftree.c.
 */

#ifndef GOST_KDF_H
# define GOST_KDF_H

# include <stddef.h>

/* TLSTREE modes for the MGM cipher suites (gost_tlstree_*_mgm()) */
#define TLSTREE_MODE_NONE 0
#define TLSTREE_MODE_S    1
#define TLSTREE_MODE_L    2

int gost_tlstree_magma_cbc(const unsigned char *in, size_t inlen,
                           const unsigned char *tlsseq, size_t seqlen,
                           unsigned char *out, size_t outlen);
int gost_tlstree_magma_mgm(const unsigned char *in, size_t inlen,
                           const unsigned char *tlsseq, size_t seqlen,
                           int mode, unsigned char *out, size_t outlen);
int gost_tlstree_grasshopper_cbc(const unsigned char *in, size_t inlen,
                                 const unsigned char *tlsseq, size_t seqlen,
                                 unsigned char *out, size_t outlen);
int gost_tlstree_grasshopper_mgm(const unsigned char *in, size_t inlen,
                                 const unsigned char *tlsseq, size_t seqlen,
                                 int mode, unsigned char *out, size_t outlen);

/* TLS 1.2 CTR_OMAC record IV: |iv| plus the low |ivlen| bytes of the
 * 8-byte big-endian |tlsseq| (mod 2^(8*ivlen)) */
void gost_tlstree_record_iv(const unsigned char *iv, size_t ivlen,
                            const unsigned char *tlsseq, unsigned char *out);

int gost_kdftree2012_256(const unsigned char *key, size_t keylen,
                         const unsigned char *label, size_t label_len,
                         const unsigned char *seed, size_t seed_len,
                         const size_t representation,
                         unsigned char *keyout, size_t keyout_len);

#endif /* GOST_KDF_H */

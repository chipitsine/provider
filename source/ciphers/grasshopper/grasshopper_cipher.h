/*
 * Maxim Tishkov 2016
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on gost_grasshopper_cipher.h of gost-engine
 * (https://github.com/gost-engine/engine).
 */

#ifndef GOST_GRASSHOPPER_CIPHER_H
#define GOST_GRASSHOPPER_CIPHER_H

#if defined(__cplusplus)
extern "C" {
#endif

#include <openssl/evp.h>
#include <gost/crypto.h>
#include <gost/provider.h>
#include "grasshopper_defines.h"

// not thread safe
// because of buffers
typedef struct {
    grasshopper_key_t key;
    grasshopper_round_keys_t encrypt_round_keys;
    grasshopper_round_keys_t decrypt_round_keys;
    grasshopper_w128_t buffer;
    grasshopper_w128_t partial; /* partial block for CTR mode */
} gost_grasshopper_cipher_ctx;

/* Cipher context */
typedef struct grasshopper_cipher_ctx_st {
    gost_grasshopper_cipher_ctx cctx;
    grasshopper_key_t master; /* master key */
    unsigned char oiv[GRASSHOPPER_BLOCK_SIZE];
    unsigned char iv[GRASSHOPPER_BLOCK_SIZE];
    unsigned char buf[GRASSHOPPER_BLOCK_SIZE];
    PROVIDER_CTX *provctx;
    const GOST_cipher *alg;
    int key_set;
    int oiv_set;
    int encrypt;
    int padding;
    int prf;                   /* PBE pseudo-random function nid */
    unsigned int count;
    unsigned int num;
    unsigned int key_meshing;  /* ACPKM section size in bytes */
    size_t tls_mac_size;       /* TLS 1.2: MAC to strip after decryption */
    unsigned char *tls_mac;    /* TLS 1.2: the stripped MAC, in the output */
} GRASSHOPPER_CIPHER_CTX;

#if defined(__cplusplus)
}
#endif

#endif

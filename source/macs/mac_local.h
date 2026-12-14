/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Declarations shared by the MAC implementations in source/macs/
 * (mac.c, omac.c, omac_acpkm.c).
 */

#ifndef GOST_MAC_LOCAL_H
# define GOST_MAC_LOCAL_H

# include <stddef.h>

/* MAC key length, "keylen" as for ciphers; not one of OpenSSL's names */
# ifndef OSSL_MAC_PARAM_KEYLEN
#  define OSSL_MAC_PARAM_KEYLEN "keylen"
# endif

/* Gost omac algorithm constants */
typedef struct gost_omac_st {
    int nid;                 /* mac algorithm nid */
    const char *cipher;      /* underlying cipher name for CMAC */
    size_t mac_size;         /* default mac size in bytes */
    size_t block_size;       /* block size in bytes */
} GOST_omac;

#endif /* GOST_MAC_LOCAL_H */

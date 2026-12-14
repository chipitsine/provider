/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * GOST TLS groups and signature algorithms (IANA code points) and
 * the provider's TLS capabilities. NOT part of the public API and
 * not installed. Requires OpenSSL.
 *
 * Everything here is defined in source/tls.c.
 */

#ifndef GOST_TLS_H
# define GOST_TLS_H

# include <openssl/core.h>

#define OSSL_TLS_GROUP_ID_gc256A       0x0022
#define OSSL_TLS_GROUP_ID_gc256B       0x0023
#define OSSL_TLS_GROUP_ID_gc256C       0x0024
#define OSSL_TLS_GROUP_ID_gc256D       0x0025
#define OSSL_TLS_GROUP_ID_gc512A       0x0026
#define OSSL_TLS_GROUP_ID_gc512B       0x0027
#define OSSL_TLS_GROUP_ID_gc512C       0x0028

#define TLS_SIGALG_gostr34102012_256a  0x0709
#define TLS_SIGALG_gostr34102012_256b  0x070A
#define TLS_SIGALG_gostr34102012_256c  0x070B
#define TLS_SIGALG_gostr34102012_256d  0x070C
#define TLS_SIGALG_gostr34102012_512a  0x070D
#define TLS_SIGALG_gostr34102012_512b  0x070E
#define TLS_SIGALG_gostr34102012_512c  0x070F

/* TLS capabilities (OSSL_FUNC_provider_get_capabilities) */
int tls_group_capabilities(OSSL_CALLBACK *cb, void *arg);
int tls_sigalg_capabilities(OSSL_CALLBACK *cb, void *arg);

#endif /* GOST_TLS_H */

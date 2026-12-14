/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Provider context and provider-wide definitions (provider.c),
 * including the OIDs used in OSSL_ALGORITHM names.
 * NOT part of the public API and not installed. Requires OpenSSL.
 */

#ifndef GOST_PROVIDER_H
# define GOST_PROVIDER_H

# include <openssl/core.h>

/* Provider name, also used in its property string */
# define PROVIDER_NAME "gost"

/*
 * "provider=gost" property string used in every OSSL_ALGORITHM entry
 * across every operation table (digests, ciphers, macs, ...).
 */
extern const char PROPERTY_DEFINITION[];

/*
 * GOST MACs in the legacy "MAC as signature" form used by libssl for the
 * TLS 1.2 record MAC (macs/mac_legacy.c): GOST 28147-89 IMIT for the
 * CNT_IMIT suites, Magma/Kuznyechik OMAC for the CTR_OMAC suites;
 * registered in the keymgmt, signature and digest tables. "gost-mac"
 * (GOST2001-GOST89-GOST89) only with GOST_LEGACY_TLS.
 */
extern const OSSL_DISPATCH gost28147_89_12_mac_legacy_keymgmt_functions[];
extern const OSSL_DISPATCH gost28147_89_12_mac_legacy_signature_functions[];
extern const OSSL_DISPATCH gost28147_89_12_mac_legacy_digest_functions[];
extern const OSSL_DISPATCH magma_mac_legacy_keymgmt_functions[];
extern const OSSL_DISPATCH magma_mac_legacy_signature_functions[];
extern const OSSL_DISPATCH magma_mac_legacy_digest_functions[];
extern const OSSL_DISPATCH grasshopper_mac_legacy_keymgmt_functions[];
extern const OSSL_DISPATCH grasshopper_mac_legacy_signature_functions[];
extern const OSSL_DISPATCH grasshopper_mac_legacy_digest_functions[];
# ifdef GOST_LEGACY_TLS
extern const OSSL_DISPATCH gost28147_89_mac_legacy_keymgmt_functions[];
extern const OSSL_DISPATCH gost28147_89_mac_legacy_signature_functions[];
extern const OSSL_DISPATCH gost28147_89_mac_legacy_digest_functions[];
# endif

/*
 * Dotted OIDs of the GOST public key algorithms, used in the
 * OSSL_ALGORITHM names of several operations (keymgmt, encoder,
 * decoder, asym_cipher, kem). OIDs used by a single file are defined
 * in that file.
 */
/* GOST R 34.10-2001 (RFC 4357) */
# define OID_id_GostR3410_2001                           "1.2.643.2.2.19"
# define OID_id_GostR3410_2001DH                         "1.2.643.2.2.98"
/* GOST R 34.10-2012 (RFC 9215) */
# define OID_id_GostR3410_2012_256                       "1.2.643.7.1.1.1.1"
# define OID_id_GostR3410_2012_512                       "1.2.643.7.1.1.1.2"

/* Provider configuration parameters, see provider_get_param() */
# define GOST_PARAM_CRYPT_PARAMS 0
# define GOST_PARAM_PBE_PARAMS 1
# define GOST_PARAM_PK_FORMAT 2
# define GOST_PARAM_MAX 3

/* Provider context structure */
typedef struct gost_provider_ctx_st {
    const OSSL_CORE_HANDLE *handle;
    OSSL_LIB_CTX *libctx;
    /*
     * list of supported groups, initialized at provider load time
     * (GOST_GROUPS, <gost/ec.h>)
     */
    struct gost_groups_st *groups;
    char *params[GOST_PARAM_MAX + 1]; /* параметры провайдера */
} PROVIDER_CTX;

const char *provider_get_param(PROVIDER_CTX *ctx, int control);

#endif /* GOST_PROVIDER_H */

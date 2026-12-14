/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * GOST key transport schemes shared by ASYM_CIPHER and KEM:
 *   - the legacy 2001 CryptoPro scheme (RFC 4357)
 *   - the 2018 KExp15/KImp15 scheme (R 1323565.1.020-2018 6.4.5)
 * NOT part of the public API and not installed. Requires OpenSSL.
 *
 * Everything here is defined in source/asymciphers/keyexpimp.c.
 */

#ifndef GOST_KEYEXPIMP_H
# define GOST_KEYEXPIMP_H

# include <stddef.h>

/* CMS-wrapped CEK is always the 32-byte GOST 28147-89/Kuznyechik/Magma key */
#define GOST_CEK_LEN 32

/*
 * Legacy CryptoPro key transport (RFC 4357 6.3-6.5) fixed field lengths.
 * Must match the "legacy" entry of the GOST_keyexp_scheme table
 * (gost_keyexp_scheme(NID_id_Gost28147_89)).
 */
#define GOST_LEGACY_UKM_LEN 8   /* eph_iv / VKO UKM */
#define GOST_LEGACY_MAC_LEN 4   /* "imit" */
#define GOST_LEGACY_WRAPPED_LEN \
    (GOST_LEGACY_UKM_LEN + GOST_CEK_LEN + GOST_LEGACY_MAC_LEN) /* keyWrapCryptoPro() output */
/* VKO shared-secret length for the legacy (8-byte-UKM) scheme, see
 * pkey_gost_ec_derive() in ec/derive.c. */
#define GOST_VKO_LEGACY_SHARED_LEN 32

/*
 * 2018 KExp15/KImp15 (R 1323565.1.020-2018 6.4.5) constants.
 */
/* KEG() output is mac_key || cipher_key, GOST_KEG_KEY_LEN bytes each
 * (the same value as GOST_MAC_KEYLEN). */
#define GOST_KEG_KEY_LEN           32
#define GOST_KEG_EXPKEYS_LEN       (2 * GOST_KEG_KEY_LEN)
#define GOST_KEG_MAC_KEY_OFFSET    0
#define GOST_KEG_CIPHER_KEY_OFFSET GOST_KEG_KEY_LEN
/* Longest mac_len/nonce_len among the 2018 GOST_keyexp_scheme entries
 * (grasshopper-ctr). */
#define GOST_KEXP15_MAX_MAC_LEN    16
#define GOST_KEXP15_NONCE_TAIL_LEN 8
/* Capacity needed for a GOST key-transport UKM buffer: covers both the
 * legacy (8-byte) and 2018 (32-byte) UKM lengths. */
#define GOST_ASYM_UKM_CAP 32

/*
 * Per-scheme constants for GOST key transport, keyed by the effective
 * transport cipher NID. Single source of truth for the MAC/nonce/UKM
 * lengths, so asymciphers/a_cipher.c, kem/kem.c and
 * gost_kexp15()/gost_kimp15() can't drift apart.
 */
typedef struct gost_keyexp_scheme_st {
    int cipher_nid;    /* NID_id_Gost28147_89 (legacy), NID_magma_ctr, NID_grasshopper_ctr */
    int mac_nid;       /* KExp15/KImp15 MAC algorithm; NID_undef for the legacy scheme */
    size_t mac_len;    /* KExp15 exported MAC length; legacy: fixed 4-byte "imit" */
    size_t nonce_len;  /* KExp15/KImp15 nonce length sliced from ukm+24; 0 for legacy */
    size_t ukm_len;    /* UKM length for this scheme: 8 (legacy) or 32 (2018) */
} GOST_keyexp_scheme;

/* Returns NULL for an unknown cipher NID */
const GOST_keyexp_scheme *gost_keyexp_scheme(int cipher_nid);

/* KExp15/KImp15 (R 1323565.1.020-2018 6.4.5) */
int gost_kexp15(const unsigned char *shared, size_t shared_len,
                int cipher_nid, const unsigned char *cipher_key,
                int mac_nid, const unsigned char *mac_key,
                const unsigned char *iv, size_t ivlen,
                unsigned char *out, size_t *outlen);
int gost_kimp15(const unsigned char *expkey, size_t expkeylen,
                int cipher_nid, const unsigned char *cipher_key,
                int mac_nid, const unsigned char *mac_key,
                const unsigned char *iv, size_t ivlen,
                unsigned char *shared_key);

#endif /* GOST_KEYEXPIMP_H */

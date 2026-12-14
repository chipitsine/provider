/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef HEADER_GOSTERR_H
# define HEADER_GOSTERR_H

# include <stdint.h>
# include <openssl/core.h>
# include <openssl/core_dispatch.h>
# include <openssl/err.h>

/*
 * OSSL function return-value convention, used across the whole provider.
 */
# define OSSL_OK 1
# define OSSL_ERR 0
# define OSSL_BAD -1

/*
 * Error reporting (source/errors.c), as provider-base(7) prescribes:
 * errors are reported back to the core with core_new_error(),
 * core_set_error_debug() and core_vset_error() and the core's handle of
 * the provider; the core then files them under the library number it
 * assigned to the provider, for which it has loaded the reason strings
 * returned by GOST_get_strings() (OSSL_FUNC_provider_get_reason_strings).
 *
 * GOST_error(r) raises a GOST_R_* reason (or a common ERR_R_* one); file,
 * line and function are captured at the call site. Errors of OpenSSL's
 * own libraries (e.g. ERR_raise(ERR_LIB_EVP, EVP_R_DECODE_ERROR) in the
 * key decoders) are raised with ERR_raise() directly -- libcrypto has
 * their reason strings.
 *
 * Without a provider (code linked directly, e.g. the internals tests),
 * errors are raised with libcrypto's ERR functions under a library
 * number of our own, without reason strings.
 *
 * TODO: move to the canonical form used by pkcs11-provider --
 * pass the provider context to every call (GOST_error(ctx, r)) and take
 * the core handle from it -- which removes the list of live instances
 * kept in source/errors.c.
 */
void gost_raise(const char *file, int line, const char *func,
                uint32_t reason);
/* The same with error data in printf style, see GOST_error_data() */
void gost_raise_data(const char *file, int line, const char *func,
                     uint32_t reason, const char *fmt, ...);
/*
 * OPENSSL_FUNC (<openssl/macros.h>) falls back to "(unknown function)"
 * when __STDC_VERSION__ is undefined (C90); GCC and clang provide
 * __FUNCTION__ in every language mode.
 */
# if defined(__GNUC__)
#  define GOST_FUNC __FUNCTION__
# else
#  define GOST_FUNC OPENSSL_FUNC
# endif
# define GOST_error(r) \
    gost_raise(OPENSSL_FILE, OPENSSL_LINE, GOST_FUNC, (uint32_t)(r))
/* GOST_error() with error data: GOST_error_data(r, fmt, ...) */
# define GOST_error_data(r, ...) \
    gost_raise_data(OPENSSL_FILE, OPENSSL_LINE, GOST_FUNC, (uint32_t)(r), \
                    __VA_ARGS__)

/*
 * GOST reason codes.
 */
# define GOST_R_BAD_KEY_PARAMETERS_FORMAT                 100
# define GOST_R_BAD_PKEY_PARAMETERS_FORMAT                101
# define GOST_R_CANNOT_PACK_EPHEMERAL_KEY                 102
# define GOST_R_CIPHER_NOT_FOUND                          103
# define GOST_R_ERROR_COMPUTING_SHARED_KEY                104
# define GOST_R_ERROR_PARSING_KEY_TRANSPORT_INFO          105
# define GOST_R_ERROR_POINT_MUL                           106
# define GOST_R_INCOMPATIBLE_PEER_KEY                     107
# define GOST_R_INVALID_CIPHER_PARAMS                     108
# define GOST_R_INVALID_CIPHER_PARAM_OID                  109
# define GOST_R_INVALID_DIGEST_TYPE                       110
# define GOST_R_INVALID_IV_LENGTH                         111
# define GOST_R_INVALID_MAC_KEY_LENGTH                    112
# define GOST_R_INVALID_MAC_KEY_SIZE                      113
# define GOST_R_INVALID_MAC_PARAMS                        114
# define GOST_R_INVALID_MAC_SIZE                          115
# define GOST_R_INVALID_PARAMSET                          116
# define GOST_R_KEY_IS_NOT_INITIALIZED                    117
# define GOST_R_KEY_PARAMETERS_MISSING                    118
# define GOST_R_MAC_KEY_NOT_SET                           119
# define GOST_R_NO_PEER_KEY                               120
# define GOST_R_RNG_ERROR                                 121
# define GOST_R_SIGNATURE_MISMATCH                        122
# define GOST_R_SIGNATURE_PARTS_GREATER_THAN_Q            123
# define GOST_R_UKM_NOT_SET                               124
# define GOST_R_BAD_ORDER                                 125
# define GOST_R_BAD_MAC                                   126
# define GOST_R_INVALID_CIPHER                            127
# define GOST_R_ERROR_COMPUTING_EXPORT_KEYS               128
# define GOST_R_CANNOT_UNPACK_EPHEMERAL_KEY               129
# define GOST_R_OUTPUT_BUFFER_TOO_SMALL                   130
# define GOST_R_OPENSSL_NOT_PATCHED                       131
# define GOST_R_OPENSSL_VERSION_MISMATCH                  132
# define GOST_R_NO_PARAMSET                               133

/* OSSL_FUNC_provider_get_reason_strings */
const OSSL_ITEM *GOST_get_strings(void *provctx);

/*
 * Called by OSSL_provider_init() / the provider teardown: registers /
 * unregisters a provider instance (its core handle and the core's error
 * functions from |in|). Several instances (one per library context) may
 * be active at once. GOST_err_attach() returns OSSL_OK or OSSL_ERR.
 */
int GOST_err_attach(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in);
void GOST_err_detach(const OSSL_CORE_HANDLE *handle);

#endif

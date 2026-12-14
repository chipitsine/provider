/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Compatibility between the supported OpenSSL 4.x versions.
 * The provider code is written against the newest API; for older
 * OpenSSL the new names are mapped onto the old functions here.
 * NOT part of the public API and not installed. Requires OpenSSL.
 */

#ifndef GOST_COMPAT_H
# define GOST_COMPAT_H

# include <openssl/opensslv.h>
# include <openssl/asn1.h>

/*
 * OpenSSL 4.1 deprecates ASN1_STRING_length() and ASN1_STRING_set() in
 * favour of ASN1_STRING_get_length() (returns size_t) and
 * ASN1_STRING_set1_data() (takes size_t, no strlen() for len == -1).
 * The preprocessor cannot test whether a function is declared, so the
 * OpenSSL version is checked: both functions appeared in 4.1.
 *
 * ASN1_STRING_length() never returns a negative value (it returns the
 * length field, which ASN1_STRING_set() keeps non-negative), so the cast
 * to size_t loses nothing.
 */
# if !OPENSSL_VERSION_PREREQ(4, 1)
#  define ASN1_STRING_get_length(x) ((size_t)ASN1_STRING_length(x))
#  define ASN1_STRING_set1_data(str, data, len) \
    ASN1_STRING_set((str), (data), (int)(len))
# endif

#endif /* GOST_COMPAT_H */

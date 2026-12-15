/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * What source/encode/ (codecs.c) exports to the rest of the
 * provider. Declarations used only inside source/encode/ are in
 * source/encode/encode_local.h.
 * NOT part of the public API and not installed. Requires OpenSSL.
 */

#ifndef GOST_CODECS_H
#define GOST_CODECS_H

#include <openssl/x509.h>
#include <gost/ec.h>

/*
 * Encode the public key into an X509_PUBKEY (SubjectPublicKeyInfo) --
 * used by asymciphers/a_cipher.c and kem/kem.c for the ephemeral key.
 */
int gost_pub_encode_x509(X509_PUBKEY *pub, const GOST_KEY *key);

#endif /* GOST_CODECS_H */

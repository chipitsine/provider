/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * GOST R 34.10 key encoding/decoding (codecs.c) used by the
 * provider's encoders/decoders (encoder.c, decoder.c):
 * SubjectPublicKeyInfo, PKCS#8, algorithm parameters, text.
 * What the rest of the provider needs is in <gost/codecs.h>.
 */

#ifndef GOST_ENCODE_LOCAL_H
# define GOST_ENCODE_LOCAL_H

# include <openssl/bio.h>
# include <openssl/core.h>
# include <openssl/evp.h>
# include <openssl/x509.h>
# include <gost/provider.h>
# include <gost/ec.h>

/* Decoding: DER (read from a BIO) -> GOST_KEY */
GOST_KEY *gost_ec_pub_decode_bio(PROVIDER_CTX *, BIO *);
GOST_KEY *gost_ec_priv_decode_bio(PROVIDER_CTX *, BIO *);
GOST_KEY *gost_ec_param_decode_bio(PROVIDER_CTX *, BIO *, int nid);

/* Encoding: GOST_KEY -> DER */
int gost_ec_pub_encode_bio(const GOST_KEY *, BIO *);
PKCS8_PRIV_KEY_INFO *gost_ec_priv_encode_p8(const GOST_KEY *);
int gost_encrypt_p8_bio(BIO *out, PKCS8_PRIV_KEY_INFO *p8,
                        EVP_CIPHER *cipher, OSSL_LIB_CTX *libctx,
                        OSSL_PASSPHRASE_CALLBACK *cb, void *cbarg,
                        int pem);
int gost_ec_param_encode_bio(const GOST_KEY *, BIO *);

/* Text output */
int gost_ec_param_print(const GOST_KEY *, BIO *, int selection);

#endif /* GOST_ENCODE_LOCAL_H */

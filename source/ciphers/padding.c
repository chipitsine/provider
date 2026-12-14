/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Block padding for the GOST ciphers (EVP_PADDING_* types).
 */

#include <string.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <gost/crypto.h>

static int validate_padtype(int type, size_t blocksize)
{
    if (blocksize == 0)
        return 0;

    switch (type) {
    case EVP_PADDING_PKCS7:
    case EVP_PADDING_ANSI923:
    case EVP_PADDING_ISO10126:
        return blocksize < 256;
    default:
        return 1;
    }
}

/*
 * Pad one block in place.
 *
 * Parameters:
 *   block        - target block buffer
 *   blocksize    - cipher block size in bytes
 *   type         - one of EVP_PADDING_*
 *   datalen      - number of plaintext bytes currently stored in block
 *
 * Returns 1 on success, 0 on error.
 */
int gost_pad_block(unsigned char *block, size_t blocksize,
                   int type, size_t datalen)
{
    size_t padlen;

    if (block == NULL || datalen >= blocksize)
        return 0;

    if (!validate_padtype(type, blocksize))
        return 0;

    if (type == EVP_NO_PADDING) {
        return (datalen % blocksize) ? 0 : 1;
    }

    padlen = blocksize - datalen % blocksize;
    block += datalen;

    switch (type) {
    case EVP_PADDING_PKCS7:
        memset(block, (unsigned char)padlen, padlen);
        break;

    case EVP_PADDING_ISO7816_4:
        block[0] = 0x80;
        if (padlen > 1)
            memset(block + 1, 0, padlen - 1);
        break;

    case EVP_PADDING_ANSI923:
        if (padlen > 1)
            memset(block, 0, padlen - 1);
        block[padlen - 1] = (unsigned char)padlen;
        break;

    case EVP_PADDING_ISO10126:
        if (padlen > 1 && RAND_bytes(block, (int)(padlen - 1)) != 1)
            return 0;
        block[padlen - 1] = (unsigned char)padlen;
        break;

    case EVP_PADDING_ZERO:
        memset(block, 0, padlen);
        break;

    default:
        return 0; /* unknown padding type */
    }
    return 1;
}

static inline int memcheck(unsigned char *buf, unsigned char c, size_t len)
{
    size_t i;
    int val = 0;

    for (i = 0; i < len; i++) {
        val |= buf[i] ^ c;
    }
    return val == 0;
}

static int unpad_pkcs7(unsigned char *block, size_t blocksize, size_t *datalen)
{
    unsigned char pad = block[blocksize - 1];
    if (pad == 0 || pad > blocksize)
        return 0;

    if (memcheck(block + blocksize - pad, pad, pad)) {
        *datalen = blocksize - pad;
        return 1;
    }
    return 0;
}

static int unpad_iso7816_4(unsigned char *block, size_t blocksize, size_t *datalen)
{
    unsigned char *ptr = block + blocksize - 1;
    size_t i;

    for (i = 0; i < blocksize && *ptr == 0; i++)
        ptr--;
        
    if (*ptr != 0x80)
        return 0;

    *datalen = blocksize - 1 - i;
    return 1;
}

static int unpad_ansi923(unsigned char *block, size_t blocksize, size_t *datalen)
{
    unsigned char pad = block[blocksize - 1];
    if (pad == 0 || pad > blocksize)
        return 0;

    if (memcheck(block + blocksize - pad, 0, pad - 1)) {
        *datalen = blocksize - pad;
        return 1;
    }
    return 0;
}

static int unpad_iso10126(unsigned char *block, size_t blocksize, size_t *datalen)
{
    unsigned char pad = block[blocksize - 1];
    if (pad == 0 || pad > blocksize)
        return 0;

    *datalen = blocksize - pad;
    return 1;
}

/*
 * Unpad one block in place (the buffer contents are not modified).
 *
 * Parameters:
 *   block       - input block containing padded plaintext bytes
 *   blocksize   - cipher block size in bytes
 *   type        - one of EVP_PADDING_*
 *   datalen     - output length of plaintext bytes inside block
 *
 * Returns 1 on success, 0 on invalid padding or bad arguments.
 */
int gost_unpad_block(unsigned char *block, size_t blocksize,
                     int type, size_t *datalen)
{
    if (block == NULL || datalen == NULL)
        return 0;

    if (!validate_padtype(type, blocksize))
        return 0;

    switch (type) {
    case EVP_NO_PADDING:
        *datalen = blocksize;
        return 1;

    case EVP_PADDING_PKCS7:
        return unpad_pkcs7(block, blocksize, datalen);

    case EVP_PADDING_ISO7816_4:
        return unpad_iso7816_4(block, blocksize, datalen);

    case EVP_PADDING_ANSI923:
        return unpad_ansi923(block, blocksize, datalen);

    case EVP_PADDING_ISO10126:
        return unpad_iso10126(block, blocksize, datalen);

    case EVP_PADDING_ZERO:
        *datalen = blocksize;
        return 1;

    default:
        return 0; /* unknown padding type */
    }
}

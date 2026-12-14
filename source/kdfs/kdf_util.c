/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * OCTET_STRING byte-buffer helpers for source/kdfs/kdf.c.
 */

#include <string.h>
#include <openssl/crypto.h>
#include "kdf_local.h"

int OCTET_STRING_empty(OCTET_STRING *os)
{
    if (os == NULL)
        return 1;

    return os->data == NULL || os->length == 0;
}

int OCTET_STRING_set(OCTET_STRING *os, const unsigned char *data, size_t len)
{
    unsigned char *aux = NULL;

    if (os == NULL)
        return 0;

    if (len != 0) {
        if (data == NULL)
            return 0;

        aux = OPENSSL_memdup(data, len);
        if (aux == NULL)
            return 0;
    }

    OPENSSL_clear_free(os->data, os->length);
    os->data = aux;
    os->length = len;

    return 1;
}

int OCTET_STRING_set_string(OCTET_STRING *os, const char *str)
{
    if (os == NULL)
        return 0;
    
    if (str == NULL)
        return OCTET_STRING_set(os, NULL, 0);

    return OCTET_STRING_set(os, (const unsigned char *)str, strlen(str));
}

int OCTET_STRING_copy(OCTET_STRING *to, const OCTET_STRING *from)
{
    if (to == NULL || from == NULL)
        return 0;

    return OCTET_STRING_set(to, from->data, from->length);
}

void OCTET_STRING_cleanup(OCTET_STRING *os)
{
    if (os != NULL) {
        OPENSSL_clear_free(os->data, os->length);
        os->data = NULL;
        os->length = 0;
    }
}
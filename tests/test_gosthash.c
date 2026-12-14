/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on test_gosthash.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * Internals test (links gost_core directly, no provider needed):
 * GOST R 34.11-94 known-answer test.
 *
 * Ported from gost-engine's test_gosthash.c, which already cited
 * RFC 5831 (kept below). Deliberately does NOT go through the
 * public EVP digest ("md_gost94"/id-GostR3411-94): gost_digest.c
 * hardcodes GostR3411_94_CryptoProParamSet for that EVP_MD (see
 * GostR3411_94_init() in source/gost_digest.c), while the vectors
 * below are defined against GostR3411_94_TestParamSet -- using the
 * EVP digest here would silently compare against the wrong S-box
 * set and could either falsely fail or (worse) falsely pass if the
 * two parameter sets ever produced a colliding digest by accident.
 * Calling GOST_HASH_CTX_init_test() directly lets the parameter
 * set be pinned to what the RFC actually specifies.
 *
 * Reference: RFC 5831 "GOST R 34.11-94: Hash Function Algorithm
 * and Its Use with the Internet X.509 Public Key Infrastructure
 * Certificate and CRL Profile", section 7.3 (test vectors 7.3.1
 * and 7.3.2, both against the id-GostR3411-94-TestParamSet S-box).
 * Equivalent to ГОСТ Р 34.11-94 (since superseded by ГОСТ Р
 * 34.11-2012 "Стрибог", see test_gosthash2012.c).
 */

#include <stdio.h>
#include <string.h>

#include <gost/hash.h>

typedef unsigned char byte;

static void hexdump(FILE *f, const char *title, const unsigned char *s, int l)
{
    int n = 0;

    fprintf(f, "%s", title);
    for (; n < l; ++n) {
        if ((n % 16) == 0)
            fprintf(f, "\n%04x", n);
        fprintf(f, " %02x", s[n]);
    }
    fprintf(f, "\n");
}

/* All vectors in this file are against the RFC 4357 Test paramset. */
static int test(const byte *data, size_t data_len, const byte *expected_digest)
{
    int r;
    GOST_HASH_CTX *ctx;
    byte digest[32];

    ctx = GOST_HASH_CTX_new();
    if (ctx == NULL) {
        fprintf(stderr, "GOST_HASH_CTX_new failed\n");
        return 0;
    }

    r = GOST_HASH_CTX_init_test(ctx);
    if (r != 1) {
        fprintf(stderr, "GOST_HASH_CTX_init_test failed\n");
        GOST_HASH_CTX_free(ctx);
        return 0;
    }

    r = GOST_HASH_CTX_update(ctx, data, data_len);
    if (r != 1) {
        fprintf(stderr, "GOST_HASH_CTX_update failed\n");
        GOST_HASH_CTX_free(ctx);
        return 0;
    }

    r = GOST_HASH_CTX_final(ctx, digest, NULL, sizeof(digest));
    if (r != 1) {
        fprintf(stderr, "GOST_HASH_CTX_final failed\n");
        GOST_HASH_CTX_free(ctx);
        return 0;
    }

    GOST_HASH_CTX_free(ctx);

    if (memcmp(digest, expected_digest, sizeof(digest))) {
        hexdump(stdout, "Data to digest", data, data_len);
        hexdump(stdout, "Calculated digest", digest, sizeof(digest));
        hexdump(stdout, "Expected digest", expected_digest, sizeof(digest));
        fprintf(stderr, "Digest does not match expected value\n");
        return 0;
    }

    return 1;
}

static void revert(byte *buffer, size_t len)
{
    size_t i = 0;
    byte c;

    for (; i < len / 2; ++i) {
        c = buffer[i];
        buffer[i] = buffer[len - i - 1];
        buffer[len - i - 1] = c;
    }
}

int main(void)
{
    int ret = 1;
    int r = 0;

    /* RFC 5831 section 7.3.1 */
    byte rfc5831_7_3_1_m[] = {
        0x73, 0x65, 0x74, 0x79, 0x62, 0x20, 0x32, 0x33,
        0x3D, 0x68, 0x74, 0x67, 0x6E, 0x65, 0x6C, 0x20,
        0x2C, 0x65, 0x67, 0x61, 0x73, 0x73, 0x65, 0x6D,
        0x20, 0x73, 0x69, 0x20, 0x73, 0x69, 0x68, 0x54
    };

    byte rfc5831_7_3_1_h[] = {
        0xFA, 0xFF, 0x37, 0xA6, 0x15, 0xA8, 0x16, 0x69,
        0x1C, 0xFF, 0x3E, 0xF8, 0xB6, 0x8C, 0xA2, 0x47,
        0xE0, 0x95, 0x25, 0xF3, 0x9F, 0x81, 0x19, 0x83,
        0x2E, 0xB8, 0x19, 0x75, 0xD3, 0x66, 0xC4, 0xB1
    };

    /* RFC 5831 section 7.3.2 */
    byte rfc5831_7_3_2_m[] = {
        0x73, 0x65, 0x74, 0x79, 0x62, 0x20, 0x30, 0x35,
        0x20, 0x3D, 0x20, 0x68, 0x74, 0x67, 0x6E, 0x65,
        0x6C, 0x20, 0x73, 0x61, 0x68, 0x20, 0x65, 0x67,
        0x61, 0x73, 0x73, 0x65, 0x6D, 0x20, 0x6C, 0x61,
        0x6E, 0x69, 0x67, 0x69, 0x72, 0x6F, 0x20, 0x65,
        0x68, 0x74, 0x20, 0x65, 0x73, 0x6F, 0x70, 0x70,
        0x75, 0x53
    };

    byte rfc5831_7_3_2_h[] = {
        0x08, 0x52, 0xF5, 0x62, 0x3B, 0x89, 0xDD, 0x57,
        0xAE, 0xB4, 0x78, 0x1F, 0xE5, 0x4D, 0xF1, 0x4E,
        0xEA, 0xFB, 0xC1, 0x35, 0x06, 0x13, 0x76, 0x3A,
        0x0D, 0x77, 0x0A, 0xA6, 0x57, 0xBA, 0x1A, 0x47
    };

    revert(rfc5831_7_3_1_m, sizeof(rfc5831_7_3_1_m));
    revert(rfc5831_7_3_1_h, sizeof(rfc5831_7_3_1_h));
    r = test(rfc5831_7_3_1_m, sizeof(rfc5831_7_3_1_m), rfc5831_7_3_1_h);
    if (r != 1)
        goto exit_return;

    revert(rfc5831_7_3_2_m, sizeof(rfc5831_7_3_2_m));
    revert(rfc5831_7_3_2_h, sizeof(rfc5831_7_3_2_h));
    r = test(rfc5831_7_3_2_m, sizeof(rfc5831_7_3_2_m), rfc5831_7_3_2_h);
    if (r != 1)
        goto exit_return;

    ret = 0;
    printf("All tests passed!\n");

exit_return:
    return ret;
}

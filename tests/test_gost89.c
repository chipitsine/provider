/*
 * Copyright (c) 2005-2006 Cryptocom LTD
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on test_gost89.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * Internals test (links gost_core directly, no provider needed):
 * ACPKM key meshing for the "Magma" (GOST 28147-89 successor)
 * block cipher.
 *
 * Ported from gost-engine's test_gost89.c (upstream had no
 * normative reference in the file; added below).
 *
 * Reference: ACPKM key meshing is specified in
 * Р 1323565.1.017-2018 "Криптографические алгоритмы, сопутствующие
 * применению алгоритмов блочного шифрования" (also republished as
 * RFC 8645, "Re-keying Mechanisms for Symmetric Keys"), section on
 * the ACPKM key-meshing procedure applied to a 32-byte Magma/
 * GOST 28147-89 key. The test only carries a known-answer vector
 * for the first meshing step (K1 -> K2); K3/K4 are printed but not
 * checked against a fixed vector (no such vector was available in
 * the upstream test either) -- they still exercise that repeated
 * meshing does not crash or degenerate (e.g. K3 != K2, K4 != K3).
 *
 * The pool of key masks (test_mask_pool()): kboxinit() empties a pool
 * left over on the stack, masks are taken one by one and wiped from the
 * pool, several refills of the pool do not change the key schedule, and
 * a copied context does not share unused masks with the original.
 */

#include <string.h>
#include <stdio.h>
#include <gost/crypto.h>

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

static int mask_is_zero(const uint32_t *m)
{
    uint32_t acc = 0;
    int i;

    for (i = 0; i < 8; i++)
        acc |= m[i];
    return acc == 0;
}

static int test_mask_pool(const unsigned char *key)
{
    gost_ctx a, b;
    unsigned char buf[32];
    uint32_t prev[8];
    unsigned int i;
    int ret = 0;

    /* a context on the stack: kboxinit() must not trust its pool */
    memset(&a, 0xA5, sizeof(a));
    a.pool.left = 3;
    kboxinit(&a, &Gost28147_TC26ParamSetZ);
    if (a.pool.left != 0) {
        fprintf(stderr, "mask pool: kboxinit() left %u masks\n", a.pool.left);
        ret = 1;
    }

    /* three refills: every key set takes a fresh mask, the key is kept */
    memset(prev, 0, sizeof(prev));
    for (i = 0; i < 3 * GOST_MASK_POOL + 1; i++) {
        magma_key(&a, key);
        magma_get_key(&a, buf);
        if (memcmp(buf, key, 32) != 0) {
            fprintf(stderr, "mask pool: key %u not restored\n", i);
            ret = 1;
        }
        if (mask_is_zero(a.mask) || memcmp(prev, a.mask, sizeof(prev)) == 0) {
            fprintf(stderr, "mask pool: mask %u is not new\n", i);
            ret = 1;
        }
        if (a.pool.left >= GOST_MASK_POOL
            || !mask_is_zero(a.pool.masks + 8 * a.pool.left)) {
            fprintf(stderr, "mask pool: used mask %u kept in the pool\n", i);
            ret = 1;
        }
        memcpy(prev, a.mask, sizeof(prev));
    }

    /* ACPKM meshing through several refills gives the same keys */
    memset(&b, 0, sizeof(b));
    kboxinit(&b, &Gost28147_TC26ParamSetZ);
    magma_key(&b, key);
    for (i = 0; i < 2 * GOST_MASK_POOL + 3; i++) {
        unsigned char kb[32];

        acpkm_magma_key_meshing(&a);
        acpkm_magma_key_meshing(&b);
        magma_get_key(&a, buf);
        magma_get_key(&b, kb);
        if (memcmp(buf, kb, 32) != 0) {
            fprintf(stderr, "mask pool: meshing %u depends on the masks\n", i);
            ret = 1;
        }
    }

    /* a copy (dupctx) does not take the masks of the original */
    if (a.pool.left == 0)
        magma_key(&a, key);
    b = a;
    gost_ctx_forget_masks(&b);
    if (b.pool.left != 0) {
        fprintf(stderr, "mask pool: copy kept %u masks\n", b.pool.left);
        ret = 1;
    }
    magma_key(&a, key);
    magma_key(&b, key);
    if (memcmp(a.mask, b.mask, sizeof(a.mask)) == 0) {
        fprintf(stderr, "mask pool: copy took the mask of the original\n");
        ret = 1;
    }

    gost_destroy(&a);
    gost_destroy(&b);
    if (a.pool.left != 0 || !mask_is_zero(a.pool.masks)) {
        fprintf(stderr, "mask pool: gost_destroy() left masks\n");
        ret = 1;
    }
    if (ret == 0)
        printf("Mask pool: OK\n");
    return ret;
}

int main(void)
{
    int ret = 0;

    const unsigned char initial_key[] = {
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
    };

    /* K2 = ACPKM(K1), known-answer value from upstream gost-engine. */
    const unsigned char meshed_key[] = {
        0x86, 0x3E, 0xA0, 0x17, 0x84, 0x2C, 0x3D, 0x37,
        0x2B, 0x18, 0xA8, 0x5A, 0x28, 0xE2, 0x31, 0x7D,
        0x74, 0xBE, 0xFC, 0x10, 0x77, 0x20, 0xDE, 0x0C,
        0x9E, 0x8A, 0xB9, 0x74, 0xAB, 0xD0, 0x0C, 0xA0,
    };

    unsigned char buf[32], k2[32], k3[32];

    gost_ctx ctx;
    kboxinit(&ctx, &Gost28147_TC26ParamSetZ);
    magma_key(&ctx, initial_key);
    magma_get_key(&ctx, buf);

    hexdump(stdout, "Initial key", buf, 32);

    acpkm_magma_key_meshing(&ctx);
    magma_get_key(&ctx, buf);
    hexdump(stdout, "Meshed key - K2", buf, 32);

    if (memcmp(meshed_key, buf, 32)) {
        fprintf(stderr, "Magma meshing failed (K1 -> K2 KAT mismatch)\n");
        ret = 1;
    }
    memcpy(k2, buf, 32);

    acpkm_magma_key_meshing(&ctx);
    magma_get_key(&ctx, buf);
    hexdump(stdout, "Meshed key - K3", buf, 32);
    if (memcmp(k2, buf, 32) == 0) {
        fprintf(stderr, "Magma meshing failed (K3 did not change from K2)\n");
        ret = 1;
    }
    memcpy(k3, buf, 32);

    acpkm_magma_key_meshing(&ctx);
    magma_get_key(&ctx, buf);
    hexdump(stdout, "Meshed key - K4", buf, 32);
    if (memcmp(k3, buf, 32) == 0) {
        fprintf(stderr, "Magma meshing failed (K4 did not change from K3)\n");
        ret = 1;
    }

    ret |= test_mask_pool(initial_key);

    if (ret == 0)
        printf("All tests passed!\n");
    return ret;
}

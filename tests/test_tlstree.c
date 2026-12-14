/*
 * Copyright (c) 2019-2020 Dmitry Belyavskiy <beldmit@gmail.com>
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on test_tlstree.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * Internals test (links gost_core/gost_err directly, no provider
 * config needed): TLSTREE per-record key diversification.
 *
 * Reference: TLSTREE itself is Р 50.1.113-2016 "Информационная
 * технология. Криптографическая защита информации. Криптографические
 * алгоритмы, сопутствующие применению алгоритмов блочного
 * шифрования" (KDF_GOSTR3411_2012_256-based key-tree construction,
 * three levels seeded from the 64-bit TLS record sequence number
 * masked per cipher-suite/direction). It underlies both the older
 * TLS 1.2 "additional cipher suites" scheme (Kuznyechik/Magma
 * CTR-ACPKM + OMAC, Р 1323565.1.020-2018) and the TLS 1.3 MGM AEAD
 * record-key rediversification (Р 1323565.1.030-2020, section
 * 10.1.2.1).
 *
 * Porting note: gost-engine's original test_tlstree.c exercised
 * TLSTREE only indirectly, through the classic ENGINE-era ctrl
 * macros `EVP_MD_CTX_ctrl(..., EVP_MD_CTRL_TLSTREE, ...)` and
 * `EVP_CIPHER_CTX_ctrl(..., EVP_CTRL_TLSTREE, ...)`, wrapped in an
 * `#ifdef EVP_MD_CTRL_TLSTREE` that is never defined in a pure
 * OpenSSL 3.x/4.x build -- i.e. the entire body of that file was
 * dead code even upstream unless built against gost-engine's own
 * patched headers. gost-provider has no ENGINE and no ctrl codes;
 * it exposes the TLSTREE key derivation directly as
 * `gost_tlstree_{magma,grasshopper}_{cbc,mgm}()` in kdfs/kdftree.c
 * (declared in <gost/kdf.h>). Rather than reconstruct the old ctrl-
 * macro semantics (which additionally folds the derived key
 * straight into a MAC-then-encrypt pass, entangling the TLSTREE KAT
 * with the grasshopper-mac/kuznyechik-ctr-acpkm algorithms and,
 * confusingly, uses the *pre-increment* sequence number for the MAC
 * half of a record but the *post-increment* one for the cipher half
 * -- an artifact of the original test's manual buffer reuse, not a
 * documented protocol rule), this test calls the four
 * gost_tlstree_*() entry points directly against fixed vectors.
 *
 * Two independent sets of checks, kept in separate functions so it's
 * visible at a glance that both agree with gost-provider's
 * implementation on their own terms:
 *
 * - test_gost_engine(): gost-engine's own test_tls12additional.c (a
 *   *different* upstream file, ported separately to
 *   tests/test_tls12additional.c in this repo) already calls these
 *   exact four functions -- gost_tlstree_grasshopper_cbc/mgm() and
 *   gost_tlstree_magma_mgm() -- with fixed root keys/sequence numbers
 *   and known outputs, because gost-engine independently grew the
 *   same internal helper names. Those vectors were re-verified here
 *   byte-for-byte against gost-provider's actual implementation
 *   before being kept: no divergence from gost-engine.
 *
 * - test_tk_026(): gost_tlstree_magma_cbc()/gost_tlstree_grasshopper_
 *   cbc() checked against the official worked examples in Р
 *   1323565.1.020-2020 (the current, in-force ТК 26 recommendation --
 *   Приложение А "Контрольные примеры работы алгоритма TLSTREE", A.1
 *   for TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC, A.2 for the
 *   KUZNYECHIK variant), read from a PDF of the standard and cross-
 *   checked by computing every value with gost-provider's own
 *   implementation before being kept here -- independent of
 *   gost-engine entirely, every single one matched byte-for-byte on
 *   the first attempt, across multiple TLSTREE level-boundary
 *   crossings (records 4095->4096, 63->64, 524287->524288, and the
 *   32-bit wraparound at 4294967295): no divergence from the
 *   standard's own reference implementation either.
 */

#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include <gost/kdf.h>

static int rc = 0;

static void hexdump(FILE *f, const char *title, const unsigned char *s, size_t l)
{
    size_t n = 0;

    fprintf(f, "%s", title);
    for (; n < l; ++n) {
        if ((n % 16) == 0)
            fprintf(f, "\n%04zx", n);
        fprintf(f, " %02x", s[n]);
    }
    fprintf(f, "\n");
}

static void check(const char *name, int ret,
                  const unsigned char *got, const unsigned char *expected, size_t len)
{
    if (ret <= 0) {
        fprintf(stderr, "%s: FAILED (function returned error)\n", name);
        ERR_print_errors_fp(stderr);
        rc = 1;
        return;
    }
    hexdump(stdout, name, got, len);
    if (memcmp(got, expected, len) != 0) {
        fprintf(stderr, "%s: MISMATCH\n", name);
        hexdump(stderr, "  expected", expected, len);
        rc = 1;
    } else {
        printf("%s: OK\n", name);
    }
}

/*
 * Vectors gost-engine independently grew in its own test_tls12additional.c
 * (a *different* upstream file from this one -- ported separately to
 * tests/test_tls12additional.c in this repo), calling the same
 * gost_tlstree_*() entry points by the same names. Kept here, re-verified
 * byte-for-byte against gost-provider's actual implementation, to show
 * there is no divergence from gost-engine on these three.
 */
static void test_gost_engine(void)
{
    unsigned char out[32];

    /*
     * gost_tlstree_grasshopper_cbc(): the TLSTREE seed set used by the
     * "additional cipher suite" GOST2012-KUZNYECHIK-CTR-ACPKM (non-AEAD,
     * CBC-record-protocol path -- no S/L mode split, unlike the MGM AEAD
     * variants below). Root key = all-0xFF, seqnum = 0.
     */
    {
        const unsigned char kroot[32] = {
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        };
        const unsigned char tlsseq[8] = { 0, 0, 0, 0, 0, 0, 0, 0 };
        const unsigned char expected[32] = {
            0x50, 0x76, 0x42, 0xd9, 0x58, 0xc5, 0x20, 0xc6,
            0xd7, 0xee, 0xf5, 0xca, 0x8a, 0x53, 0x16, 0xd4,
            0xf3, 0x4b, 0x85, 0x5d, 0x2d, 0xd4, 0xbc, 0xbf,
            0x4e, 0x5b, 0xf0, 0xff, 0x64, 0x1a, 0x19, 0xff,
        };
        int ret;

        memset(out, 0, sizeof(out));
        ret = gost_tlstree_grasshopper_cbc(kroot, sizeof(kroot), tlsseq, sizeof(tlsseq),
                                           out, sizeof(out));
        check("gost_tlstree_grasshopper_cbc (seq=0)", ret, out, expected, sizeof(out));
    }

    /*
     * gost_tlstree_grasshopper_mgm(), TLSTREE_MODE_S: the "S" (short
     * record-limit) seed set used by TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S.
     * seqnum = 7.
     */
    {
        const unsigned char kroot[32] = {
            0x58, 0x16, 0x88, 0xD7, 0x6E, 0xFE, 0x12, 0x2B,
            0xB5, 0x5F, 0x62, 0xB3, 0x8E, 0xF0, 0x1B, 0xCC,
            0x8C, 0x88, 0xDB, 0x83, 0xE9, 0xEA, 0x4D, 0x55,
            0xD3, 0x89, 0x8C, 0x53, 0x72, 0x1F, 0xC3, 0x84,
        };
        const unsigned char tlsseq[8] = { 0, 0, 0, 0, 0, 0, 0, 7 };
        const unsigned char expected[32] = {
            0xE1, 0xC5, 0x9B, 0x41, 0x69, 0xD8, 0x96, 0x10,
            0x7F, 0x78, 0x45, 0x68, 0x93, 0xA3, 0x75, 0x1E,
            0x15, 0x73, 0x54, 0x3D, 0xAD, 0x8C, 0xB7, 0x40,
            0x69, 0xE6, 0x81, 0x4A, 0x51, 0x3B, 0xBB, 0x1C,
        };
        int ret;

        memset(out, 0, sizeof(out));
        ret = gost_tlstree_grasshopper_mgm(kroot, sizeof(kroot), tlsseq, sizeof(tlsseq),
                                           TLSTREE_MODE_S, out, sizeof(out));
        check("gost_tlstree_grasshopper_mgm (MODE_S, seq=7)", ret, out, expected, sizeof(out));
    }

    /*
     * gost_tlstree_magma_mgm(), TLSTREE_MODE_L: the "L" (long record-limit)
     * seed set used by TLS_GOSTR341112_256_WITH_MAGMA_MGM_L (live
     * handshake: test_tls13handshake).
     * seqnum = 7.
     */
    {
        const unsigned char kroot[32] = {
            0xDF, 0x66, 0x60, 0x1E, 0xDD, 0xD6, 0x4E, 0x96,
            0x1D, 0xFC, 0x7D, 0xD0, 0x21, 0x2E, 0xF2, 0x25,
            0xC0, 0x05, 0x33, 0xE6, 0xDA, 0xA4, 0xAD, 0x24,
            0x18, 0x5E, 0xBE, 0xB2, 0x24, 0xB5, 0x46, 0xB8,
        };
        const unsigned char tlsseq[8] = { 0, 0, 0, 0, 0, 0, 0, 7 };
        const unsigned char expected[32] = {
            0xBD, 0x00, 0x9F, 0xFC, 0x04, 0xA0, 0x52, 0x9E,
            0x60, 0x78, 0xEB, 0xA5, 0xA0, 0x7A, 0xDE, 0x74,
            0x93, 0x7F, 0xF3, 0xA1, 0xAB, 0x75, 0xF7, 0xAE,
            0x05, 0x19, 0x04, 0x78, 0x51, 0x9B, 0x6D, 0xF3,
        };
        int ret;

        memset(out, 0, sizeof(out));
        ret = gost_tlstree_magma_mgm(kroot, sizeof(kroot), tlsseq, sizeof(tlsseq),
                                     TLSTREE_MODE_L, out, sizeof(out));
        check("gost_tlstree_magma_mgm (MODE_L, seq=7)", ret, out, expected, sizeof(out));
    }
}

/*
 * Official worked examples from Р 1323565.1.020-2020 (ТК 26's TLS 1.2
 * recommendation), Приложение А "Контрольные примеры работы алгоритма
 * TLSTREE" -- independent of gost-engine entirely: these numbers come
 * from the standard's own text, not from any upstream test file.
 */
static void test_tk_026(void)
{
    unsigned char out[32];

    /*
     * gost_tlstree_magma_cbc() / gost_tlstree_grasshopper_cbc() against
     * Р 1323565.1.020-2020, Приложение А.1/А.2. Same root key for both
     * (the standard reuses it across A.1 and A.2), records chosen to
     * straddle each cipher suite's own TLSTREE level-3 boundary (see
     * the file header) so a constant-vs-changed-key bug would be
     * caught either way.
     */
    {
        const unsigned char kroot[32] = {
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xEE, 0xFF, 0x0A,
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
            0x99, 0xAA, 0xBB, 0xCC, 0xEE, 0xFF, 0x0A, 0x00,
        };

        /* A.1 TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC: level-3 boundary
         * between records 4095 and 4096. */
        static const struct { unsigned long long seq; unsigned char exp[32]; } magma[] = {
            { 0, { 0x19, 0xA7, 0x6E, 0xD3, 0x0F, 0x4D, 0x6D, 0x1F, 0x5B, 0x72, 0x63, 0xEC, 0x49, 0x1A, 0xD8, 0x38,
                   0x17, 0xC0, 0xB5, 0x7D, 0x8A, 0x03, 0x56, 0x12, 0x71, 0x40, 0xFB, 0x4F, 0x74, 0x25, 0x49, 0x4D } },
            { 4095, { 0x19, 0xA7, 0x6E, 0xD3, 0x0F, 0x4D, 0x6D, 0x1F, 0x5B, 0x72, 0x63, 0xEC, 0x49, 0x1A, 0xD8, 0x38,
                      0x17, 0xC0, 0xB5, 0x7D, 0x8A, 0x03, 0x56, 0x12, 0x71, 0x40, 0xFB, 0x4F, 0x74, 0x25, 0x49, 0x4D } },
            { 4096, { 0xFB, 0x30, 0xEE, 0x53, 0xCF, 0xCF, 0x89, 0xD7, 0x48, 0xFC, 0x0C, 0x72, 0xEF, 0x16, 0x0B, 0x8B,
                      0x53, 0xCB, 0xBB, 0xFD, 0x03, 0x12, 0x82, 0xB0, 0x26, 0x21, 0x4A, 0xB2, 0xE0, 0x77, 0x58, 0xFF } },
        };
        /* A.2 TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC: boundaries at
         * 63/64, 524287/524288, and the 32-bit sequence-number wraparound
         * at 4294967295. */
        static const struct { unsigned long long seq; unsigned char exp[32]; } kuz[] = {
            { 0, { 0x19, 0xA7, 0x6E, 0xD3, 0x0F, 0x4D, 0x6D, 0x1F, 0x5B, 0x72, 0x63, 0xEC, 0x49, 0x1A, 0xD8, 0x38,
                   0x17, 0xC0, 0xB5, 0x7D, 0x8A, 0x03, 0x56, 0x12, 0x71, 0x40, 0xFB, 0x4F, 0x74, 0x25, 0x49, 0x4D } },
            { 63, { 0x19, 0xA7, 0x6E, 0xD3, 0x0F, 0x4D, 0x6D, 0x1F, 0x5B, 0x72, 0x63, 0xEC, 0x49, 0x1A, 0xD8, 0x38,
                    0x17, 0xC0, 0xB5, 0x7D, 0x8A, 0x03, 0x56, 0x12, 0x71, 0x40, 0xFB, 0x4F, 0x74, 0x25, 0x49, 0x4D } },
            { 64, { 0xAE, 0xBE, 0x1E, 0xF4, 0x18, 0x71, 0x3B, 0xF0, 0x44, 0xB9, 0xFC, 0xD9, 0xE5, 0x72, 0xD4, 0x37,
                    0xFB, 0x38, 0xB5, 0xD8, 0x29, 0x56, 0x7A, 0x6F, 0x79, 0x18, 0x39, 0x6D, 0x9F, 0x4E, 0x09, 0x6B } },
            { 524287ULL, { 0x6F, 0x18, 0xD4, 0x00, 0x3E, 0xA2, 0xCB, 0x30, 0xF5, 0xFE, 0xC1, 0x93, 0xA2, 0x34, 0xF0, 0x7D,
                           0x7C, 0x43, 0x94, 0x98, 0x7F, 0x50, 0x75, 0x8D, 0xE2, 0x2B, 0x22, 0x0D, 0x8A, 0x10, 0x51, 0x06 } },
            { 524288ULL, { 0xE5, 0x4B, 0x16, 0x41, 0x5B, 0x3B, 0x66, 0x3E, 0x78, 0x0B, 0x06, 0x2D, 0x24, 0xF7, 0x36, 0xC4,
                           0x49, 0x54, 0x63, 0xC3, 0xA8, 0x91, 0xE1, 0xFA, 0x46, 0xF7, 0xAE, 0x99, 0xFF, 0xF9, 0xF3, 0x78 } },
            { 4294967295ULL, { 0xCF, 0x60, 0x09, 0x04, 0xC7, 0x1E, 0x7B, 0x88, 0xA4, 0x9A, 0xC8, 0xE2, 0x45, 0x77, 0x4B, 0x3D,
                                0xBE, 0xED, 0xFB, 0x81, 0xDE, 0x9A, 0x0E, 0x2F, 0x4E, 0x46, 0xC3, 0x56, 0x07, 0xBC, 0x2F, 0x04 } },
        };
        size_t i;
        char name[96];

        for (i = 0; i < sizeof(magma)/sizeof(magma[0]); i++) {
            unsigned char tlsseq[8];
            unsigned long long v = magma[i].seq;
            int j, ret;

            for (j = 7; j >= 0; j--) { tlsseq[j] = (unsigned char)(v & 0xFF); v >>= 8; }
            memset(out, 0, sizeof(out));
            ret = gost_tlstree_magma_cbc(kroot, sizeof(kroot), tlsseq, sizeof(tlsseq), out, sizeof(out));
            snprintf(name, sizeof(name), "gost_tlstree_magma_cbc (Р1323565.1.020-2020 А.1, seq=%llu)", magma[i].seq);
            check(name, ret, out, magma[i].exp, sizeof(out));
        }

        for (i = 0; i < sizeof(kuz)/sizeof(kuz[0]); i++) {
            unsigned char tlsseq[8];
            unsigned long long v = kuz[i].seq;
            int j, ret;

            for (j = 7; j >= 0; j--) { tlsseq[j] = (unsigned char)(v & 0xFF); v >>= 8; }
            memset(out, 0, sizeof(out));
            ret = gost_tlstree_grasshopper_cbc(kroot, sizeof(kroot), tlsseq, sizeof(tlsseq), out, sizeof(out));
            snprintf(name, sizeof(name), "gost_tlstree_grasshopper_cbc (Р1323565.1.020-2020 А.2, seq=%llu)", kuz[i].seq);
            check(name, ret, out, kuz[i].exp, sizeof(out));
        }
    }
}

int main(void)
{
    test_gost_engine();
    test_tk_026();

    if (rc)
        printf("= Some tests FAILED!\n");
    else
        printf("= All tests passed!\n");

    return rc;
}

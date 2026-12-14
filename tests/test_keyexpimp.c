/*
 * Copyright (c) 2019-2020 Dmitry Belyavskiy <beldmit@gmail.com>
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on test_keyexpimp.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * Internals test (links gost_core/gost_err directly, no provider
 * config): the GOST-2018 key-transport primitives implemented in
 * source/asymciphers/keyexpimp.c and source/kdfs/kdftree.c --
 *
 *   gost_kdftree2012_256()  -- the KDF_TREE_GOSTR3411_2012_256
 *     tree construction over HMAC_GOSTR3411_2012_256, defined in
 *     Р 50.1.113-2016 "Криптографические алгоритмы, сопутствующие
 *     применению алгоритмов электронной цифровой подписи и функции
 *     хэширования", section 4.5 (KDF_GOSTR3411_2012_256, the
 *     single-block case with R=1/L=256, is section 4.4). RFC 7836
 *     Appendix B republishes the KDF_GOSTR3411_2012_256 vector.
 *
 *   gost_kexp15()/gost_kimp15() -- the KExp15/KImp15 key export/
 *     import wrap used for GOST-2018 key transport, defined in
 *     Р 1323565.1.020-2018 "...протокол безопасности транспортного
 *     уровня (TLS 1.2)", section 6.4.5, on top of the KEG export-
 *     key derivation and a "magma-ctr"/"kuznyechik-ctr" cipher
 *     (per-scheme MAC/nonce lengths from the GOST_keyexp_scheme
 *     table in asymciphers/keyexpimp.c).
 *
 * Test vectors: Р 50.1.113-2016 Appendix A publishes a worked
 * KDF_TREE_GOSTR3411_2012_256 example (K_in, label, seed, R=1,
 * L=512 -> K1||K2); it is reproduced here. That exact vector, plus
 * a matching KExp15/KImp15 "magma-ctr"/"magma-mac" worked example
 * (shared key, cipher key, MAC key, IV -> 40-byte export blob), is
 * independently confirmed by gost-engine's own
 * test_tls12additional.c (upstream reference project), which calls
 * the identically-signatured gost_kexp15()/gost_kimp15()/
 * gost_kdftree2012_256() with these same inputs and outputs -- so
 * both vectors are used here as genuine KATs rather than only a
 * round-trip/self-consistency check. No published KAT was located
 * for the "kuznyechik-ctr"/"grasshopper-mac" KExp15/KImp15 variant,
 * so that scheme is instead covered by an export/import round-trip
 * plus a tamper-detection check (flipped ciphertext byte -> MAC
 * verification failure on import), per the task's fallback plan.
 */

#include <stdio.h>
#include <string.h>
#include <openssl/obj_mac.h>

#include <gost/kdf.h>
#include <gost/keyexpimp.h>
#include <gost/provider.h>

static void hexdump(FILE *f, const char *title, const unsigned char *s, size_t l)
{
    size_t n = 0;

    fprintf(f, "%s", title);
    for (; n < l; ++n) {
        if ((n % 16) == 0)
            fprintf(f, "\n%04x", (unsigned int)n);
        fprintf(f, " %02x", s[n]);
    }
    fprintf(f, "\n");
}

static int expect_mem_eq(const char *name, const unsigned char *got,
                          const unsigned char *want, size_t len)
{
    if (memcmp(got, want, len) != 0) {
        fprintf(stderr, "FAILED: %s: mismatch\n", name);
        hexdump(stdout, "  got:      ", got, len);
        hexdump(stdout, "  expected: ", want, len);
        return 1;
    }
    printf("passed: %s\n", name);
    return 0;
}

/*
 * KDF_TREE_GOSTR3411_2012_256, KAT from Р 50.1.113-2016 Appendix A
 * ("12) Алгоритм диверсификации KDF_TREE_GOSTR3411_2012_256"),
 * L = 512, R = 1. Also used verbatim by gost-engine's
 * test_tls12additional.c ("KDF TREE").
 */
static int test_kdftree(void)
{
    static const unsigned char key[32] = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
    };
    static const unsigned char label[] = { 0x26, 0xBD, 0xB8, 0x78 };
    static const unsigned char seed[] = {
        0xAF, 0x21, 0x43, 0x41, 0x45, 0x65, 0x63, 0x78
    };
    /* K1 || K2 */
    static const unsigned char etalon[64] = {
        0x22, 0xB6, 0x83, 0x78, 0x45, 0xC6, 0xBE, 0xF6,
        0x5E, 0xA7, 0x16, 0x72, 0xB2, 0x65, 0x83, 0x10,
        0x86, 0xD3, 0xC7, 0x6A, 0xEB, 0xE6, 0xDA, 0xE9,
        0x1C, 0xAD, 0x51, 0xD8, 0x3F, 0x79, 0xD1, 0x6B,
        0x07, 0x4C, 0x93, 0x30, 0x59, 0x9D, 0x7F, 0x8D,
        0x71, 0x2F, 0xCA, 0x54, 0x39, 0x2F, 0x4D, 0xDD,
        0xE9, 0x37, 0x51, 0x20, 0x6B, 0x35, 0x84, 0xC8,
        0xF4, 0x3F, 0x9E, 0x6D, 0xC5, 0x15, 0x31, 0xF9
    };
    unsigned char out[64], out2[64];
    unsigned char bad_seed[sizeof(seed)];
    unsigned char bad_label[sizeof(label)];
    int ret = 0;

    if (!gost_kdftree2012_256(key, sizeof(key), label, sizeof(label),
                               seed, sizeof(seed), 1, out, sizeof(out))) {
        fprintf(stderr, "FAILED: KDF_TREE: gost_kdftree2012_256() returned error\n");
        return 1;
    }
    ret |= expect_mem_eq("KDF_TREE KAT (Р 50.1.113-2016 A, R=1, L=512)",
                          out, etalon, sizeof(etalon));

    /* Determinism: same inputs -> same output. */
    memset(out2, 0, sizeof(out2));
    if (!gost_kdftree2012_256(key, sizeof(key), label, sizeof(label),
                               seed, sizeof(seed), 1, out2, sizeof(out2))) {
        fprintf(stderr, "FAILED: KDF_TREE determinism: second call errored\n");
        ret = 1;
    } else {
        ret |= expect_mem_eq("KDF_TREE determinism", out2, out, sizeof(out));
    }

    /* Domain separation: a different seed must change the output. */
    memcpy(bad_seed, seed, sizeof(seed));
    bad_seed[0] ^= 0x01;
    memset(out2, 0, sizeof(out2));
    if (!gost_kdftree2012_256(key, sizeof(key), label, sizeof(label),
                               bad_seed, sizeof(bad_seed), 1, out2, sizeof(out2))) {
        fprintf(stderr, "FAILED: KDF_TREE domain separation (seed): call errored\n");
        ret = 1;
    } else if (memcmp(out2, etalon, sizeof(etalon)) == 0) {
        fprintf(stderr, "FAILED: KDF_TREE domain separation (seed): output did not change\n");
        ret = 1;
    } else {
        printf("passed: KDF_TREE domain separation (seed)\n");
    }

    /* Domain separation: a different label must change the output. */
    memcpy(bad_label, label, sizeof(label));
    bad_label[0] ^= 0x01;
    memset(out2, 0, sizeof(out2));
    if (!gost_kdftree2012_256(key, sizeof(key), bad_label, sizeof(bad_label),
                               seed, sizeof(seed), 1, out2, sizeof(out2))) {
        fprintf(stderr, "FAILED: KDF_TREE domain separation (label): call errored\n");
        ret = 1;
    } else if (memcmp(out2, etalon, sizeof(etalon)) == 0) {
        fprintf(stderr, "FAILED: KDF_TREE domain separation (label): output did not change\n");
        ret = 1;
    } else {
        printf("passed: KDF_TREE domain separation (label)\n");
    }

    /*
     * KDF_GOSTR3411_2012_256 (Р 50.1.113-2016 4.4) is the R=1/L=256
     * special case of KDF_TREE (single 32-byte block). Its block MAC
     * input includes the *requested total length* encoded as a
     * big-endian field, so it is NOT simply K1 of the L=512 output
     * above (which encodes 512 instead of 256 bits there) -- verify
     * it separately against its own KAT (same key/label/seed, L=256;
     * also republished in RFC 7836 Appendix B).
     */
    {
        static const unsigned char kdf256_etalon[32] = {
            0xa1, 0xaa, 0x5f, 0x7d, 0xe4, 0x02, 0xd7, 0xb3,
            0xd3, 0x23, 0xf2, 0x99, 0x1c, 0x8d, 0x45, 0x34,
            0x01, 0x31, 0x37, 0x01, 0x0a, 0x83, 0x75, 0x4f,
            0xd0, 0xaf, 0x6d, 0x7c, 0xd4, 0x92, 0x2e, 0xd9,
        };
        unsigned char out32[32];

        if (!gost_kdftree2012_256(key, sizeof(key), label, sizeof(label),
                                   seed, sizeof(seed), 1, out32, sizeof(out32))) {
            fprintf(stderr, "FAILED: KDF_GOSTR3411_2012_256: call errored\n");
            ret = 1;
        } else {
            ret |= expect_mem_eq("KDF_GOSTR3411_2012_256 KAT (Р 50.1.113-2016 A / RFC 7836 B)",
                                  out32, kdf256_etalon, sizeof(kdf256_etalon));
        }
    }

    /* Argument validation: outlen must be a multiple of 32. */
    if (gost_kdftree2012_256(key, sizeof(key), label, sizeof(label),
                              seed, sizeof(seed), 1, out, 33)) {
        fprintf(stderr, "FAILED: KDF_TREE accepted a non-multiple-of-32 outlen\n");
        ret = 1;
    } else {
        printf("passed: KDF_TREE rejects outlen not a multiple of 32\n");
    }

    /* Argument validation: representation must be in [1, 4]. */
    if (gost_kdftree2012_256(key, sizeof(key), label, sizeof(label),
                              seed, sizeof(seed), 0, out, sizeof(out))
        || gost_kdftree2012_256(key, sizeof(key), label, sizeof(label),
                                 seed, sizeof(seed), 5, out, sizeof(out))) {
        fprintf(stderr, "FAILED: KDF_TREE accepted an out-of-range representation\n");
        ret = 1;
    } else {
        printf("passed: KDF_TREE rejects representation outside [1,4]\n");
    }

    return ret;
}

/*
 * KExp15/KImp15 over "magma-ctr"/"magma-mac" (GOST_keyexp_scheme entry
 * with mac_len=8, nonce_len=4). KAT from gost-engine's test_tls12additional.c
 * ("Magma key export"/"Magma key import"), which exercises the identical
 * gost_kexp15()/gost_kimp15() primitives (this repo has no ENGINE, but the
 * primitives and their signatures are shared with gost-engine's
 * gost_keyexpimp.c almost verbatim).
 */
static int test_kexp_kimp_magma(void)
{
    static const unsigned char shared_key[32] = {
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
    };
    static const unsigned char cipher_key[32] = {
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
        0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
    };
    static const unsigned char mac_key[32] = {
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
    };
    static const unsigned char iv[4] = { 0x67, 0xBE, 0xD6, 0x54 };
    static const unsigned char etalon_export[40] = {
        0xCF, 0xD5, 0xA1, 0x2D, 0x5B, 0x81, 0xB6, 0xE1,
        0xE9, 0x9C, 0x91, 0x6D, 0x07, 0x90, 0x0C, 0x6A,
        0xC1, 0x27, 0x03, 0xFB, 0x3A, 0xBD, 0xED, 0x55,
        0x56, 0x7B, 0xF3, 0x74, 0x2C, 0x89, 0x9C, 0x75,
        0x5D, 0xAF, 0xE7, 0xB4, 0x2E, 0x3A, 0x8B, 0xD9
    };
    unsigned char export_buf[40];
    unsigned char imported[32];
    unsigned char tampered[40];
    size_t outlen;
    int ret = 0;

    outlen = sizeof(export_buf);
    if (!gost_kexp15(shared_key, sizeof(shared_key),
                      NID_magma_ctr, cipher_key,
                      NID_magma_mac, mac_key,
                      iv, sizeof(iv), export_buf, &outlen)) {
        fprintf(stderr, "FAILED: magma KExp15: gost_kexp15() returned error\n");
        return 1;
    }
    if (outlen != sizeof(etalon_export)) {
        fprintf(stderr, "FAILED: magma KExp15: outlen %zu != expected %zu\n",
                outlen, sizeof(etalon_export));
        ret = 1;
    }
    ret |= expect_mem_eq("KExp15 KAT (magma-ctr/magma-mac)",
                          export_buf, etalon_export, sizeof(etalon_export));

    if (!gost_kimp15(export_buf, sizeof(export_buf),
                      NID_magma_ctr, cipher_key,
                      NID_magma_mac, mac_key,
                      iv, sizeof(iv), imported)) {
        fprintf(stderr, "FAILED: magma KImp15: gost_kimp15() returned error\n");
        return 1;
    }
    ret |= expect_mem_eq("KImp15 KAT (magma-ctr/magma-mac) recovers shared key",
                          imported, shared_key, sizeof(shared_key));

    /* Round trip on the KAT's own export blob: import(export(shared)) == shared. */
    outlen = sizeof(export_buf);
    memset(export_buf, 0, sizeof(export_buf));
    if (!gost_kexp15(shared_key, sizeof(shared_key),
                      NID_magma_ctr, cipher_key,
                      NID_magma_mac, mac_key,
                      iv, sizeof(iv), export_buf, &outlen)
        || !gost_kimp15(export_buf, outlen,
                         NID_magma_ctr, cipher_key,
                         NID_magma_mac, mac_key,
                         iv, sizeof(iv), imported)) {
        fprintf(stderr, "FAILED: magma KExp15/KImp15 round trip: a call errored\n");
        ret = 1;
    } else {
        ret |= expect_mem_eq("magma KExp15/KImp15 round trip", imported, shared_key,
                              sizeof(shared_key));
    }

    /* Tamper detection: flipping a ciphertext/MAC byte must make import fail. */
    memcpy(tampered, etalon_export, sizeof(tampered));
    tampered[0] ^= 0x01;
    if (gost_kimp15(tampered, sizeof(tampered),
                     NID_magma_ctr, cipher_key,
                     NID_magma_mac, mac_key,
                     iv, sizeof(iv), imported)) {
        fprintf(stderr, "FAILED: magma KImp15 accepted a tampered blob (ciphertext byte)\n");
        ret = 1;
    } else {
        printf("passed: magma KImp15 rejects a tampered blob (ciphertext byte)\n");
    }

    memcpy(tampered, etalon_export, sizeof(tampered));
    tampered[sizeof(tampered) - 1] ^= 0x01; /* last byte falls in the encrypted MAC */
    if (gost_kimp15(tampered, sizeof(tampered),
                     NID_magma_ctr, cipher_key,
                     NID_magma_mac, mac_key,
                     iv, sizeof(iv), imported)) {
        fprintf(stderr, "FAILED: magma KImp15 accepted a tampered blob (mac byte)\n");
        ret = 1;
    } else {
        printf("passed: magma KImp15 rejects a tampered blob (mac byte)\n");
    }

    /* Wrong MAC key must also be rejected. */
    {
        unsigned char wrong_mac_key[32];

        memcpy(wrong_mac_key, mac_key, sizeof(mac_key));
        wrong_mac_key[0] ^= 0x01;
        if (gost_kimp15(etalon_export, sizeof(etalon_export),
                         NID_magma_ctr, cipher_key,
                         NID_magma_mac, wrong_mac_key,
                         iv, sizeof(iv), imported)) {
            fprintf(stderr, "FAILED: magma KImp15 accepted a wrong MAC key\n");
            ret = 1;
        } else {
            printf("passed: magma KImp15 rejects a wrong MAC key\n");
        }
    }

    return ret;
}

/*
 * KExp15/KImp15 over "kuznyechik-ctr"/"grasshopper-mac"
 * (GOST_keyexp_scheme entry with mac_len=16, nonce_len=8). No published
 * KAT was located for this variant, so it is covered by an export/import
 * round trip plus tamper detection, per the task's documented fallback
 * plan.
 */
static int test_kexp_kimp_grasshopper_roundtrip(void)
{
    static const unsigned char shared_key[32] = {
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00,
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
    };
    static const unsigned char cipher_key[32] = {
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
    };
    static const unsigned char mac_key[32] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, 0x88,
        0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00,
    };
    static const unsigned char iv[8] = {
        0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0
    };
    unsigned char export_buf[GOST_CEK_LEN + GOST_KEXP15_MAX_MAC_LEN];
    unsigned char imported[32];
    unsigned char tampered[sizeof(export_buf)];
    size_t outlen = sizeof(export_buf);
    int ret = 0;

    if (!gost_kexp15(shared_key, sizeof(shared_key),
                      NID_grasshopper_ctr, cipher_key,
                      NID_grasshopper_mac, mac_key,
                      iv, sizeof(iv), export_buf, &outlen)) {
        fprintf(stderr, "FAILED: grasshopper KExp15: gost_kexp15() returned error\n");
        return 1;
    }
    if (outlen != sizeof(shared_key) + 16 /* GOST_KEXP15_MAX_MAC_LEN */) {
        fprintf(stderr, "FAILED: grasshopper KExp15: unexpected outlen %zu\n", outlen);
        ret = 1;
    }
    /* Export must not just echo the plaintext shared key back out. */
    if (memcmp(export_buf, shared_key, sizeof(shared_key)) == 0) {
        fprintf(stderr, "FAILED: grasshopper KExp15: export blob leaks plaintext shared key\n");
        ret = 1;
    }

    if (!gost_kimp15(export_buf, outlen,
                      NID_grasshopper_ctr, cipher_key,
                      NID_grasshopper_mac, mac_key,
                      iv, sizeof(iv), imported)) {
        fprintf(stderr, "FAILED: grasshopper KImp15: gost_kimp15() returned error\n");
        return 1;
    }
    ret |= expect_mem_eq("grasshopper KExp15/KImp15 round trip", imported, shared_key,
                          sizeof(shared_key));

    memcpy(tampered, export_buf, sizeof(tampered));
    tampered[sizeof(tampered) - 1] ^= 0x01;
    if (gost_kimp15(tampered, outlen,
                     NID_grasshopper_ctr, cipher_key,
                     NID_grasshopper_mac, mac_key,
                     iv, sizeof(iv), imported)) {
        fprintf(stderr, "FAILED: grasshopper KImp15 accepted a tampered blob\n");
        ret = 1;
    } else {
        printf("passed: grasshopper KImp15 rejects a tampered blob\n");
    }

    return ret;
}

int main(void)
{
    int ret = 0;

    ret |= test_kdftree();
    ret |= test_kexp_kimp_magma();
    ret |= test_kexp_kimp_grasshopper_roundtrip();

    if (ret)
        fprintf(stderr, "= Some tests FAILED!\n");
    else
        printf("All tests passed!\n");
    return ret;
}

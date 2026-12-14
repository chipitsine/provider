/*
 * Copyright (c) 2012 Crypto-Pro, Ltd., Serguei E. Leontiev,
 *                    lse@cryptopro.ru
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on test_gost2814789.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * Internals test (links gost_core/gost_err directly, no provider
 * needed): known-answer tests for the legacy GOST 28147-89 block
 * cipher (ECB, CFB) and its "imitovstavka" MAC, ported from
 * gost-engine's test_gost2814789.c.
 *
 * -- Why internals style, not EVP --
 * gost-provider's public "gost89-cfb"/"gost89-cnt" EVP ciphers
 * default to a fixed S-box parameter set (see
 * get_encryption_params() in source/ciphers/cipher.c) and the S-box CAN
 * be overridden per-EVP_CIPHER_CTX via the settable "sbox"
 * (OSSL_CIPHER_PARAM_SBOX) ctx param -- but gost-provider does NOT
 * register an EVP cipher for GOST 28147-89 in plain ECB mode at
 * all (only CFB/CNT/CNT-12/CBC are registered -- see
 * GOST_prov_cipher[] in source/ciphers/cipher.c). Several of the upstream
 * KAT vectors below (the GOST R 34.11-94 "TestParamSet" vectors,
 * and "testecb1") are ECB vectors, and the full vector set spans
 * five *different* S-box parameter sets (id-GostR3410-94-
 * TestParamSet, and CryptoPro A/B/C/D). The most direct and
 * faithful port therefore calls gost89.c's low-level
 * gost_init()/gost_key()/gost_enc()/gost_enc_cfb()/gost_mac()
 * directly with an explicit S-box per vector -- exactly what
 * upstream's own "#ifdef OPENSSL_NO_DYNAMIC_ENGINE" internal-
 * function-test block already did. (The other half of upstream's
 * test drove the same vectors through the ccgost ENGINE via EVP;
 * gost-provider has no ENGINE component at all, so that half has
 * no equivalent here.)
 *
 * -- What's ported vs skipped --
 * Ported: every distinct short (<=1024 byte) ECB/CFB/IMIT vector
 * from upstream's tcs[] table -- i.e. every vector upstream's own
 * internal-function-test block itself was able to exercise (it
 * skips anything over 1024 bytes as a "key meshing" case, and
 * skips CNT mode outright with the comment "GOST 28147-89 cipher
 * CNT mode check by engine tests"). That covers all 5 S-box
 * parameter sets appearing in tcs[], both cipher modes upstream's
 * internal path supports (ECB, CFB), and MAC input lengths ranging
 * from 0 to 16 bytes.
 *
 * Skipped, with reason:
 * (a) CNT mode -- its counter-increment/rekey logic
 * (gost_cnt_next()) lives only inside ciphers/cipher.c as a static
 * function, not exported via <gost/crypto.h>; upstream's internal
 * test skips it for essentially the same reason. A faithful EVP-
 * level CNT test would need to fetch the provider's "gost89-cnt"
 * cipher from within the same binary that statically links
 * gost_core (which also contains gost89.c), risking symbol/state
 * collisions between the static copy and the dynamically loaded
 * provider module's copy -- so it is left out of scope for this
 * file (a natural home would be an EVP-style test_ciphers.c, which
 * is itself still an unported stub at the time of writing).
 * (b) The >1KB "key meshing" vectors (testcfb2, testcnt2,
 * testimit2) and the multi-megabyte/gigabyte streaming vectors
 * (test5Mcfb, test4Gcfb, test5Mcnt, test4Gcnt, test5Mimit,
 * test3Gimit1, test4Gimit1/2/3) -- these exist upstream to stress
 * CryptoPro key meshing (re-key every 1024 bytes) and 32/64-bit
 * length-counter handling in the ENGINE's EVP path. They are not
 * reachable from gost89.c's single-shot gost_enc()/gost_enc_cfb()
 * helpers (which take an explicit block count and don't perform
 * key meshing internally), and re-hosting multi-gigabyte KATs is
 * out of proportion for a unit test. Flagged here rather than
 * silently dropped.
 *
 * -- RFC citations --
 * The three "id-GostR3410-94-TestParamSet" ECB vectors below
 * reproduce intermediate encryption steps from the worked example
 * in RFC 5831 ("GOST R 34.11-94: Hash Function"), section 7.3.1
 * <https://tools.ietf.org/html/rfc5831#section-7.3.1> (per the
 * upstream comment's note re: "Errata for RFC 5831") -- RFC 5831,
 * NOT 5830, because GOST R 34.11-94's hash compression function is
 * itself built from GOST 28147-89 encryption in ECB mode, and
 * these vectors exercise that shared S-box/encryption primitive,
 * not the MAC construction that RFC 5830 itself defines. The
 * remaining vectors (testecb1, testcfb1/3/4, testimit3/4/5/6/7)
 * carry no RFC citation upstream either -- their only attribution
 * is the upstream comment "Calculated by libcapi10, CryptoPro CSP
 * 3.6R2, Mac OSX", i.e. vendor-computed reference vectors rather
 * than values published in RFC 5830's own appendix; that
 * attribution is kept as-is below since no more specific
 * provenance could be confirmed.
 */

#include <stdio.h>
#include <string.h>
#include <gost/crypto.h>

#define MAX_DATA_LEN 16

typedef enum { MODE_ECB, MODE_CFB, MODE_IMIT } test_mode;

typedef struct {
    const char *name;
    const GOST_SBOX *sbox;
    const char *sbox_name;
    const byte key[32];
    test_mode mode;
    const byte iv[8];              /* only meaningful for MODE_CFB */
    const byte in[MAX_DATA_LEN];
    size_t in_len;
    const byte out[MAX_DATA_LEN];
    size_t out_len;                /* 4 for MODE_IMIT, else == in_len */
} test_case;

static const test_case tcs[] = {
    /*
     * GOST R 34.11-94 ECB-encryption steps, RFC 5831 section 7.3.1
     * <https://tools.ietf.org/html/rfc5831#section-7.3.1>, Iteration 1
     * K[1] (per the errata note referenced upstream).
     */
    {
        "GostR3411-94 iter1 K[1]", &GostR3411_94_TestParamSet,
        "id-GostR3410-94-TestParamSet",
        {
            0x54, 0x6d, 0x20, 0x33, 0x68, 0x65, 0x6c, 0x32,
            0x69, 0x73, 0x65, 0x20, 0x73, 0x73, 0x6e, 0x62,
            0x20, 0x61, 0x67, 0x79, 0x69, 0x67, 0x74, 0x74,
            0x73, 0x65, 0x68, 0x65, 0x20, 0x2c, 0x3d, 0x73
        },
        MODE_ECB, { 0 },
        { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }, 8,
        { 0x1b, 0x0b, 0xbc, 0x32, 0xce, 0xbc, 0xab, 0x42 }, 8
    },
    /* RFC 5831 section 7.3.1, Iteration 1, K[4]. */
    {
        "GostR3411-94 iter1 K[4]", &GostR3411_94_TestParamSet,
        "id-GostR3410-94-TestParamSet",
        {
            0xec, 0x0a, 0x8b, 0xa1, 0x5e, 0xc0, 0x04, 0xa8,
            0xba, 0xc5, 0x0c, 0xac, 0x0c, 0x62, 0x1d, 0xee,
            0xe1, 0xc7, 0xb8, 0xe7, 0x00, 0x7a, 0xe2, 0xec,
            0xf2, 0x73, 0x1b, 0xff, 0x4e, 0x80, 0xe2, 0xa0
        },
        MODE_ECB, { 0 },
        { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }, 8,
        { 0x2d, 0x56, 0x2a, 0x0d, 0x19, 0x04, 0x86, 0xe7 }, 8
    },
    /* RFC 5831 section 7.3.1, Iteration 2, K[1]. */
    {
        "GostR3411-94 iter2 K[1]", &GostR3411_94_TestParamSet,
        "id-GostR3410-94-TestParamSet",
        {
            0x34, 0x87, 0x24, 0xa4, 0xc1, 0xa6, 0x76, 0x67,
            0x15, 0x3d, 0xde, 0x59, 0x33, 0x88, 0x42, 0x50,
            0xe3, 0x24, 0x8c, 0x65, 0x7d, 0x41, 0x3b, 0x8c,
            0x1c, 0x9c, 0xa0, 0x9a, 0x56, 0xd9, 0x68, 0xcf
        },
        MODE_ECB, { 0 },
        { 0x34, 0xc0, 0x15, 0x33, 0xe3, 0x7d, 0x1c, 0x56 }, 8,
        { 0x86, 0x3e, 0x78, 0xdd, 0x2d, 0x60, 0xd1, 0x3c }, 8
    },

    /*
     * id-Gost28147-89-CryptoPro-{A,B,C,D}-ParamSet vectors.
     * Calculated by libcapi10, CryptoPro CSP 3.6R2, Mac OSX (upstream
     * attribution -- no RFC 5830 appendix provenance was confirmed).
     */
    {
        "testecb1", &Gost28147_CryptoProParamSetA,
        "id-Gost28147-89-CryptoPro-A-ParamSet",
        {
            0xbb, 0xf1, 0xed, 0xd3, 0x20, 0xaf, 0x8a, 0x62,
            0x8e, 0x11, 0xc8, 0xa9, 0x51, 0xcc, 0xbe, 0x81,
            0x47, 0x7b, 0x41, 0xa1, 0x6a, 0xf6, 0x7f, 0x05,
            0xe8, 0x51, 0x2f, 0x9e, 0x01, 0xf8, 0xcf, 0x49
        },
        MODE_ECB, { 0 },
        {
            0x74, 0x3d, 0x76, 0xf9, 0x1b, 0xee, 0x35, 0x3c,
            0xa2, 0x5c, 0x3b, 0x10, 0xeb, 0x64, 0xcf, 0xf5
        }, 16,
        {
            0xc3, 0x73, 0x90, 0x95, 0x35, 0x58, 0x08, 0x63,
            0xcb, 0x68, 0x85, 0x96, 0x77, 0xe8, 0xfb, 0xa9
        }, 16
    },
    {
        "testcfb1", &Gost28147_CryptoProParamSetA,
        "id-Gost28147-89-CryptoPro-A-ParamSet",
        {
            0x8d, 0x5a, 0x2c, 0x83, 0xa7, 0xc7, 0x0a, 0x61,
            0xd6, 0x1b, 0x34, 0xb5, 0x1f, 0xdf, 0x42, 0x68,
            0x66, 0x71, 0xa3, 0x5d, 0x87, 0x4c, 0xfd, 0x84,
            0x99, 0x36, 0x63, 0xb6, 0x1e, 0xd6, 0x0d, 0xad
        },
        MODE_CFB,
        { 0x46, 0x60, 0x6f, 0x0d, 0x88, 0x34, 0x23, 0x5a },
        {
            0xd2, 0xfd, 0xf8, 0x3a, 0xc1, 0xb4, 0x39, 0x23,
            0x2e, 0xaa, 0xcc, 0x98, 0x0a, 0x02, 0xda, 0x33
        }, 16,
        {
            0x88, 0xb7, 0x75, 0x16, 0x74, 0xa5, 0xee, 0x2d,
            0x14, 0xfe, 0x91, 0x67, 0xd0, 0x5c, 0xcc, 0x40
        }, 16
    },
    {
        "testimit1", &Gost28147_CryptoProParamSetA,
        "id-Gost28147-89-CryptoPro-A-ParamSet",
        {
            0x9d, 0x05, 0xb7, 0x9e, 0x90, 0xca, 0xd0, 0x0a,
            0x2c, 0xda, 0xd2, 0x2e, 0xf4, 0xe8, 0x6f, 0x5c,
            0xf5, 0xdc, 0x37, 0x68, 0x19, 0x85, 0xb3, 0xbf,
            0xaa, 0x18, 0xc1, 0xc3, 0x05, 0x0a, 0x91, 0xa2
        },
        MODE_IMIT, { 0 },
        {
            0xb5, 0xa1, 0xf0, 0xe3, 0xce, 0x2f, 0x02, 0x1d,
            0x67, 0x61, 0x94, 0x34, 0x5c, 0x41, 0xe3, 0x6e
        }, 16,
        { 0xf8, 0x1f, 0x08, 0xa3 }, 4
    },
    {
        "testcfb3", &Gost28147_CryptoProParamSetC,
        "id-Gost28147-89-CryptoPro-C-ParamSet",
        {
            0x77, 0xc3, 0x45, 0x8e, 0xf6, 0x42, 0xe7, 0x04,
            0x8e, 0xfc, 0x08, 0xe4, 0x70, 0x96, 0xd6, 0x05,
            0x93, 0x59, 0x02, 0x6d, 0x6f, 0x97, 0xca, 0xe9,
            0xcf, 0x89, 0x44, 0x4b, 0xde, 0x6c, 0x22, 0x1d
        },
        MODE_CFB,
        { 0x43, 0x7c, 0x3e, 0x8e, 0x2f, 0x2a, 0x00, 0x98 },
        { 0x07, 0x9c, 0x91, 0xbe }, 4,
        { 0x19, 0x35, 0x81, 0x34 }, 4
    },
    {
        "testcfb4", &Gost28147_CryptoProParamSetD,
        "id-Gost28147-89-CryptoPro-D-ParamSet",
        {
            0x38, 0x9f, 0xe8, 0x37, 0xff, 0x9c, 0x5d, 0x29,
            0xfc, 0x48, 0x55, 0xa0, 0x87, 0xea, 0xe8, 0x40,
            0x20, 0x87, 0x5b, 0xb2, 0x01, 0x15, 0x55, 0xa7,
            0xe3, 0x2d, 0xcb, 0x3d, 0xd6, 0x59, 0x04, 0x73
        },
        MODE_CFB,
        { 0xc5, 0xa2, 0xd2, 0x1f, 0x2f, 0xdf, 0xb8, 0xeb },
        { 0x2f, 0x31, 0xd8, 0x83, 0xb4, 0x20, 0xe8, 0x6e, 0xda }, 9,
        { 0x6d, 0xa4, 0xed, 0x40, 0x08, 0x88, 0x71, 0xad, 0x16 }, 9
    },
    {
        "testimit3", &Gost28147_CryptoProParamSetA,
        "id-Gost28147-89-CryptoPro-A-ParamSet",
        {
            0xa9, 0xb6, 0x37, 0xcc, 0x6d, 0x9b, 0x2f, 0x25,
            0xb0, 0xdf, 0x47, 0x04, 0x50, 0x68, 0xb0, 0x27,
            0x41, 0x27, 0x58, 0x6a, 0xbd, 0x0a, 0x6e, 0x50,
            0x2f, 0xc6, 0xfc, 0xc0, 0x3e, 0x29, 0x42, 0xa5
        },
        MODE_IMIT, { 0 },
        { 0x1d, 0xeb, 0xe6, 0x79, 0x0a, 0x59, 0x00, 0xe6, 0x8e, 0x5c }, 10,
        { 0x31, 0x7c, 0x16, 0xe4 }, 4
    },
    {
        "testimit4", &Gost28147_CryptoProParamSetA,
        "id-Gost28147-89-CryptoPro-A-ParamSet",
        {
            0xb0, 0x6c, 0x48, 0x23, 0x0a, 0x6e, 0xf4, 0xec,
            0x27, 0x98, 0x01, 0x23, 0xa7, 0xd8, 0xbf, 0x60,
            0x89, 0xef, 0xad, 0xe8, 0x8f, 0x79, 0x14, 0x8c,
            0x18, 0x5c, 0x9a, 0xda, 0xef, 0x0b, 0xdd, 0xa0
        },
        MODE_IMIT, { 0 },
        { 0xef, 0x06, 0x8f, 0x14, 0xc9, 0x04 }, 6,
        { 0xe9, 0x72, 0xae, 0xbf }, 4
    },
    {
        "testimit5", &Gost28147_CryptoProParamSetB,
        "id-Gost28147-89-CryptoPro-B-ParamSet",
        {
            0x33, 0xd3, 0xef, 0x01, 0x19, 0x95, 0x0e, 0x15,
            0xa1, 0x69, 0x75, 0xae, 0x56, 0x27, 0x17, 0x79,
            0x63, 0x47, 0xab, 0x62, 0x9d, 0x4a, 0xf0, 0x34,
            0xd3, 0x1e, 0x69, 0x74, 0xec, 0x31, 0x48, 0xfc
        },
        MODE_IMIT, { 0 },
        {
            0x02, 0xf8, 0xec, 0x2b, 0x4d, 0x1f, 0xbc, 0x7c,
            0x6e, 0x47, 0xe3, 0x87, 0x22, 0x75, 0x41, 0xa7
        }, 16,
        { 0xf5, 0x55, 0x1f, 0x28 }, 4
    },
    {
        "testimit6", &Gost28147_CryptoProParamSetA,
        "id-Gost28147-89-CryptoPro-A-ParamSet",
        {
            0x42, 0x35, 0x81, 0x91, 0x0b, 0xa9, 0x99, 0xff,
            0xd9, 0x43, 0xf8, 0xc6, 0x19, 0x55, 0x1f, 0x2f,
            0x2d, 0x45, 0x40, 0x20, 0x1e, 0x1d, 0x32, 0x7a,
            0xb1, 0x07, 0x6b, 0x4f, 0x45, 0x90, 0xd9, 0x80
        },
        MODE_IMIT, { 0 },
        { 0xf3, 0xb2, 0x29, 0xd2, 0x7a, 0x37, 0x03, 0x12 }, 8,
        { 0x6e, 0x15, 0xfa, 0xe8 }, 4
    },
    /* Zero-length MAC input. */
    {
        "testimit7", &Gost28147_CryptoProParamSetA,
        "id-Gost28147-89-CryptoPro-A-ParamSet",
        {
            0x26, 0xcb, 0xb9, 0xf0, 0x0c, 0x62, 0x9f, 0xaa,
            0x4a, 0x1d, 0xb6, 0x30, 0x09, 0x01, 0x56, 0x89,
            0x66, 0xd4, 0xe4, 0x0e, 0xfe, 0xf6, 0x10, 0x6b,
            0x6c, 0xe8, 0x04, 0x3a, 0xe3, 0x61, 0x4b, 0x19
        },
        MODE_IMIT, { 0 },
        { 0 }, 0,
        { 0x00, 0x00, 0x00, 0x00 }, 4
    },
};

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

static int run_case(const test_case *tc)
{
    gost_ctx ctx;
    byte in_buf[MAX_DATA_LEN + 8];
    byte out_buf[MAX_DATA_LEN + 8];
    byte mac[4], mac_iv[4];
    static const byte zero_iv[8] = { 0 };
    int ok = 1;
    size_t cmp_len = tc->out_len;

    memset(in_buf, 0, sizeof(in_buf));
    memset(out_buf, 0, sizeof(out_buf));
    memcpy(in_buf, tc->in, tc->in_len);

    gost_init(&ctx, tc->sbox);
    gost_key(&ctx, tc->key);

    switch (tc->mode) {
    case MODE_ECB: {
        int blocks = (int)((tc->in_len + 7) / 8);
        gost_enc(&ctx, in_buf, out_buf, blocks);
        break;
    }
    case MODE_CFB: {
        int blocks = (int)((tc->in_len + 7) / 8);
        gost_enc_cfb(&ctx, tc->iv, in_buf, out_buf, blocks);
        break;
    }
    case MODE_IMIT:
        gost_mac(&ctx, 32, tc->in, (unsigned int)tc->in_len, mac);
        /*
         * gost_mac_iv() with an all-zero IV must be equivalent to
         * gost_mac() -- cross-check the two entry points the way
         * upstream's internal test did.
         */
        gost_mac_iv(&ctx, 32, zero_iv, tc->in, (unsigned int)tc->in_len,
                    mac_iv);
        if (memcmp(mac, mac_iv, 4) != 0) {
            fprintf(stderr, "\n%s: gost_mac() and gost_mac_iv(zero IV) "
                    "disagree\n", tc->name);
            ok = 0;
        }
        memcpy(out_buf, mac, 4);
        break;
    }

    gost_destroy(&ctx);

    if (memcmp(out_buf, tc->out, cmp_len) != 0)
        ok = 0;

    if (!ok) {
        fprintf(stderr, "\nFAILED: %s (paramset=%s)\n", tc->name,
                tc->sbox_name);
        hexdump(stderr, "  got", out_buf, cmp_len);
        hexdump(stderr, "  expected", tc->out, cmp_len);
    } else {
        printf(".");
        fflush(stdout);
    }

    return ok;
}

int main(void)
{
    size_t i;
    int ret = 0;

    printf("Testing GOST 28147-89 (internals: ECB/CFB/IMIT)");
    fflush(stdout);

    for (i = 0; i < sizeof(tcs) / sizeof(tcs[0]); i++) {
        if (!run_case(&tcs[i]))
            ret = 1;
    }

    if (ret == 0)
        printf(" passed\n");
    else
        printf(" FAILED\n");

    return ret;
}

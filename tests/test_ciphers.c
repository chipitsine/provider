/*
 * Copyright (C) 2018,2020 Vitaly Chikunov <vt@altlinux.org>. All Rights Reserved.
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on test_ciphers.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * Known-answer tests for the Kuznyechik ("Grasshopper") and Magma
 * block ciphers, exercised through the public EVP cipher API
 * against ciphers fetched from the "gost" provider -- ported from
 * gost-engine's test_ciphers.c, which additionally tested the same
 * ciphers via ENGINE_*(). gost-provider has no ENGINE component
 * at all, so every ENGINE- or legacy-ctrl code path from the
 * original has been dropped; only the EVP_CIPHER_fetch()/
 * OSSL_PARAM-based provider path remains.
 *
 * References:
 *  - Kuznyechik ECB/CTR and Magma CTR/CBC single-/multi-block test
 *    vectors: ГОСТ Р 34.12-2015 "Кузнечик"/"Магма" (block cipher)
 *    Приложение А, and ГОСТ Р 34.13-2015 (modes of operation)
 *    Приложения А.1 (128-bit cipher) / А.2 (64-bit cipher). These
 *    same vectors are also republished by the IETF as RFC 7801
 *    ("GOST R 34.12-2015: Block Cipher Kuznyechik") and RFC 8891
 *    ("GOST R 34.12-2015: Block Cipher Magma") respectively (exact
 *    RFC section numbers not independently re-verified here --
 *    the GOST Р 34.1x-2015 citations above are the ones confirmed
 *    against the original gost-engine source comments).
 *  - CTR-ACPKM key-meshing test vector and the "ACPKM-Master"
 *    derived-key vector: Р 1323565.1.017-2018 "...применению
 *    алгоритмов блочного шифрования", Приложение А.4 (also
 *    republished as RFC 8645, "Re-keying Mechanisms for Symmetric
 *    Keys"). The ACPKM-Master vector is produced by running
 *    CTR-ACPKM over an all-zero plaintext with a 768-bit (96-byte)
 *    re-key interval, which is the construction Р 1323565.1.017-
 *    2018 A.4.2 uses to derive OMAC-ACPKM key material.
 *  - OFB/CBC/CFB vectors marked "generated from canonical
 *    implementation" below are NOT copied from the GOST R 34.13-
 *    2015 appendices verbatim: those appendix vectors use an IV
 *    longer than OpenSSL's EVP_MAX_IV_LENGTH (128 bits), which
 *    neither gost-engine's nor gost-provider's fixed-128-bit-IV
 *    Grasshopper implementation can represent. Upstream gost-
 *    engine instead generated truncated-IV vectors from TC26's
 *    canonical reference implementation; those same (non-standard
 *    but independently reproducible) vectors are reused here
 *    unchanged.
 */

#ifdef _MSC_VER
# pragma warning(push, 3)
# include <openssl/applink.c>
# pragma warning(pop)
#endif
#include <openssl/provider.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <string.h>

#if defined _MSC_VER
# include <malloc.h>
# define alloca _alloca
#elif defined __linux__
# include <alloca.h>
#endif
#include <stdlib.h>

#define T(e) \
    if (!(e)) { \
	ERR_print_errors_fp(stderr); \
	OpenSSLDie(__FILE__, __LINE__, #e); \
    }

#define cRED	"\033[1;31m"
#define cDRED	"\033[0;31m"
#define cGREEN	"\033[1;32m"
#define cDGREEN	"\033[0;32m"
#define cBLUE	"\033[1;34m"
#define cMAGENT "\033[1;35m"
#define cDBLUE	"\033[0;34m"
#define cNORM	"\033[m"
#define TEST_ASSERT(e) {if ((test = (e))) \
		 printf(cRED "Test FAILED" cNORM "\n"); \
	     else \
		 printf(cGREEN "Test passed" cNORM "\n");}

#ifndef OSSL_NELEM
# define OSSL_NELEM(x) (sizeof(x) / sizeof((x)[0]))
#endif

#ifdef __GNUC__
/* Pragma to allow commenting out some tests. */
# pragma GCC diagnostic ignored "-Wunused-const-variable"
#endif

/*
 * Test keys from both GOST R 34.12-2015 and GOST R 34.13-2015,
 * for 128-bit cipher (A.1).
 */
static const unsigned char K[32] = {
    0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,
    0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10,0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,
};

/*
 * Key for 64-bit cipher (A.2).
 */
static const unsigned char Km[32] = {
    0xff,0xee,0xdd,0xcc,0xbb,0xaa,0x99,0x88,0x77,0x66,0x55,0x44,0x33,0x22,0x11,0x00,
    0xf0,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,0xf9,0xfa,0xfb,0xfc,0xfd,0xfe,0xff,
};

/*
 * Plaintext from GOST R 34.13-2015 A.1.
 * First 16 bytes is vector (a) from GOST R 34.12-2015 A.1.
 */
static const unsigned char P[] = {
    0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x00,0xff,0xee,0xdd,0xcc,0xbb,0xaa,0x99,0x88,
    0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xee,0xff,0x0a,
    0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xee,0xff,0x0a,0x00,
    0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xee,0xff,0x0a,0x00,0x11,
};

/* Plaintext for 64-bit cipher (A.2) */
static const unsigned char Pm[] = {
    0x92,0xde,0xf0,0x6b,0x3c,0x13,0x0a,0x59,0xdb,0x54,0xc7,0x04,0xf8,0x18,0x9d,0x20,
    0x4a,0x98,0xfb,0x2e,0x67,0xa8,0x02,0x4c,0x89,0x12,0x40,0x9b,0x17,0xb5,0x7e,0x41,
};

/* Extended plaintext from tc26 acpkm Kuznyechik test vector */
static const unsigned char P_acpkm[] = {
    0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x00,0xFF,0xEE,0xDD,0xCC,0xBB,0xAA,0x99,0x88,
    0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xEE,0xFF,0x0A,
    0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xEE,0xFF,0x0A,0x00,
    0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xEE,0xFF,0x0A,0x00,0x11,
    0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xEE,0xFF,0x0A,0x00,0x11,0x22,
    0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xEE,0xFF,0x0A,0x00,0x11,0x22,0x33,
    0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xEE,0xFF,0x0A,0x00,0x11,0x22,0x33,0x44,
};
static const unsigned char E_ecb[] = {
    /* ECB test vectors from GOST R 34.13-2015  A.1.1 */
    /* first 16 bytes is vector (b) from GOST R 34.12-2015 A.1 */
    0x7f,0x67,0x9d,0x90,0xbe,0xbc,0x24,0x30,0x5a,0x46,0x8d,0x42,0xb9,0xd4,0xed,0xcd,
    0xb4,0x29,0x91,0x2c,0x6e,0x00,0x32,0xf9,0x28,0x54,0x52,0xd7,0x67,0x18,0xd0,0x8b,
    0xf0,0xca,0x33,0x54,0x9d,0x24,0x7c,0xee,0xf3,0xf5,0xa5,0x31,0x3b,0xd4,0xb1,0x57,
    0xd0,0xb0,0x9c,0xcd,0xe8,0x30,0xb9,0xeb,0x3a,0x02,0xc4,0xc5,0xaa,0x8a,0xda,0x98,
};
static const unsigned char E_ctr[] = {
    /* CTR test vectors from GOST R 34.13-2015  A.1.2 */
    0xf1,0x95,0xd8,0xbe,0xc1,0x0e,0xd1,0xdb,0xd5,0x7b,0x5f,0xa2,0x40,0xbd,0xa1,0xb8,
    0x85,0xee,0xe7,0x33,0xf6,0xa1,0x3e,0x5d,0xf3,0x3c,0xe4,0xb3,0x3c,0x45,0xde,0xe4,
    0xa5,0xea,0xe8,0x8b,0xe6,0x35,0x6e,0xd3,0xd5,0xe8,0x77,0xf1,0x35,0x64,0xa3,0xa5,
    0xcb,0x91,0xfa,0xb1,0xf2,0x0c,0xba,0xb6,0xd1,0xc6,0xd1,0x58,0x20,0xbd,0xba,0x73,
};
static const unsigned char Em_ctr[] = {
    /* CTR test vectors from GOST R 34.13-2015  A.2.2 */
    0x4e,0x98,0x11,0x0c,0x97,0xb7,0xb9,0x3c,0x3e,0x25,0x0d,0x93,0xd6,0xe8,0x5d,0x69,
    0x13,0x6d,0x86,0x88,0x07,0xb2,0xdb,0xef,0x56,0x8e,0xb6,0x80,0xab,0x52,0xa1,0x2d,
};
static const unsigned char E_acpkm[] = {
    0xF1,0x95,0xD8,0xBE,0xC1,0x0E,0xD1,0xDB,0xD5,0x7B,0x5F,0xA2,0x40,0xBD,0xA1,0xB8,
    0x85,0xEE,0xE7,0x33,0xF6,0xA1,0x3E,0x5D,0xF3,0x3C,0xE4,0xB3,0x3C,0x45,0xDE,0xE4,
    0x4B,0xCE,0xEB,0x8F,0x64,0x6F,0x4C,0x55,0x00,0x17,0x06,0x27,0x5E,0x85,0xE8,0x00,
    0x58,0x7C,0x4D,0xF5,0x68,0xD0,0x94,0x39,0x3E,0x48,0x34,0xAF,0xD0,0x80,0x50,0x46,
    0xCF,0x30,0xF5,0x76,0x86,0xAE,0xEC,0xE1,0x1C,0xFC,0x6C,0x31,0x6B,0x8A,0x89,0x6E,
    0xDF,0xFD,0x07,0xEC,0x81,0x36,0x36,0x46,0x0C,0x4F,0x3B,0x74,0x34,0x23,0x16,0x3E,
    0x64,0x09,0xA9,0xC2,0x82,0xFA,0xC8,0xD4,0x69,0xD2,0x21,0xE7,0xFB,0xD6,0xDE,0x5D,
};
/* Test vector from R 23565.1.017-2018 A.4.2.
 * Key material from ACPKM-Master(K,768,3) for OMAC-ACPKM. */
static const unsigned char E_acpkm_master[] = {
    0x0C,0xAB,0xF1,0xF2,0xEF,0xBC,0x4A,0xC1,0x60,0x48,0xDF,0x1A,0x24,0xC6,0x05,0xB2,
    0xC0,0xD1,0x67,0x3D,0x75,0x86,0xA8,0xEC,0x0D,0xD4,0x2C,0x45,0xA4,0xF9,0x5B,0xAE,
    0x0F,0x2E,0x26,0x17,0xE4,0x71,0x48,0x68,0x0F,0xC3,0xE6,0x17,0x8D,0xF2,0xC1,0x37,
    0xC9,0xDD,0xA8,0x9C,0xFF,0xA4,0x91,0xFE,0xAD,0xD9,0xB3,0xEA,0xB7,0x03,0xBB,0x31,
    0xBC,0x7E,0x92,0x7F,0x04,0x94,0x72,0x9F,0x51,0xB4,0x9D,0x3D,0xF9,0xC9,0x46,0x08,
    0x00,0xFB,0xBC,0xF5,0xED,0xEE,0x61,0x0E,0xA0,0x2F,0x01,0x09,0x3C,0x7B,0xC7,0x42,
    0xD7,0xD6,0x27,0x15,0x01,0xB1,0x77,0x77,0x52,0x63,0xC2,0xA3,0x49,0x5A,0x83,0x18,
    0xA8,0x1C,0x79,0xA0,0x4F,0x29,0x66,0x0E,0xA3,0xFD,0xA8,0x74,0xC6,0x30,0x79,0x9E,
    0x14,0x2C,0x57,0x79,0x14,0xFE,0xA9,0x0D,0x3B,0xC2,0x50,0x2E,0x83,0x36,0x85,0xD9,
};
static const unsigned char P_acpkm_master[sizeof(E_acpkm_master)] = { 0 };
/*
 * Other modes (ofb, cbc, cfb) is impossible to test to match GOST R
 * 34.13-2015 test vectors exactly, due to these vectors having exceeding
 * IV length value (m) = 256 bits, while openssl have hard-coded limit
 * of maximum IV length of 128 bits (EVP_MAX_IV_LENGTH).
 * Also, current grasshopper code having fixed IV length of 128 bits.
 *
 * Thus, new test vectors are generated with truncated 128-bit IV using
 * canonical GOST implementation from TC26.
 */
static const unsigned char E_ofb[] = {
    /* OFB test vector generated from canonical implementation */
    0x81,0x80,0x0a,0x59,0xb1,0x84,0x2b,0x24,0xff,0x1f,0x79,0x5e,0x89,0x7a,0xbd,0x95,
    0x77,0x91,0x46,0xdb,0x2d,0x93,0xa9,0x4e,0xd9,0x3c,0xf6,0x8b,0x32,0x39,0x7f,0x19,
    0xe9,0x3c,0x9e,0x57,0x44,0x1d,0x87,0x05,0x45,0xf2,0x40,0x36,0xa5,0x8c,0xee,0xa3,
    0xcf,0x3f,0x00,0x61,0xd5,0x64,0x23,0x54,0x5b,0x96,0x0d,0x86,0x4c,0xc8,0x68,0xda,
};
static const unsigned char E_cbc[] = {
    /* CBC test vector generated from canonical implementation */
    0x68,0x99,0x72,0xd4,0xa0,0x85,0xfa,0x4d,0x90,0xe5,0x2e,0x3d,0x6d,0x7d,0xcc,0x27,
    0xab,0xf1,0x70,0xb2,0xb2,0x26,0xc3,0x01,0x0c,0xcf,0xa1,0x36,0xd6,0x59,0xcd,0xaa,
    0xca,0x71,0x92,0x72,0xab,0x1d,0x43,0x8e,0x15,0x50,0x7d,0x52,0x1e,0xcd,0x55,0x22,
    0xe0,0x11,0x08,0xff,0x8d,0x9d,0x3a,0x6d,0x8c,0xa2,0xa5,0x33,0xfa,0x61,0x4e,0x71,
};
static const unsigned char E_cfb[] = {
    /* CFB test vector generated from canonical implementation */
    0x81,0x80,0x0a,0x59,0xb1,0x84,0x2b,0x24,0xff,0x1f,0x79,0x5e,0x89,0x7a,0xbd,0x95,
    0x68,0xc1,0xb9,0x9c,0x4d,0xf5,0x9c,0xc7,0x95,0x1e,0x37,0x39,0xb5,0xb3,0xcd,0xbf,
    0x07,0x3f,0x4d,0xd2,0xd6,0xde,0xb3,0xcf,0xb0,0x26,0x54,0x5f,0x7a,0xf1,0xd8,0xe8,
    0xe1,0xc8,0x52,0xe9,0xa8,0x56,0x71,0x62,0xdb,0xb5,0xda,0x7f,0x66,0xde,0xa9,0x26,
};
static const unsigned char Em_cbc[] = {
    /* 28147-89 CBC test vector generated from canonical implementation */
    0x96,0xd1,0xb0,0x5e,0xea,0x68,0x39,0x19,0xf3,0x96,0xb7,0x8c,0x1d,0x47,0xbb,0x61,
    0x61,0x83,0xe2,0xcc,0xa9,0x76,0xa4,0xba,0xbe,0x9c,0xe8,0x7d,0x6f,0xa7,0x3c,0xf2,
};

/* IV is half CNT size. */
static const unsigned char iv_ctr[]	= { 0x12,0x34,0x56,0x78,0x90,0xab,0xce,0xf0 };
/* Third of IV from GOST R 34.13-2015 А.2.4 (Impossible to use full 192-bit IV.) */
static const unsigned char iv_cbc[]	= { 0x12,0x34,0x56,0x78,0x90,0xab,0xcd,0xef };
/* Truncated to 128-bits IV from GOST examples. */
static const unsigned char iv_128bit[]	= { 0x12,0x34,0x56,0x78,0x90,0xab,0xce,0xf0,
					    0xa1,0xb2,0xc3,0xd4,0xe5,0xf0,0x01,0x12 };
/* Universal IV for ACPKM-Master. */
static const unsigned char iv_acpkm_m[]	= { 0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff };

static struct testcase {
    const char *algname;
    int block; /* Actual underlying block size (bytes). */
    int stream; /* Stream cipher. */
    const unsigned char *plaintext;
    const unsigned char *key;
    const unsigned char *expected;
    size_t size;
    const unsigned char *iv;
    size_t iv_size;
    int acpkm;
} testcases[] = {
    {
	.algname = SN_grasshopper_ecb,
	.block = 16,
	.plaintext = P,
	.key = K,
	.expected = E_ecb,
	.size = sizeof(P),
    },
    {
	.algname = SN_grasshopper_ctr,
	.block = 16,
	.stream = 1,
	.plaintext = P,
	.key = K,
	.expected = E_ctr,
	.size = sizeof(P),
	.iv = iv_ctr,
	.iv_size = sizeof(iv_ctr),
    },
    {
	.algname = SN_id_tc26_cipher_gostr3412_2015_kuznyechik_ctracpkm,
	.block = 16,
	.stream = 1,
	.plaintext = P,
	.key = K,
	.expected = E_ctr,
	.size = sizeof(P),
	.iv = iv_ctr,
	.iv_size = sizeof(iv_ctr),
	/* no acpkm works same as ctr */
    },
    {
	.algname = SN_id_tc26_cipher_gostr3412_2015_kuznyechik_ctracpkm,
	.block = 16,
	.stream = 1,
	.plaintext = P_acpkm,
	.key = K,
	.expected = E_acpkm,
	.size = sizeof(P_acpkm),
	.iv = iv_ctr,
	.iv_size = sizeof(iv_ctr),
	.acpkm = 256 / 8,
    },
    {
	.algname = SN_id_tc26_cipher_gostr3412_2015_kuznyechik_ctracpkm,
	.block = 16,
	.plaintext = P_acpkm_master,
	.key = K,
	.expected = E_acpkm_master,
	.size = sizeof(P_acpkm_master),
	.iv = iv_acpkm_m,
	.iv_size = sizeof(iv_acpkm_m),
	.acpkm = 768 / 8
    },
    {
	.algname = SN_grasshopper_ofb,
	.block = 16,
	.stream = 1,
	.plaintext = P,
	.key = K,
	.expected = E_ofb,
	.size = sizeof(P),
	.iv = iv_128bit,
	.iv_size = sizeof(iv_128bit),
    },
    {
	.algname = SN_grasshopper_cbc,
	.block = 16,
	.plaintext = P,
	.key = K,
	.expected = E_cbc,
	.size = sizeof(P),
	.iv = iv_128bit,
	.iv_size = sizeof(iv_128bit),
    },
    {
	.algname = SN_grasshopper_cfb,
	.block = 16,
	.plaintext = P,
	.key = K,
	.expected = E_cfb,
	.size = sizeof(P),
	.iv = iv_128bit,
	.iv_size = sizeof(iv_128bit),
    },
    {
	.algname = SN_magma_ctr,
	.block = 8,
	.stream = 1,
	.plaintext = Pm,
	.key = Km,
	.expected = Em_ctr,
	.size = sizeof(Pm),
	.iv = iv_ctr,
	.iv_size = sizeof(iv_ctr) / 2,
    },
    {
	.algname = SN_magma_cbc,
	.block = 8,
	.plaintext = Pm,
	.key = Km,
	.expected = Em_cbc,
	.size = sizeof(Pm),
	.iv = iv_cbc,
	.iv_size = sizeof(iv_cbc),
    },
    { 0 }
};

static void hexdump(const void *ptr, size_t len)
{
    const unsigned char *p = ptr;
    size_t i, j;

    for (i = 0; i < len; i += j) {
	for (j = 0; j < 16 && i + j < len; j++)
	    printf("%s%02x", j? "" : " ", p[i + j]);
    }
    printf("\n");
}

static int test_block(const EVP_CIPHER *type, const char *name, int block_size,
    const unsigned char *pt, const unsigned char *key, const unsigned char *exp,
    const size_t size, const unsigned char *iv, size_t iv_size, int acpkm,
    int inplace)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    const char *standard = acpkm? "R 23565.1.017-2018" : "GOST R 34.13-2015";
    unsigned char *c = alloca(size);
    int outlen, tmplen;
    int ret = 0, test;

    OPENSSL_assert(ctx);
    printf("Encryption test from %s [%s] %s: ", standard, name,
	inplace ? "in-place" : "out-of-place");

    T((size_t)EVP_CIPHER_iv_length(type) == iv_size);

    if (EVP_CIPHER_block_size(type) == 1) {
	/* Cannot test block size, but can report it's stream cipher. */
	printf("stream: ");
    } else
	T(EVP_CIPHER_block_size(type) == block_size);

    /* test with single big chunk */
    EVP_CIPHER_CTX_init(ctx);
    T(EVP_CipherInit_ex(ctx, type, NULL, key, iv, 1));
    T(EVP_CIPHER_CTX_set_padding(ctx, 0));
    if (inplace)
	memcpy(c, pt, size);
    else
	memset(c, 0, size);
    if (acpkm) {
	OSSL_PARAM params[] = { OSSL_PARAM_END, OSSL_PARAM_END };
	size_t v = (size_t)acpkm;

	params[0] = OSSL_PARAM_construct_size_t("key-mesh", &v);
	T(EVP_CIPHER_CTX_set_params(ctx, params));
    }
    T(EVP_CipherUpdate(ctx, c, &outlen, inplace? c : pt, size));
    T(EVP_CipherFinal_ex(ctx, c + outlen, &tmplen));
    EVP_CIPHER_CTX_cleanup(ctx);

    TEST_ASSERT((size_t)outlen != size || memcmp(c, exp, size));
    if (test) {
	printf("  c[%d] = ", outlen);
	hexdump(c, outlen);
    }
    ret |= test;

    /* test with small chunks of block size */
    printf("Chunked encryption test from %s [%s] %s: ", standard, name,
	inplace ? "in-place" : "out-of-place");
    int blocks = size / block_size;
    int z;
    EVP_CIPHER_CTX_init(ctx);
    T(EVP_CipherInit_ex(ctx, type, NULL, key, iv, 1));
    T(EVP_CIPHER_CTX_set_padding(ctx, 0));
    if (inplace)
	memcpy(c, pt, size);
    else
	memset(c, 0, size);
    if (acpkm) {
	OSSL_PARAM params[] = { OSSL_PARAM_END, OSSL_PARAM_END };
	size_t v = (size_t)acpkm;

	params[0] = OSSL_PARAM_construct_size_t("key-mesh", &v);
	T(EVP_CIPHER_CTX_set_params(ctx, params));
    }
    for (z = 0; z < blocks; z++) {
	int offset = z * block_size;
	int sz = block_size;

	T(EVP_CipherUpdate(ctx, c + offset, &outlen, (inplace ? c : pt) + offset, sz));
    }
    outlen = z * block_size;
    T(EVP_CipherFinal_ex(ctx, c + outlen, &tmplen));
    EVP_CIPHER_CTX_cleanup(ctx);

    TEST_ASSERT((size_t)outlen != size || memcmp(c, exp, size));
    if (test) {
	printf("  c[%d] = ", outlen);
	hexdump(c, outlen);
    }
    ret |= test;

    /* test with single big chunk */
    printf("Decryption test from %s [%s] %s: ", standard, name,
	inplace ? "in-place" : "out-of-place");
    EVP_CIPHER_CTX_init(ctx);
    T(EVP_CipherInit_ex(ctx, type, NULL, key, iv, 0));
    T(EVP_CIPHER_CTX_set_padding(ctx, 0));
    if (inplace)
	memcpy(c, exp, size);
    else
	memset(c, 0, size);
    if (acpkm) {
	OSSL_PARAM params[] = { OSSL_PARAM_END, OSSL_PARAM_END };
	size_t v = (size_t)acpkm;

	params[0] = OSSL_PARAM_construct_size_t("key-mesh", &v);
	T(EVP_CIPHER_CTX_set_params(ctx, params));
    }
    T(EVP_CipherUpdate(ctx, c, &outlen, inplace ? c : exp, size));
    T(EVP_CipherFinal_ex(ctx, c + outlen, &tmplen));
    /*
     * NOTE: the upstream gost-engine test never added tmplen here.
     * That was harmless there because gost-engine's ENGINE-based CBC/
     * ECB decrypt releases every complete input block from
     * EVP_CipherUpdate() itself (tmplen from Final is always 0).
     * gost-provider's CBC/ECB decrypt (grasshopper_cbc_decrypt() /
     * the magma equivalent in magma_cipher.c) instead always
     * withholds the last block for Final() to release -- regardless
     * of whether padding is enabled -- unlike the default provider's
     * own AES-CBC (verified by hand: AES-128-CBC's decrypt Update
     * with padding disabled returns every byte immediately, nothing
     * held for Final). Both are valid EVP_CIPHER behaviors per the
     * API contract (the caller is always required to add in Final's
     * output), so outlen must include tmplen to get the right total.
     */
    outlen += tmplen;

    EVP_CIPHER_CTX_cleanup(ctx);
    EVP_CIPHER_CTX_free(ctx);

    TEST_ASSERT((size_t)outlen != size || memcmp(c, pt, size));
    if (test) {
	printf("  d[%d] = ", outlen);
	hexdump(c, outlen);
    }
    ret |= test;

    return ret;
}

static int test_stream(const EVP_CIPHER *type, const char *name,
    const unsigned char *pt, const unsigned char *key, const unsigned char *exp,
    const size_t size, const unsigned char *iv, size_t iv_size, int acpkm)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    const char *standard = acpkm? "R 23565.1.017-2018" : "GOST R 34.13-2015";
    unsigned char *c = alloca(size);
    int ret = 0, test;
    size_t z;

    (void)iv_size; /* only used to size the IV in test_block(); here the IV
                     * length is implied by the cipher itself. */

    OPENSSL_assert(ctx);
    /* Cycle through all lengths from 1 upto maximum size */
    printf("Stream encryption test from %s [%s] \n", standard, name);

    /* Block size for stream ciphers should be 1. */
    T(EVP_CIPHER_block_size(type) == 1);

    for (z = 1; z <= size; z++) {
	int outlen, tmplen;
	size_t sz = 0;
	size_t i;

	EVP_CIPHER_CTX_init(ctx);
	T(EVP_CipherInit_ex(ctx, type, NULL, key, iv, 1));
	T(EVP_CIPHER_CTX_set_padding(ctx, 0));
	memset(c, 0xff, size);
	if (acpkm) {
	    OSSL_PARAM params[] = { OSSL_PARAM_END, OSSL_PARAM_END };
	    size_t v = (size_t)acpkm;

	    params[0] = OSSL_PARAM_construct_size_t("key-mesh", &v);
	    T(EVP_CIPHER_CTX_set_params(ctx, params));
	}
	for (i = 0; i < size; i += z) {
	    if (i + z > size)
		sz = size - i;
	    else
		sz = z;
	    T(EVP_CipherUpdate(ctx, c + i, &outlen, pt + i, (int)sz));
	    OPENSSL_assert((size_t)outlen == sz);
	}
	outlen = (int)(i - z + sz);
	T(EVP_CipherFinal_ex(ctx, c + outlen, &tmplen));
	EVP_CIPHER_CTX_cleanup(ctx);

	test = (size_t)outlen != size || memcmp(c, exp, size);
	printf("%c", test ? 'E' : '+');
	ret |= test;
    }
    printf("\n");
    TEST_ASSERT(ret);
    EVP_CIPHER_CTX_free(ctx);

    return ret;
}

/*
 * The same context re-initialised with the IV only (EVP_CipherInit_ex()
 * with key NULL) for a second message must give the reference ciphertext
 * again: the counter starts over from IV || 0 and CTR-ACPKM from the key
 * set at init, whatever the first message left behind.
 */
static int test_stream_reinit(const EVP_CIPHER *type, const char *name,
    const unsigned char *pt, const unsigned char *key, const unsigned char *exp,
    const size_t size, const unsigned char *iv, int acpkm)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    unsigned char *c = alloca(size);
    int ret = 0, test, outlen, msg;

    OPENSSL_assert(ctx);
    printf("Re-init with the IV only [%s]: ", name);
    T(EVP_CipherInit_ex(ctx, type, NULL, key, iv, 1));
    if (acpkm) {
	OSSL_PARAM params[] = { OSSL_PARAM_END, OSSL_PARAM_END };
	size_t v = (size_t)acpkm;

	params[0] = OSSL_PARAM_construct_size_t("key-mesh", &v);
	T(EVP_CIPHER_CTX_set_params(ctx, params));
    }
    for (msg = 0; msg < 2; msg++) {
	if (msg > 0)
	    T(EVP_CipherInit_ex(ctx, NULL, NULL, NULL, iv, 1));
	memset(c, 0xff, size);
	T(EVP_CipherUpdate(ctx, c, &outlen, pt, (int)size));
	test = (size_t)outlen != size || memcmp(c, exp, size);
	ret |= test;
    }
    TEST_ASSERT(ret);
    EVP_CIPHER_CTX_free(ctx);

    return ret;
}

static unsigned int expected_mode_for_cipher(const char *name)
{
    if (strcmp(name, SN_grasshopper_cfb) == 0)
        return EVP_CIPH_CFB_MODE;
    if (strcmp(name, SN_grasshopper_ofb) == 0)
        return EVP_CIPH_OFB_MODE;
    if (strcmp(name, SN_grasshopper_ecb) == 0)
        return EVP_CIPH_ECB_MODE;
    if (strcmp(name, SN_grasshopper_cbc) == 0
        || strcmp(name, SN_magma_cbc) == 0)
        return EVP_CIPH_CBC_MODE;
    if (strcmp(name, SN_grasshopper_ctr) == 0
        || strcmp(name, SN_magma_ctr) == 0
        || strcmp(name, SN_id_tc26_cipher_gostr3412_2015_kuznyechik_ctracpkm) == 0)
        return EVP_CIPH_CTR_MODE;

    return 0;
}

static int test_provider_mode_param(const EVP_CIPHER *type, const char *name,
                                    unsigned int expected_mode)
{
    OSSL_PARAM params[] = {
        OSSL_PARAM_END, OSSL_PARAM_END
    };
    unsigned int mode = 0;
    int test = 0;

    params[0] = OSSL_PARAM_construct_uint(OSSL_CIPHER_PARAM_MODE, &mode);
    printf("Provider mode param test [%s]: ", name);
    T(EVP_CIPHER_get_params((EVP_CIPHER *)type, params));
    TEST_ASSERT(mode != expected_mode);
    return mode != expected_mode;
}

/*
 * NOTE: gost-engine's original test_ciphers.c also had a
 * test_provider_alg_id_param() case, exercising a "alg_id_param"
 * EVP_CIPHER_CTX get-param that serializes a full AlgorithmIdentifier
 * DER blob for the cipher (used for CMS/PKCS7-style encoding). That
 * param is a gost-engine-specific extension: gost-provider's cipher
 * implementations (ciphers/cipher.c, grasshopper_cipher.c,
 * magma_cipher.c) do not implement or advertise "alg_id_param"
 * anywhere (the only ALGORITHM_ID param in this codebase is
 * OSSL_SIGNATURE_PARAM_ALGORITHM_ID in signature/signature.c, unrelated).
 * Since we must not assume gost-engine internals exist in
 * gost-provider, that sub-test is intentionally dropped rather than
 * ported -- it would simply fail EVP_CIPHER_CTX_get_params() with an
 * "unsupported" error unrelated to the actual cipher correctness this
 * file is testing.
 */

static int test_provider_padded_decrypt_case(const EVP_CIPHER *type,
                                             const char *name,
                                             const unsigned char *key,
                                             const unsigned char *iv,
                                             const unsigned char *pt,
                                             size_t ptlen,
                                             const size_t *chunks,
                                             size_t chunk_count)
{
    EVP_CIPHER_CTX *enc;
    EVP_CIPHER_CTX *dec;
    unsigned char ct[128];
    unsigned char out[128];
    size_t offset;
    int ctlen = 0, tmplen = 0;
    int outlen = 0, part = 0, final = 0;
    int ret = 0, test;
    size_t i;

    (void)name; /* only used in the caller's diagnostic printf() */

    enc = EVP_CIPHER_CTX_new();
    dec = EVP_CIPHER_CTX_new();
    T(enc != NULL && dec != NULL);
    T(sizeof(ct) >= ptlen + (size_t)EVP_CIPHER_block_size(type));

    T(EVP_CipherInit_ex(enc, type, NULL, key, iv, 1));
    T(EVP_CipherUpdate(enc, ct, &ctlen, pt, (int)ptlen));
    T(EVP_CipherFinal_ex(enc, ct + ctlen, &tmplen));
    ctlen += tmplen;

    memset(out, 0, sizeof(out));
    T(EVP_CipherInit_ex(dec, type, NULL, key, iv, 0));
    offset = 0;
    outlen = 0;
    for (i = 0; i < chunk_count; i++) {
        T(offset + chunks[i] <= (size_t)ctlen);
        T(EVP_CipherUpdate(dec, out + outlen, &part, ct + offset, (int)chunks[i]));
        outlen += part;
        offset += chunks[i];
    }
    T(offset == (size_t)ctlen);
    T(EVP_CipherFinal_ex(dec, out + outlen, &final));
    outlen += final;

    TEST_ASSERT((size_t)outlen != ptlen || memcmp(out, pt, ptlen));
    ret |= test;

    EVP_CIPHER_CTX_free(enc);
    EVP_CIPHER_CTX_free(dec);
    return ret;
}

static int test_provider_padded_decrypt(const EVP_CIPHER *type, const char *name,
                                        int block_size,
                                        const unsigned char *key,
                                        const unsigned char *iv)
{
    unsigned char pt_short[31];
    unsigned char pt_long[63];
    size_t short_chunks[2];
    size_t long_chunks[2];
    size_t mixed_chunks[3];
    size_t ctlen;
    int ret = 0;
    size_t i;

    if (EVP_CIPHER_block_size(type) == 1)
        return 0;

    for (i = 0; i < sizeof(pt_short); i++)
        pt_short[i] = (unsigned char)(0x10 + i);
    for (i = 0; i < sizeof(pt_long); i++)
        pt_long[i] = (unsigned char)(0x80 + i);

    printf("Provider padded decrypt regressions [%s]\n", name);

    short_chunks[0] = (size_t)block_size - 1;
    short_chunks[1] = 1;
    ret |= test_provider_padded_decrypt_case(type, name, key, iv,
                                             pt_short, (size_t)block_size - 3,
                                             short_chunks, 2);

    ctlen = (size_t)(block_size * 2);
    long_chunks[0] = ctlen - 1;
    long_chunks[1] = 1;
    ret |= test_provider_padded_decrypt_case(type, name, key, iv,
                                             pt_long, (size_t)(block_size * 2 - 1),
                                             long_chunks, 2);

    mixed_chunks[0] = 1;
    mixed_chunks[1] = (size_t)block_size - 2;
    mixed_chunks[2] = ctlen - mixed_chunks[0] - mixed_chunks[1];
    ret |= test_provider_padded_decrypt_case(type, name, key, iv,
                                             pt_long, (size_t)(block_size * 2 - 1),
                                             mixed_chunks, 3);

    return ret;
}

/*
 * GOST 28147-89 CFB and CNT with CryptoPro key meshing (RFC 4357 2.3.2,
 * every 1024 bytes) across several EVP_CipherUpdate() calls. 3000 bytes
 * of (i * 7 + 1) & 0xff are encrypted with the default parameter set
 * (id-tc26-gost-28147-param-Z, meshing on) in one call and in chunks of
 * 1, 7, 8, 1000, 1024 and 1025 bytes; every result must equal the
 * reference, the SHA-256 of the ciphertext produced by gost-engine
 * (OpenSSL 3.6.0, "openssl enc -gost89 / -gost89-cnt" with the key and IV
 * below). CFB once lost the meshing position at every call boundary, so
 * output depended on how the data was split and did not interoperate with
 * gost-engine beyond 1 KB.
 */
static int test_gost89_meshing(void)
{
    static const unsigned char key[32] = {
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    };
    static const unsigned char iv[8] = {
        0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef,
    };
    static const struct {
        const char *name;
        unsigned char sha256[32];
    } cases[] = {
        { "gost89", {
            0xb7, 0xaf, 0x32, 0xf8, 0x84, 0x11, 0x17, 0xa5,
            0xf1, 0x66, 0xa0, 0x45, 0xb9, 0x3c, 0x47, 0x99,
            0xa8, 0xdf, 0x30, 0x3d, 0x93, 0xc2, 0x9b, 0xac,
            0x4a, 0x8b, 0x3b, 0x32, 0x49, 0x73, 0x30, 0xd5 } },
        { "gost89-cnt", {
            0x79, 0x58, 0xcc, 0x0f, 0xa7, 0xe5, 0x5d, 0x88,
            0x90, 0x2a, 0xea, 0xf3, 0x62, 0x92, 0xd4, 0xd7,
            0xb3, 0xb8, 0xd0, 0x44, 0xc2, 0x90, 0x61, 0x2c,
            0xd7, 0x7c, 0x55, 0x6e, 0x82, 0x1c, 0xbf, 0x99 } },
    };
    static const size_t chunks[] = { 3000, 1, 7, 8, 1000, 1024, 1025 };
    unsigned char pt[3000], ct[3000], dec[3000], md[32];
    unsigned int mdlen;
    size_t c, k, off;
    int ret = 0, test, len;

    for (off = 0; off < sizeof(pt); off++)
        pt[off] = (unsigned char)(off * 7 + 1);

    for (c = 0; c < OSSL_NELEM(cases); c++) {
        EVP_CIPHER *ciph;
        EVP_CIPHER_CTX *ctx;

        T(ciph = EVP_CIPHER_fetch(NULL, cases[c].name, NULL));
        T(ctx = EVP_CIPHER_CTX_new());
        for (k = 0; k < OSSL_NELEM(chunks); k++) {
            printf("%s key meshing, %zu-byte updates: ", cases[c].name, chunks[k]);
            T(EVP_CipherInit_ex(ctx, ciph, NULL, key, iv, 1));
            for (off = 0; off < sizeof(pt); off += (size_t)len) {
                size_t n = sizeof(pt) - off < chunks[k] ? sizeof(pt) - off : chunks[k];

                T(EVP_CipherUpdate(ctx, ct + off, &len, pt + off, (int)n));
                T((size_t)len == n);
            }
            T(EVP_Digest(ct, sizeof(ct), md, &mdlen, EVP_sha256(), NULL));
            TEST_ASSERT(mdlen != sizeof(md) || memcmp(md, cases[c].sha256, sizeof(md)));
            ret |= test;

            /* decryption in the same chunks gives the plaintext back */
            T(EVP_CipherInit_ex(ctx, ciph, NULL, key, iv, 0));
            for (off = 0; off < sizeof(ct); off += (size_t)len) {
                size_t n = sizeof(ct) - off < chunks[k] ? sizeof(ct) - off : chunks[k];

                T(EVP_CipherUpdate(ctx, dec + off, &len, ct + off, (int)n));
                T((size_t)len == n);
            }
            printf("  decrypt: ");
            TEST_ASSERT(memcmp(dec, pt, sizeof(pt)));
            ret |= test;
        }
        EVP_CIPHER_CTX_free(ctx);
        EVP_CIPHER_free(ciph);
    }
    return ret;
}

/*
 * CTR-ACPKM section size when the cipher is described by an
 * AlgorithmIdentifier (CMS, PBES2/PKCS#12): Р 1323565.1.025-2019 8.3.1
 * sets N = 8 KB for Magma and 256 KB for Kuznyechik, against the default
 * 1 KB / 4 KB of Р 1323565.1.017-2018 that TLS 1.2 keeps. Key 00..1f, the
 * parameters SEQUENCE { OCTET STRING ukm }, ukm = a0 a1 ... (IV || 8-byte
 * filler or OMAC kdf_seed), set as CMS does it: init without a key,
 * EVP_CIPHER_asn1_to_param(), then the key. The input, (i * 7 + 1) & 0xff,
 * crosses several sections. The reference is the SHA-256 of the
 * EVP_CipherUpdate() output of gost-engine (OpenSSL 3.6.0) for the same
 * calls (develop/acpkm/acpkm_ref.c). The provider once kept the default
 * section here and so failed to read engine's CMS and PKCS#12 data larger
 * than 1 KB (Magma) or 4 KB (Kuznyechik).
 */
static int test_acpkm_algid_section(void)
{
    static const struct {
        const char *name;
        size_t len;
        unsigned char sha256[32];
    } cases[] = {
        { "kuznyechik-ctr-acpkm", 300000, {
            0x3c, 0x79, 0xa1, 0x71, 0x3e, 0x3a, 0xb2, 0xd7,
            0x4e, 0x68, 0x63, 0x43, 0xd1, 0xd6, 0x80, 0xe2,
            0x0a, 0x42, 0xa2, 0xff, 0xdc, 0xcc, 0x6f, 0xff,
            0x0e, 0xf2, 0x88, 0x04, 0x29, 0xb8, 0x27, 0xa0 } },
        { "magma-ctr-acpkm", 20000, {
            0x32, 0x80, 0x47, 0x0c, 0x99, 0x0d, 0xc4, 0xe6,
            0x66, 0x0a, 0xe8, 0x4b, 0x7c, 0x67, 0x0d, 0xdc,
            0x96, 0x33, 0x2e, 0x49, 0x84, 0xd6, 0xf1, 0xcc,
            0x8e, 0x38, 0x5c, 0x50, 0x5c, 0x84, 0x75, 0x97 } },
        { "kuznyechik-ctr-acpkm-omac", 300000, {
            0xe7, 0xfc, 0xd3, 0xa6, 0x50, 0x14, 0x58, 0x7a,
            0x06, 0x60, 0xec, 0xe2, 0xf8, 0xd5, 0xf9, 0x65,
            0x02, 0x47, 0xd5, 0x24, 0x86, 0xf2, 0x6a, 0x35,
            0xda, 0x4e, 0x45, 0xc7, 0x42, 0x71, 0x1a, 0x75 } },
        { "magma-ctr-acpkm-omac", 20000, {
            0xc3, 0x7a, 0x58, 0x20, 0x32, 0x7d, 0x81, 0xc0,
            0x03, 0x6d, 0xe7, 0xb9, 0x1e, 0xa8, 0x8c, 0x07,
            0x8d, 0x35, 0x05, 0x45, 0x05, 0xc7, 0x96, 0xb8,
            0x69, 0x77, 0x4d, 0xe9, 0x96, 0x34, 0x57, 0x64 } },
    };
    unsigned char key[32], der[4 + 16], md[32];
    unsigned char *pt, *ct;
    unsigned int mdlen;
    size_t c, i;
    int ret = 0, test, len;

    for (i = 0; i < sizeof(key); i++)
        key[i] = (unsigned char)i;
    T(pt = OPENSSL_malloc(300000));
    T(ct = OPENSSL_malloc(300000));
    for (i = 0; i < 300000; i++)
        pt[i] = (unsigned char)(i * 7 + 1);

    for (c = 0; c < OSSL_NELEM(cases); c++) {
        EVP_CIPHER *ciph;
        EVP_CIPHER_CTX *ctx;
        ASN1_TYPE *algid;
        const unsigned char *derp;
        int ukmlen;

        T(ciph = EVP_CIPHER_fetch(NULL, cases[c].name, NULL));
        T(ctx = EVP_CIPHER_CTX_new());
        ukmlen = EVP_CIPHER_get_iv_length(ciph) + 8;
        der[0] = 0x30;
        der[1] = (unsigned char)(ukmlen + 2);
        der[2] = 0x04;
        der[3] = (unsigned char)ukmlen;
        for (i = 0; i < (size_t)ukmlen; i++)
            der[4 + i] = (unsigned char)(0xa0 + i);
        derp = der;
        T(algid = d2i_ASN1_TYPE(NULL, &derp, ukmlen + 4));

        printf("%s, %zu bytes, AlgorithmIdentifier section size: ",
               cases[c].name, cases[c].len);
        T(EVP_CipherInit_ex(ctx, ciph, NULL, NULL, NULL, 1));
        T(EVP_CIPHER_asn1_to_param(ctx, algid) > 0);
        T(EVP_CipherInit_ex(ctx, NULL, NULL, key, NULL, -1));
        T(EVP_CipherUpdate(ctx, ct, &len, pt, (int)cases[c].len));
        T((size_t)len == cases[c].len);
        T(EVP_Digest(ct, cases[c].len, md, &mdlen, EVP_sha256(), NULL));
        TEST_ASSERT(mdlen != sizeof(md) || memcmp(md, cases[c].sha256, sizeof(md)));
        ret |= test;

        /*
         * The sender side of CMS: key and IV first, then the parameters
         * are written (EVP_CIPHER_param_to_asn1). Without OMAC the random
         * filler of the written ukm does not change the ciphertext.
         */
        if (strstr(cases[c].name, "omac") == NULL) {
            ASN1_TYPE *out;

            printf("%s, %zu bytes, sender side: ", cases[c].name, cases[c].len);
            T(out = ASN1_TYPE_new());
            T(EVP_CipherInit_ex(ctx, ciph, NULL, key, der + 4, 1));
            T(EVP_CIPHER_param_to_asn1(ctx, out) > 0);
            T(EVP_CipherUpdate(ctx, ct, &len, pt, (int)cases[c].len));
            T((size_t)len == cases[c].len);
            T(EVP_Digest(ct, cases[c].len, md, &mdlen, EVP_sha256(), NULL));
            TEST_ASSERT(mdlen != sizeof(md) || memcmp(md, cases[c].sha256, sizeof(md)));
            ret |= test;
            ASN1_TYPE_free(out);
        }

        ASN1_TYPE_free(algid);
        EVP_CIPHER_CTX_free(ctx);
        EVP_CIPHER_free(ciph);
    }
    OPENSSL_free(pt);
    OPENSSL_free(ct);
    return ret;
}

static void warn_if_untested(const EVP_CIPHER *ciph, void *provider)
{
    const struct testcase *t;

    if (provider != EVP_CIPHER_get0_provider(ciph))
        return;

    for (t = testcases; t->algname; t++)
        if (EVP_CIPHER_is_a(ciph, t->algname))
            break;
    if (!t->algname)
        printf(cMAGENT "Cipher %s is untested!" cNORM "\n", EVP_CIPHER_name(ciph));
}

static void warn_all_untested(void)
{
    /* Module name is "gost" (OUTPUT_NAME set in CMakeLists.txt), not
     * gost-engine's "gostprov". */
    if (OSSL_PROVIDER_available(NULL, "gost")) {
        OSSL_PROVIDER *prov;

        T(prov = OSSL_PROVIDER_load(NULL, "gost"));
        EVP_CIPHER_do_all_provided(NULL,
                                   (void (*)(EVP_CIPHER *, void *))warn_if_untested,
                                   prov);

        OSSL_PROVIDER_unload(prov);
    }
}

int main(int argc, char **argv)
{
    int ret = 0;
    const struct testcase *t;

    (void)argc;
    (void)argv;

#if MIPSEL
    /* Trigger SIGBUS for unaligned access. */
    sysmips(MIPS_FIXADE, 0);
#endif

    for (t = testcases; t->algname; t++) {
	int inplace;
	const char *standard = t->acpkm? "R 23565.1.017-2018" : "GOST R 34.13-2015";

	EVP_CIPHER *ciph;

	T(ciph = EVP_CIPHER_fetch(NULL, t->algname, NULL));

	printf(cBLUE "# Tests for %s [%s]" cNORM "\n", t->algname, standard);
	for (inplace = 0; inplace <= 1; inplace++)
	    ret |= test_block(ciph, t->algname, t->block,
		t->plaintext, t->key, t->expected, t->size,
		t->iv, t->iv_size, t->acpkm, inplace);
	if (t->stream) {
	    ret |= test_stream(ciph, t->algname,
		t->plaintext, t->key, t->expected, t->size,
		t->iv, t->iv_size, t->acpkm);
	    ret |= test_stream_reinit(ciph, t->algname,
		t->plaintext, t->key, t->expected, t->size,
		t->iv, t->acpkm);
	}

        ret |= test_provider_mode_param(ciph, t->algname,
                                        expected_mode_for_cipher(t->algname));
        ret |= test_provider_padded_decrypt(ciph, t->algname, t->block,
                                            t->key, t->iv);

	EVP_CIPHER_free(ciph);
    }

    printf(cBLUE "# Tests for GOST 28147-89 key meshing across updates" cNORM "\n");
    ret |= test_gost89_meshing();

    printf(cBLUE "# Tests for CTR-ACPKM section size in CMS and PKCS#12 [R 1323565.1.025-2019]" cNORM "\n");
    ret |= test_acpkm_algid_section();

    warn_all_untested();

    if (ret)
	printf(cDRED "= Some tests FAILED!" cNORM "\n");
    else
	printf(cDGREEN "= All tests passed!" cNORM "\n");
    return ret;
}

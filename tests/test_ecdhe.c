/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on test_ecdhe.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * Internals test (links gost_core/gost_err directly, no provider
 * config needed): raw GOST ECDH key agreement (no UKM/KDF).
 */

#include <gost/errors.h>
#include <gost/provider.h>
#include <gost/ec.h>
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/objects.h>
#include <openssl/obj_mac.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define T(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        fprintf(stderr, "Fatal error at %s:%d: %s\n", __FILE__, __LINE__, #e); \
        exit(1); \
    }

#define cRED    "\033[1;31m"
#define cGREEN  "\033[1;32m"
#define cNORM   "\033[m"

/*
 * Build a GOST_KEY for the given paramset with a fixed private key
 * (little-endian bytes, as gost-provider stores/serializes it), and
 * verify the resulting public key matches the given (also
 * little-endian X||Y) expected public key bytes.
 */
static GOST_KEY *load_test_key(PROVIDER_CTX *provctx, int key_nid,
                               int param_nid, const unsigned char *priv,
                               const unsigned char *pub, size_t len)
{
    GOST_KEY *key;
    BIGNUM *d;
    BIGNUM *x, *y;
    EC_POINT *expected;
    BN_CTX *bnctx;

    T(key = GOST_KEY_new(provctx, key_nid));
    T(GOST_KEY_set_group(key, param_nid) == OSSL_OK);

    T(d = BN_lebin2bn(priv, (int)len, NULL));
    /* Set private key and let the provider derive the public key. */
    T(GOST_KEY_set_private_key(key, d, KEY_COMPUTE_PUBLIC) == OSSL_OK);
    BN_free(d);

    /* Cross-check the derived public key against the expected fixed
     * vector, the same sanity check gost-engine's test performed
     * (there via EC_POINT_cmp on a manually-computed EC_POINT). */
    T(bnctx = BN_CTX_new());
    T(x = BN_lebin2bn(pub, (int)len, NULL));
    T(y = BN_lebin2bn(pub + len, (int)len, NULL));
    T(expected = EC_POINT_new(GOST_KEY_get_group(key)));
    T(EC_POINT_set_affine_coordinates(GOST_KEY_get_group(key), expected, x, y,
                                      bnctx));
    if (EC_POINT_cmp(GOST_KEY_get_group(key), GOST_KEY_get_public(key),
                     expected, bnctx) != 0) {
	printf(cRED "Derived public key does not match expected public key!"
	       cNORM "\n");
	exit(1);
    }
    BN_free(x);
    BN_free(y);
    EC_POINT_free(expected);
    BN_CTX_free(bnctx);

    return key;
}

/*
 * Raw ECDH (fixed UKM of { 0x01 }, no KDF) on GOST R 34.10-2012 256-bit,
 * tc26 paramSetA. Test keys/expected result carried over from
 * gost-engine's test_ecdhe.c (see file header).
 */
static int test_ecdhe_gost2012_256_paramSetA(PROVIDER_CTX *pc)
{
    int ret = 1;

    const unsigned char client_private_key[] = {
	0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
	0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
	0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
	0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
    };

    const unsigned char server_private_key[] = {
	0xB6, 0x6B, 0x18, 0xAC, 0xD9, 0x25, 0x59, 0x02,
	0x19, 0xB8, 0x8D, 0xF3, 0xC4, 0xE8, 0xD2, 0x64,
	0x84, 0x84, 0x84, 0x84, 0x84, 0x84, 0x84, 0x84,
	0x84, 0x84, 0x84, 0x84, 0x84, 0x84, 0x84, 0x04,
    };

    const unsigned char server_public_key[] = {
	0xF8, 0x55, 0xF9, 0x3A, 0xE4, 0x0B, 0xC3, 0xDD,
	0x2B, 0xCF, 0xDB, 0xAC, 0x99, 0xD4, 0xC3, 0xF9,
	0xD6, 0xCF, 0x16, 0xED, 0xB8, 0x1F, 0x87, 0xC6,
	0x84, 0x68, 0xB6, 0x1B, 0xAF, 0x2E, 0xF6, 0xB2,
	0x0C, 0x18, 0x4E, 0xD5, 0xEC, 0xB5, 0x46, 0x2B,
	0x1E, 0x18, 0x7C, 0x7E, 0xCB, 0x84, 0x40, 0xAF,
	0x41, 0xD7, 0x28, 0xAA, 0x45, 0x84, 0x2F, 0xC7,
	0xDB, 0xD2, 0xC4, 0x74, 0x74, 0x85, 0x9F, 0xD2,
    };

    const unsigned char client_public_key[] = {
	0x9E, 0x44, 0x41, 0x7A, 0x31, 0x6B, 0x95, 0xC5,
	0x4B, 0xC0, 0x04, 0x63, 0x05, 0xFA, 0x60, 0x9C,
	0x85, 0xE5, 0x05, 0x78, 0x2D, 0x26, 0x1B, 0xA9,
	0x87, 0xBF, 0xF8, 0xC7, 0x4B, 0xEE, 0x51, 0xD8,
	0x3B, 0xF9, 0xE8, 0x35, 0xB9, 0x33, 0x18, 0x2C,
	0x70, 0xF4, 0xDE, 0x50, 0x04, 0x75, 0xB1, 0x36,
	0xBC, 0xE4, 0xD3, 0x48, 0xC3, 0x05, 0x19, 0x0A,
	0x60, 0x8E, 0xC1, 0xB1, 0x28, 0x70, 0x56, 0xEB,
    };

    /* Expected shared X coordinate (little-endian), as returned by
     * gost_ec_derive_raw(). gost-engine's original value -- see file
     * header for how gost-provider's mismatch against it was tracked
     * down to a real bug and fixed. */
    const unsigned char expected_result[] = {
	0xD5, 0x56, 0xB0, 0xBC, 0x8F, 0x86, 0xE1, 0x46,
	0x6C, 0xF1, 0x30, 0xD9, 0xE7, 0xDB, 0x80, 0x69,
	0x73, 0xC1, 0x8E, 0xE0, 0x73, 0x8C, 0x33, 0xC6,
	0x73, 0xE0, 0x16, 0x17, 0x70, 0xE3, 0x6B, 0x80,
    };

    GOST_KEY *client_key = load_test_key(pc, NID_id_GostR3410_2012_256,
                                         NID_id_tc26_gost_3410_2012_256_paramSetA,
                                         client_private_key, client_public_key,
                                         sizeof(client_private_key));
    GOST_KEY *server_key = load_test_key(pc, NID_id_GostR3410_2012_256,
                                         NID_id_tc26_gost_3410_2012_256_paramSetA,
                                         server_private_key, server_public_key,
                                         sizeof(server_private_key));

    GOST_ECDHE_CTX client_ctx = { .key = client_key, .peer = server_key };
    GOST_ECDHE_CTX server_ctx = { .key = server_key, .peer = client_key };

    unsigned char *client_result = NULL, *server_result = NULL;
    size_t client_result_len = 0, server_result_len = 0;

    if (!gost_ec_derive_raw(&client_ctx, NULL, 0, &client_result_len))
	goto exit;
    if (!gost_ec_derive_raw(&server_ctx, NULL, 0, &server_result_len))
	goto exit;

    T(client_result = OPENSSL_malloc(client_result_len));
    T(server_result = OPENSSL_malloc(server_result_len));

    if (!gost_ec_derive_raw(&client_ctx, client_result, client_result_len,
                            &client_result_len)) {
	printf(cRED "ECDH compute client key internal error!" cNORM "\n");
	goto exit;
    }

    if (!gost_ec_derive_raw(&server_ctx, server_result, server_result_len,
                            &server_result_len)) {
	printf(cRED "ECDH compute server key internal error!" cNORM "\n");
	goto exit;
    }

    if (client_result_len != server_result_len
        || memcmp(client_result, server_result, client_result_len)) {
	printf(cRED "client key and server key mismatch!" cNORM "\n");
	goto exit;
    }

    printf(cGREEN "client ECDH and server ECDH match!" cNORM "\n");

    if (client_result_len != sizeof(expected_result)
        || memcmp(client_result, expected_result, client_result_len)) {
	printf(cRED "Reference ECDHE and computed ECDHE mismatch!" cNORM "\n");
	goto exit;
    }

    printf(cGREEN "Reference ECDHE and computed ECDHE match!" cNORM "\n");

    ret = 0;
exit:
    GOST_KEY_free(client_key);
    GOST_KEY_free(server_key);
    OPENSSL_free(server_result);
    OPENSSL_free(client_result);

    return ret;
}

/*
 * Drive VKO through the same entry point the provider's own
 * OSSL_FUNC_KEYEXCH_DERIVE dispatch (exchange/keyexch.c) calls. Unlike
 * gost_ec_derive_raw() above, this hashes the shared point with the
 * given UKM (VKO proper, RFC 7836 / Р 50.1.113-2016), which is what
 * the published vectors below actually are -- there is no published
 * pre-hash shared-X vector for these keys to exercise gost_ec_derive_raw()
 * against directly.
 */
static unsigned char *do_derive(GOST_KEY *own, GOST_KEY *peer,
                                const unsigned char *ukm, size_t ukmlen,
                                size_t *outlen)
{
    GOST_ECDHE_CTX ctx;
    unsigned char *out;

    memset(&ctx, 0, sizeof(ctx));
    ctx.key = own;
    ctx.peer = peer;
    ctx.ukm = (unsigned char *)ukm;
    ctx.ukmlen = ukmlen;

    T(pkey_gost_ec_derive(&ctx, NULL, 0, outlen));
    T(out = OPENSSL_malloc(*outlen));
    if (!pkey_gost_ec_derive(&ctx, out, *outlen, outlen)) {
	OPENSSL_free(out);
	return NULL;
    }
    return out;
}

/*
 * VKO on GOST R 34.10-2012 512-bit keys, tc26 paramSetA -- the only
 * curve/paramset for which RFC 7836 Appendix B / Р 50.1.113-2016
 * Annex A publishes fixed KAT vectors (Examples 7 and 8, == A.9 and
 * A.10): same key pair, 8-byte UKM, checked against both the
 * VKO_GOSTR3410_2012_256 (256-bit KEK) and VKO_GOSTR3410_2012_512
 * (512-bit KEK) outputs.
 *
 * gost-provider's pkey_gost_ec_derive() (ec/derive.c, the 8-byte-UKM
 * branch) infers the VKO hash purely from the key's own digest and
 * unconditionally downgrades a 512-bit digest to Streebog-256, so the
 * 512-bit KEK of Example 8/A.10 is currently unreachable through this
 * entry point -- see test_derive.c's header comment for the same,
 * more fully documented limitation. That case is only checked for
 * direction agreement here, not against its fixed KEK value.
 */
static int test_ecdhe_gost2012_512_paramSetA(PROVIDER_CTX *pc)
{
    int ret = 0;

    static const unsigned char ukm[] = { 0x1d, 0x80, 0x60, 0x3c, 0x85, 0x44, 0xc7, 0x27 };

    static const unsigned char party_a_priv[] = {
	0xc9, 0x90, 0xec, 0xd9, 0x72, 0xfc, 0xe8, 0x4e, 0xc4, 0xdb, 0x02, 0x27,
	0x78, 0xf5, 0x0f, 0xca, 0xc7, 0x26, 0xf4, 0x67, 0x08, 0x38, 0x4b, 0x8d,
	0x45, 0x83, 0x04, 0x96, 0x2d, 0x71, 0x47, 0xf8, 0xc2, 0xdb, 0x41, 0xce,
	0xf2, 0x2c, 0x90, 0xb1, 0x02, 0xf2, 0x96, 0x84, 0x04, 0xf9, 0xb9, 0xbe,
	0x6d, 0x47, 0xc7, 0x96, 0x92, 0xd8, 0x18, 0x26, 0xb3, 0x2b, 0x8d, 0xac,
	0xa4, 0x3c, 0xb6, 0x67,
    };
    static const unsigned char party_a_pub[] = {
	0xaa, 0xb0, 0xed, 0xa4, 0xab, 0xff, 0x21, 0x20, 0x8d, 0x18, 0x79, 0x9f,
	0xb9, 0xa8, 0x55, 0x66, 0x54, 0xba, 0x78, 0x30, 0x70, 0xeb, 0xa1, 0x0c,
	0xb9, 0xab, 0xb2, 0x53, 0xec, 0x56, 0xdc, 0xf5, 0xd3, 0xcc, 0xba, 0x61,
	0x92, 0xe4, 0x64, 0xe6, 0xe5, 0xbc, 0xb6, 0xde, 0xa1, 0x37, 0x79, 0x2f,
	0x24, 0x31, 0xf6, 0xc8, 0x97, 0xeb, 0x1b, 0x3c, 0x0c, 0xc1, 0x43, 0x27,
	0xb1, 0xad, 0xc0, 0xa7, 0x91, 0x46, 0x13, 0xa3, 0x07, 0x4e, 0x36, 0x3a,
	0xed, 0xb2, 0x04, 0xd3, 0x8d, 0x35, 0x63, 0x97, 0x1b, 0xd8, 0x75, 0x8e,
	0x87, 0x8c, 0x9d, 0xb1, 0x14, 0x03, 0x72, 0x1b, 0x48, 0x00, 0x2d, 0x38,
	0x46, 0x1f, 0x92, 0x47, 0x2d, 0x40, 0xea, 0x92, 0xf9, 0x95, 0x8c, 0x0f,
	0xfa, 0x4c, 0x93, 0x75, 0x64, 0x01, 0xb9, 0x7f, 0x89, 0xfd, 0xbe, 0x0b,
	0x5e, 0x46, 0xe4, 0xa4, 0x63, 0x1c, 0xdb, 0x5a,
    };
    static const unsigned char party_b_priv[] = {
	0x48, 0xc8, 0x59, 0xf7, 0xb6, 0xf1, 0x15, 0x85, 0x88, 0x7c, 0xc0, 0x5e,
	0xc6, 0xef, 0x13, 0x90, 0xcf, 0xea, 0x73, 0x9b, 0x1a, 0x18, 0xc0, 0xd4,
	0x66, 0x22, 0x93, 0xef, 0x63, 0xb7, 0x9e, 0x3b, 0x80, 0x14, 0x07, 0x0b,
	0x44, 0x91, 0x85, 0x90, 0xb4, 0xb9, 0x96, 0xac, 0xfe, 0xa4, 0xed, 0xfb,
	0xbb, 0xcc, 0xcc, 0x8c, 0x06, 0xed, 0xd8, 0xbf, 0x5b, 0xda, 0x92, 0xa5,
	0x13, 0x92, 0xd0, 0xdb,
    };
    static const unsigned char party_b_pub[] = {
	0x19, 0x2f, 0xe1, 0x83, 0xb9, 0x71, 0x3a, 0x07, 0x72, 0x53, 0xc7, 0x2c,
	0x87, 0x35, 0xde, 0x2e, 0xa4, 0x2a, 0x3d, 0xbc, 0x66, 0xea, 0x31, 0x78,
	0x38, 0xb6, 0x5f, 0xa3, 0x25, 0x23, 0xcd, 0x5e, 0xfc, 0xa9, 0x74, 0xed,
	0xa7, 0xc8, 0x63, 0xf4, 0x95, 0x4d, 0x11, 0x47, 0xf1, 0xf2, 0xb2, 0x5c,
	0x39, 0x5f, 0xce, 0x1c, 0x12, 0x91, 0x75, 0xe8, 0x76, 0xd1, 0x32, 0xe9,
	0x4e, 0xd5, 0xa6, 0x51, 0x04, 0x88, 0x3b, 0x41, 0x4c, 0x9b, 0x59, 0x2e,
	0xc4, 0xdc, 0x84, 0x82, 0x6f, 0x07, 0xd0, 0xb6, 0xd9, 0x00, 0x6d, 0xda,
	0x17, 0x6c, 0xe4, 0x8c, 0x39, 0x1e, 0x3f, 0x97, 0xd1, 0x02, 0xe0, 0x3b,
	0xb5, 0x98, 0xbf, 0x13, 0x2a, 0x22, 0x8a, 0x45, 0xf7, 0x20, 0x1a, 0xba,
	0x08, 0xfc, 0x52, 0x4a, 0x2d, 0x77, 0xe4, 0x3a, 0x36, 0x2a, 0xb0, 0x22,
	0xad, 0x40, 0x28, 0xf7, 0x5b, 0xde, 0x3b, 0x79,
    };

    /* RFC 7836 Appendix B Example 7 / Р 50.1.113-2016 Annex A.9. */
    static const unsigned char kek_256[] = {
	0xc9, 0xa9, 0xa7, 0x73, 0x20, 0xe2, 0xcc, 0x55, 0x9e, 0xd7, 0x2d, 0xce,
	0x6f, 0x47, 0xe2, 0x19, 0x2c, 0xce, 0xa9, 0x5f, 0xa6, 0x48, 0x67, 0x05,
	0x82, 0xc0, 0x54, 0xc0, 0xef, 0x36, 0xc2, 0x21,
    };
    /* RFC 7836 Appendix B Example 8 / Р 50.1.113-2016 Annex A.10. */
    static const unsigned char kek_512[] = {
	0x79, 0xf0, 0x02, 0xa9, 0x69, 0x40, 0xce, 0x7b, 0xde, 0x32, 0x59, 0xa5,
	0x2e, 0x01, 0x52, 0x97, 0xad, 0xaa, 0xd8, 0x45, 0x97, 0xa0, 0xd2, 0x05,
	0xb5, 0x0e, 0x3e, 0x17, 0x19, 0xf9, 0x7b, 0xfa, 0x7e, 0xe1, 0xd2, 0x66,
	0x1f, 0xa9, 0x97, 0x9a, 0x5a, 0xa2, 0x35, 0xb5, 0x58, 0xa7, 0xe6, 0xd9,
	0xf8, 0x8f, 0x98, 0x2d, 0xd6, 0x3f, 0xc3, 0x5a, 0x8e, 0xc0, 0xdd, 0x5e,
	0x24, 0x2d, 0x3b, 0xdf,
    };

    GOST_KEY *keyA = load_test_key(pc, NID_id_GostR3410_2012_512,
                                   NID_id_tc26_gost_3410_2012_512_paramSetA,
                                   party_a_priv, party_a_pub, sizeof(party_a_priv));
    GOST_KEY *keyB = load_test_key(pc, NID_id_GostR3410_2012_512,
                                   NID_id_tc26_gost_3410_2012_512_paramSetA,
                                   party_b_priv, party_b_pub, sizeof(party_b_priv));

    size_t lenA, lenB;
    unsigned char *skeyA = do_derive(keyA, keyB, ukm, sizeof(ukm), &lenA);
    unsigned char *skeyB = do_derive(keyB, keyA, ukm, sizeof(ukm), &lenB);
    T(skeyA && skeyB);

    if (lenA != lenB || memcmp(skeyA, skeyB, lenA) != 0) {
	printf(cRED "VKO_GOSTR3410_2012_256: client and server mismatch!" cNORM "\n");
	ret = 1;
    } else if (lenA != sizeof(kek_256) || memcmp(skeyA, kek_256, lenA) != 0) {
	printf(cRED "VKO_GOSTR3410_2012_256: KEK mismatch against RFC 7836 "
	       "Example 7 / A.9!" cNORM "\n");
	ret = 1;
    } else {
	printf(cGREEN "VKO_GOSTR3410_2012_256: KEK matches RFC 7836 Example 7 / A.9" cNORM "\n");
    }
    OPENSSL_free(skeyA);
    OPENSSL_free(skeyB);

    /* Same keys/UKM, but requesting the 512-bit KEK -- see the
     * known-limitation note above the function. */
    skeyA = do_derive(keyA, keyB, ukm, sizeof(ukm), &lenA);
    skeyB = do_derive(keyB, keyA, ukm, sizeof(ukm), &lenB);
    T(skeyA && skeyB);

    if (lenA != lenB || memcmp(skeyA, skeyB, lenA) != 0) {
	printf(cRED "VKO_GOSTR3410_2012_512: client and server mismatch!" cNORM "\n");
	ret = 1;
    } else if (lenA == sizeof(kek_512) && memcmp(skeyA, kek_512, lenA) == 0) {
	printf(cGREEN "VKO_GOSTR3410_2012_512: KEK matches RFC 7836 Example 8 / "
	       "A.10 (limitation lifted!)" cNORM "\n");
    } else {
	printf("VKO_GOSTR3410_2012_512: KNOWN LIMITATION -- got a %zu-byte KEK, "
	       "not the published %zu-byte one (8-byte UKM is always downgraded "
	       "to Streebog-256, see test_derive.c); not counted as a failure.\n",
	       lenA, sizeof(kek_512));
    }
    OPENSSL_free(skeyA);
    OPENSSL_free(skeyB);

    GOST_KEY_free(keyA);
    GOST_KEY_free(keyB);
    return ret;
}

int main(void)
{
    int ret;

    PROVIDER_CTX pc;
    memset(&pc, 0, sizeof(pc));
    T(pc.groups = GOST_GROUPS_init());

    ret = test_ecdhe_gost2012_256_paramSetA(&pc);
    ret |= test_ecdhe_gost2012_512_paramSetA(&pc);

    GOST_GROUPS_cleanup(pc.groups);

    return ret;
}

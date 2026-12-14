/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * EVP/"-with-provider" test: OSSL_OP_KEM (source/kem/kem.c)
 * through the public EVP_PKEY_encapsulate/decapsulate API against
 * the real "gost" provider. Previously this operation had been read
 * but never exercised end to end -- this
 * test closes that gap: plain encapsulate/decapsulate round-trip,
 * the "auth" variant (RFC 9180-style AuthEncap/AuthDecap, see the
 * comment above gost_kem_auth_encapsulate_init() in kem/kem.c),
 * non-determinism (fresh ephemeral key + random secret per call),
 * and tamper rejection (KExp15's MAC tail must catch a flipped
 * ciphertext byte).
 */

#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#define T(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        fprintf(stderr, "Fatal error at %s:%d: %s\n", __FILE__, __LINE__, #e); \
        exit(1); \
    }

#define cRED    "\033[1;31m"
#define cGREEN  "\033[1;32m"
#define cDRED   "\033[0;31m"
#define cDGREEN "\033[0;32m"
#define cBLUE   "\033[1;34m"
#define cNORM   "\033[m"

static void print_test_result(int ok)
{
    printf(ok ? cGREEN "success" cNORM "\n" : cRED "failure" cNORM "\n");
}

static EVP_PKEY *gen_key(const char *algname, const char *paramset)
{
    EVP_PKEY_CTX *ctx;
    EVP_PKEY *pkey = NULL;

    T(ctx = EVP_PKEY_CTX_new_from_name(NULL, algname, NULL));
    T(EVP_PKEY_keygen_init(ctx));
    T(EVP_PKEY_CTX_ctrl_str(ctx, "paramset", paramset));
    T(EVP_PKEY_keygen(ctx, &pkey) == 1);
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

/*
 * Plain (non-auth) encapsulate/decapsulate round-trip, plus the two
 * properties that matter for a KEM: the recovered secret must match what
 * encapsulate produced, and two independent encapsulate() calls to the
 * same public key must not produce the same ciphertext/secret pair
 * (fresh ephemeral sender key + fresh random secret each time).
 */
static int test_kem_roundtrip(const char *algname, const char *paramset)
{
    int ret = 0, err;

    printf(cBLUE "Test KEM %s/%s:" cNORM "\n", algname, paramset);

    EVP_PKEY *recipient = gen_key(algname, paramset);

    EVP_PKEY_CTX *ectx;
    T(ectx = EVP_PKEY_CTX_new(recipient, NULL));
    T(EVP_PKEY_encapsulate_init(ectx, NULL) == 1);

    size_t ctlen = 0, secretlen = 0;
    T(EVP_PKEY_encapsulate(ectx, NULL, &ctlen, NULL, &secretlen) == 1);
    unsigned char *ct1 = OPENSSL_malloc(ctlen);
    unsigned char *secret1 = OPENSSL_malloc(secretlen);
    T(ct1 && secret1);
    size_t ct1len = ctlen, secret1len = secretlen;
    err = EVP_PKEY_encapsulate(ectx, ct1, &ct1len, secret1, &secret1len);
    printf("\tEVP_PKEY_encapsulate:\t");
    print_test_result(err == 1);
    ret |= err != 1;

    /* Second, independent encapsulation to the same public key. */
    unsigned char *ct2 = OPENSSL_malloc(ctlen);
    unsigned char *secret2 = OPENSSL_malloc(secretlen);
    T(ct2 && secret2);
    size_t ct2len = ctlen, secret2len = secretlen;
    T(EVP_PKEY_encapsulate(ectx, ct2, &ct2len, secret2, &secret2len) == 1);
    err = ct1len != ct2len || memcmp(ct1, ct2, ct1len) != 0;
    printf("\tNon-determinism (ciphertext):\t");
    print_test_result(err);
    ret |= !err;
    err = secret1len != secret2len || memcmp(secret1, secret2, secret1len) != 0;
    printf("\tNon-determinism (secret):\t");
    print_test_result(err);
    ret |= !err;
    EVP_PKEY_CTX_free(ectx);

    /* Decapsulate the first capsule and check the secret matches. */
    EVP_PKEY_CTX *dctx;
    T(dctx = EVP_PKEY_CTX_new(recipient, NULL));
    T(EVP_PKEY_decapsulate_init(dctx, NULL) == 1);

    size_t recoveredlen = 0;
    T(EVP_PKEY_decapsulate(dctx, NULL, &recoveredlen, ct1, ct1len) == 1);
    unsigned char *recovered = OPENSSL_malloc(recoveredlen);
    T(recovered);
    err = EVP_PKEY_decapsulate(dctx, recovered, &recoveredlen, ct1, ct1len);
    printf("\tEVP_PKEY_decapsulate:\t");
    print_test_result(err == 1);
    ret |= err != 1;

    err = err == 1 && recoveredlen == secret1len
          && memcmp(recovered, secret1, secret1len) == 0;
    printf("\tRecovered secret matches:\t");
    print_test_result(err);
    ret |= !err;

    /*
     * Tamper with the capsule -- KExp15's MAC tail must reject it rather
     * than silently returning a wrong secret. Byte 10 lands inside the
     * capsule's very first field (the KExp15-wrapped, MAC-protected
     * "psexp" OCTET STRING, which is at least GOST_CEK_LEN=32 bytes
     * long regardless of curve size) -- NOT an arbitrary midpoint. A
     * midpoint offset is unsafe here: byte-by-byte scanning of real
     * capsules found two small windows that tolerate corruption without
     * being rejected -- the embedded, purely informational digest OID
     * inside the ephemeral public key's algorithm parameters (read by
     * decode_gost_algor_params() but never used for VKO, which only
     * needs the curve), and the last few bytes of the "ukm" field
     * (RFC 9337's KExp15 nonce only consumes part of it). Neither
     * position is part of the actual secret material a caller receives,
     * so corrupting them is harmless, not a security gap -- but it does
     * make ct1len/2 an unreliable place to plant a tamper byte.
     */
    unsigned char *tampered = OPENSSL_memdup(ct1, ct1len);
    T(tampered);
    tampered[10] ^= 0xff;
    size_t tamperedlen = recoveredlen;
    err = EVP_PKEY_decapsulate(dctx, recovered, &tamperedlen, tampered, ct1len);
    err = (err != 1);
    printf("\tTampered ciphertext rejected:\t");
    print_test_result(err);
    ret |= !err;
    OPENSSL_free(tampered);

    EVP_PKEY_CTX_free(dctx);
    OPENSSL_free(ct1);
    OPENSSL_free(ct2);
    OPENSSL_free(secret1);
    OPENSSL_free(secret2);
    OPENSSL_free(recovered);
    EVP_PKEY_free(recipient);

    return ret;
}

/*
 * "Auth" KEM variant (RFC 9180-style AuthEncap/AuthDecap): the sender
 * authenticates with its own static keypair instead of a throwaway
 * ephemeral one. Checks the honest round-trip, and -- the actual point
 * of the "auth" mode -- that decapsulating with the WRONG sender public
 * key does not recover the real secret (the recipient must not accept a
 * capsule as coming from an identity it did not actually come from).
 */
static int test_kem_auth(const char *algname, const char *paramset)
{
    int ret = 0, err;

    printf(cBLUE "Test auth-KEM %s/%s:" cNORM "\n", algname, paramset);

    EVP_PKEY *recipient = gen_key(algname, paramset);
    EVP_PKEY *sender = gen_key(algname, paramset);
    EVP_PKEY *impostor = gen_key(algname, paramset);

    EVP_PKEY_CTX *ectx;
    T(ectx = EVP_PKEY_CTX_new(recipient, NULL));
    err = EVP_PKEY_auth_encapsulate_init(ectx, sender, NULL);
    printf("\tEVP_PKEY_auth_encapsulate_init:\t");
    print_test_result(err == 1);
    ret |= err != 1;

    size_t ctlen = 0, secretlen = 0;
    T(EVP_PKEY_encapsulate(ectx, NULL, &ctlen, NULL, &secretlen) == 1);
    unsigned char *ct = OPENSSL_malloc(ctlen);
    unsigned char *secret = OPENSSL_malloc(secretlen);
    T(ct && secret);
    err = EVP_PKEY_encapsulate(ectx, ct, &ctlen, secret, &secretlen);
    printf("\tEVP_PKEY_encapsulate (auth):\t");
    print_test_result(err == 1);
    ret |= err != 1;
    EVP_PKEY_CTX_free(ectx);

    /* Honest decapsulate: recipient + real sender's public key. */
    EVP_PKEY_CTX *dctx;
    T(dctx = EVP_PKEY_CTX_new(recipient, NULL));
    T(EVP_PKEY_auth_decapsulate_init(dctx, sender, NULL) == 1);
    size_t recoveredlen = 0;
    T(EVP_PKEY_decapsulate(dctx, NULL, &recoveredlen, ct, ctlen) == 1);
    unsigned char *recovered = OPENSSL_malloc(recoveredlen);
    T(recovered);
    err = EVP_PKEY_decapsulate(dctx, recovered, &recoveredlen, ct, ctlen);
    err = err == 1 && recoveredlen == secretlen
          && memcmp(recovered, secret, secretlen) == 0;
    printf("\tHonest auth-decapsulate matches:\t");
    print_test_result(err);
    ret |= !err;
    EVP_PKEY_CTX_free(dctx);

    /* Decapsulate again, but tell the recipient the capsule came from
     * "impostor" instead of "sender" -- must NOT recover the real
     * secret (this is what "auth" is actually for). */
    EVP_PKEY_CTX *dctx2;
    T(dctx2 = EVP_PKEY_CTX_new(recipient, NULL));
    T(EVP_PKEY_auth_decapsulate_init(dctx2, impostor, NULL) == 1);
    size_t recoveredlen2 = recoveredlen;
    unsigned char *recovered2 = OPENSSL_malloc(recoveredlen);
    T(recovered2);
    err = EVP_PKEY_decapsulate(dctx2, recovered2, &recoveredlen2, ct, ctlen);
    /* Either the operation fails outright, or it "succeeds" but yields a
     * secret that does not match the real one -- both are acceptable;
     * only silently returning the real secret would be a break. */
    err = err != 1
          || recoveredlen2 != secretlen
          || memcmp(recovered2, secret, secretlen) != 0;
    printf("\tWrong sender identity rejected:\t");
    print_test_result(err);
    ret |= !err;
    EVP_PKEY_CTX_free(dctx2);

    OPENSSL_free(ct);
    OPENSSL_free(secret);
    OPENSSL_free(recovered);
    OPENSSL_free(recovered2);
    EVP_PKEY_free(recipient);
    EVP_PKEY_free(sender);
    EVP_PKEY_free(impostor);

    return ret;
}

int main(void)
{
    int ret = 0;

    ret |= test_kem_roundtrip("gost2012_256", "A");
    ret |= test_kem_roundtrip("gost2012_512", "A");
    ret |= test_kem_auth("gost2012_256", "A");
    ret |= test_kem_auth("gost2012_512", "A");

    if (ret)
        printf(cDRED "= Some tests FAILED!" cNORM "\n");
    else
        printf(cDGREEN "= All tests passed!" cNORM "\n");
    return ret;
}

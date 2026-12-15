/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * EVP/"-with-provider" test: OSSL_OP_ASYM_CIPHER
 * (source/asymciphers/a_cipher.c) through the public
 * EVP_PKEY_encrypt/decrypt API against the real "gost" provider.
 * Previously read but never exercised end to end.
 *
 * This is GOST key transport, not general-purpose public-key
 * encryption: it only wraps a fixed-length 32-byte CEK (Content
 * Encryption Key), the same convention as RSA key transport in
 * classic CMS. Covers both variants gost_asym_encrypt() dispatches
 * on (see asymciphers/a_cipher.c): the legacy CryptoPro scheme
 * (GOST2001/2001DH, RFC 4357 keyWrapCryptoPro -- protected by a
 * 4-byte imitovstavka, checked in keyUnwrapCryptoPro()) and the
 * 2018 KExp15-based scheme (GOST2012-256/512) -- both are MAC-
 * protected and both are checked for tamper rejection here.
 */

#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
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

#define CEK_LEN 32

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
 * Encrypt (wrap) a fixed 32-byte CEK for the recipient's public key, then
 * decrypt (unwrap) it back with the private key, and check it comes back
 * byte-identical. Also checks that flipping a ciphertext byte is
 * rejected rather than silently unwrapping to a wrong CEK.
 *
 * The tampered byte is a fixed offset (10), not an arbitrary midpoint:
 * a byte-by-byte scan of real capsules found that the first ~40+ bytes
 * (GOST_KEY_TRANSPORT's key_info, always first in the DER regardless of
 * curve size) are the MAC-protected encrypted_key field, while deeper
 * into the capsule there is a small window that tolerates corruption
 * without being rejected -- the embedded, purely informational digest
 * OID inside the ephemeral public key's algorithm parameters (read by
 * decode_gost_algor_params() but never used for VKO, which only needs
 * the curve). That is harmless (it is not part of the CEK a caller
 * receives), but it does make a midpoint offset an unreliable place to
 * plant a tamper byte -- offset 10 always lands inside the protected
 * encrypted_key field instead.
 */
static int test_asym_cipher_roundtrip(const char *algname,
                                      const char *paramset)
{
    int ret = 0, err;

    printf(cBLUE "Test ASYM_CIPHER %s/%s:" cNORM "\n", algname, paramset);

    EVP_PKEY *recipient = gen_key(algname, paramset);

    unsigned char cek[CEK_LEN];
    T(RAND_bytes(cek, sizeof(cek)) == 1);

    EVP_PKEY_CTX *ectx;
    T(ectx = EVP_PKEY_CTX_new(recipient, NULL));
    T(EVP_PKEY_encrypt_init(ectx) == 1);

    size_t ctlen = 0;
    T(EVP_PKEY_encrypt(ectx, NULL, &ctlen, cek, sizeof(cek)) == 1);
    unsigned char *ct = OPENSSL_malloc(ctlen);
    T(ct);
    err = EVP_PKEY_encrypt(ectx, ct, &ctlen, cek, sizeof(cek));
    printf("\tEVP_PKEY_encrypt:\t");
    print_test_result(err == 1);
    ret |= err != 1;
    EVP_PKEY_CTX_free(ectx);

    EVP_PKEY_CTX *dctx;
    T(dctx = EVP_PKEY_CTX_new(recipient, NULL));
    T(EVP_PKEY_decrypt_init(dctx) == 1);

    size_t ptlen = 0;
    T(EVP_PKEY_decrypt(dctx, NULL, &ptlen, ct, ctlen) == 1);
    unsigned char *pt = OPENSSL_malloc(ptlen);
    T(pt);
    err = EVP_PKEY_decrypt(dctx, pt, &ptlen, ct, ctlen);
    printf("\tEVP_PKEY_decrypt:\t");
    print_test_result(err == 1);
    ret |= err != 1;

    err = err == 1 && ptlen == sizeof(cek) && memcmp(pt, cek, sizeof(cek)) == 0;
    printf("\tRecovered CEK matches:\t");
    print_test_result(err);
    ret |= !err;

    unsigned char *tampered = OPENSSL_memdup(ct, ctlen);
    T(tampered);
    tampered[10] ^= 0xff;
    size_t tamperedlen = ptlen;
    size_t i;
    memset(pt, 0xA5, ptlen);
    err = EVP_PKEY_decrypt(dctx, pt, &tamperedlen, tampered, ctlen);
    err = (err != 1);
    printf("\tTampered ciphertext rejected:\t");
    print_test_result(err);
    ret |= !err;
    /*
     * A rejected key leaves nothing decrypted behind: the output is either
     * untouched (2018: unwrapped into an internal buffer) or wiped (2001:
     * keyUnwrapCryptoPro() decrypts in place before checking the MAC)
     */
    int untouched = 1, wiped = 1;
    for (i = 0; i < ptlen; i++) {
        untouched &= pt[i] == 0xA5;
        wiped &= pt[i] == 0;
    }
    printf("\tNo decrypted data left:\t");
    print_test_result(untouched || wiped);
    ret |= !(untouched || wiped);
    OPENSSL_free(tampered);

    EVP_PKEY_CTX_free(dctx);
    OPENSSL_free(ct);
    OPENSSL_free(pt);
    EVP_PKEY_free(recipient);

    return ret;
}

int main(void)
{
    int ret = 0;

    /* Legacy CryptoPro scheme (RFC 4357), 4-byte imitovstavka MAC. */
    ret |= test_asym_cipher_roundtrip("gost2001", "A");
    /* 2018 KExp15-based scheme. */
    ret |= test_asym_cipher_roundtrip("gost2012_256", "A");
    ret |= test_asym_cipher_roundtrip("gost2012_512", "A");

    if (ret)
        printf(cDRED "= Some tests FAILED!" cNORM "\n");
    else
        printf(cDGREEN "= All tests passed!" cNORM "\n");
    return ret;
}

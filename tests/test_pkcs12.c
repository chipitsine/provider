/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on test_pkcs12_rfc9337.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * PKCS#12 (PFX) test through the "gost" provider, in two parts:
 *
 * Part A -- RFC 9337 Appendix A known-answer test for PBKDF2 with
 * HMAC_GOSTR3411. Per RFC 9337 Table 2 ("Abbreviations and
 * Symbols"), HMAC_GOSTR3411 in this document specifically means
 * HMAC built on the 512-bit GOST R 34.11-2012 ("Streebog") hash --
 * i.e. these vectors exercise "md_gost12_512" through PKCS5_PBKDF2_
 * HMAC(), independently of any cipher. This is also the exact PRF
 * RFC 9337 section 7.1 MUST-mandates for the GOST PBES2 scheme
 * tested in Part B, so a KAT failure here would explain any Part B
 * failure. Vectors fetched verbatim from rfc-editor.org/rfc/rfc9337
 * (not summarized or from memory) -- they are formed by analogy
 * with the SHA-1/HMAC vectors in RFC 6070.
 *
 * Part B -- end-to-end PKCS12_create()/PKCS12_set_mac()/PKCS12_parse
 * round-trip for the three PBE schemes this provider implements
 * (source/provider.c's register_gost_pbe() + source/gost_cipher*.c):
 *   - legacy GOST 28147-89 PBE, RFC 7292 Appendix B.2 KDF ("gost89")
 *   - RFC 9337 section 5.1.1 plain CTR-ACPKM (kuznyechik/magma)
 *   - RFC 9337 section 7.3 combined CTR-ACPKM-OMAC (kuznyechik/magma)
 * For the two RFC 9337 schemes, also asserts:
 *   - the section 7.3 ASN.1 shape of the cipher's AlgorithmIdentifier
 *     parameters: Gost3412-15-Encryption-Parameters ::= SEQUENCE
 *     { ukm OCTET STRING }, with ukm of n = 16 octets (Kuznyechik,
 *     RFC 7801) or n = 12 octets (Magma, RFC 8891);
 *   - the section 7.1 mandated PBKDF2 PRF OID, id-tc26-hmac-gost-
 *     3411-12-512 (NID_id_tc26_hmac_gost_3411_2012_512).
 * Every case additionally asserts byte-identical recovery of the
 * original private key and certificate through PKCS12_parse().
 * The outer PFX MacData is verified end to end by PKCS12_parse()
 * itself against RFC 9548 section 7's HMAC_GOSTR3411_2012_512-only
 * integrity scheme (dkLen=96, HMAC key = last 32 octets) -- this
 * file does not recompute it separately the way Part A does for the
 * bare KDF, since PKCS12_parse() already fails closed on a mismatch.
 *
 * References: RFC 9337 "Generating Password-Based Keys Using the
 * GOST Algorithms" (sections 4, 7.1, 7.3, Appendix A); RFC 9548
 * "Generating Transport Key Containers (PFX) Using the GOST
 * Algorithms" (section 7); RFC 7292 "PKCS #12: Personal
 * Information Exchange Syntax v1.1".
 */

#include <openssl/asn1.h>
#include <gost/compat.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/pkcs12.h>
#include <openssl/provider.h>
#include <openssl/x509.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define cRED   "\033[1;31m"
#define cGREEN "\033[1;32m"
#define cNORM  "\033[m"

static int failures = 0;

#define ASSERT(expr) do {                                                  \
    if (!(expr)) {                                                         \
        fprintf(stderr, cRED "FAIL %s:%d: %s" cNORM "\n",                  \
                __FILE__, __LINE__, #expr);                                \
        ERR_print_errors_fp(stderr);                                       \
        failures++;                                                        \
        return 0;                                                          \
    }                                                                      \
} while (0)

/* ====================================================================
 * Part A -- RFC 9337 Appendix A PBKDF2/HMAC_GOSTR3411 (== HMAC-
 * Streebog-512) known-answer test.
 * ==================================================================== */

static int pbkdf2_kat(const char *label,
                      const char *password, size_t passlen,
                      const unsigned char *salt, size_t saltlen,
                      int iterations, size_t dklen,
                      const unsigned char *expected)
{
    EVP_MD *md;
    unsigned char *dk;
    int ok;

    printf("  PBKDF2/HMAC_GOSTR3411 %-10s ", label);
    fflush(stdout);

    md = EVP_MD_fetch(NULL, "md_gost12_512", NULL);
    ASSERT(md != NULL);

    dk = OPENSSL_malloc(dklen);
    ASSERT(dk != NULL);

    ok = PKCS5_PBKDF2_HMAC(password, (int)passlen, salt, (int)saltlen,
                           iterations, md, (int)dklen, dk);
    EVP_MD_free(md);
    if (!ok) {
        OPENSSL_free(dk);
        ASSERT(0 && "PKCS5_PBKDF2_HMAC failed");
    }

    if (memcmp(dk, expected, dklen) != 0) {
        OPENSSL_free(dk);
        ASSERT(0 && "derived key does not match RFC 9337 Appendix A vector");
    }

    OPENSSL_free(dk);
    printf(cGREEN "ok" cNORM "\n");
    return 1;
}

static int test_pbkdf2_rfc9337_appendix_a(void)
{
    static const unsigned char dk1[64] = {
        0x64, 0x77, 0x0a, 0xf7, 0xf7, 0x48, 0xc3, 0xb1, 0xc9, 0xac, 0x83, 0x1d, 0xbc, 0xfd, 0x85, 0xc2,
        0x61, 0x11, 0xb3, 0x0a, 0x8a, 0x65, 0x7d, 0xdc, 0x30, 0x56, 0xb8, 0x0c, 0xa7, 0x3e, 0x04, 0x0d,
        0x28, 0x54, 0xfd, 0x36, 0x81, 0x1f, 0x6d, 0x82, 0x5c, 0xc4, 0xab, 0x66, 0xec, 0x0a, 0x68, 0xa4,
        0x90, 0xa9, 0xe5, 0xcf, 0x51, 0x56, 0xb3, 0xa2, 0xb7, 0xee, 0xcd, 0xdb, 0xf9, 0xa1, 0x6b, 0x47
    };
    static const unsigned char dk2[64] = {
        0x5a, 0x58, 0x5b, 0xaf, 0xdf, 0xbb, 0x6e, 0x88, 0x30, 0xd6, 0xd6, 0x8a, 0xa3, 0xb4, 0x3a, 0xc0,
        0x0d, 0x2e, 0x4a, 0xeb, 0xce, 0x01, 0xc9, 0xb3, 0x1c, 0x2c, 0xae, 0xd5, 0x6f, 0x02, 0x36, 0xd4,
        0xd3, 0x4b, 0x2b, 0x8f, 0xbd, 0x2c, 0x4e, 0x89, 0xd5, 0x4d, 0x46, 0xf5, 0x0e, 0x47, 0xd4, 0x5b,
        0xba, 0xc3, 0x01, 0x57, 0x17, 0x43, 0x11, 0x9e, 0x8d, 0x3c, 0x42, 0xba, 0x66, 0xd3, 0x48, 0xde
    };
    static const unsigned char dk3[64] = {
        0xe5, 0x2d, 0xeb, 0x9a, 0x2d, 0x2a, 0xaf, 0xf4, 0xe2, 0xac, 0x9d, 0x47, 0xa4, 0x1f, 0x34, 0xc2,
        0x03, 0x76, 0x59, 0x1c, 0x67, 0x80, 0x7f, 0x04, 0x77, 0xe3, 0x25, 0x49, 0xdc, 0x34, 0x1b, 0xc7,
        0x86, 0x7c, 0x09, 0x84, 0x1b, 0x6d, 0x58, 0xe2, 0x9d, 0x03, 0x47, 0xc9, 0x96, 0x30, 0x1d, 0x55,
        0xdf, 0x0d, 0x34, 0xe4, 0x7c, 0xf6, 0x8f, 0x4e, 0x3c, 0x2c, 0xda, 0xf1, 0xd9, 0xab, 0x86, 0xc3
    };
    static const unsigned char dk5[100] = {
        0xb2, 0xd8, 0xf1, 0x24, 0x5f, 0xc4, 0xd2, 0x92, 0x74, 0x80, 0x20, 0x57, 0xe4, 0xb5, 0x4e, 0x0a,
        0x07, 0x53, 0xaa, 0x22, 0xfc, 0x53, 0x76, 0x0b, 0x30, 0x1c, 0xf0, 0x08, 0x67, 0x9e, 0x58, 0xfe,
        0x4b, 0xee, 0x9a, 0xdd, 0xca, 0xe9, 0x9b, 0xa2, 0xb0, 0xb2, 0x0f, 0x43, 0x1a, 0x9c, 0x5e, 0x50,
        0xf3, 0x95, 0xc8, 0x93, 0x87, 0xd0, 0x94, 0x5a, 0xed, 0xec, 0xa6, 0xeb, 0x40, 0x15, 0xdf, 0xc2,
        0xbd, 0x24, 0x21, 0xee, 0x9b, 0xb7, 0x11, 0x83, 0xba, 0x88, 0x2c, 0xee, 0xbf, 0xef, 0x25, 0x9f,
        0x33, 0xf9, 0xe2, 0x7d, 0xc6, 0x17, 0x8c, 0xb8, 0x9d, 0xc3, 0x74, 0x28, 0xcf, 0x9c, 0xc5, 0x2a,
        0x2b, 0xaa, 0x2d, 0x3a
    };
    static const unsigned char dk6[64] = {
        0x50, 0xdf, 0x06, 0x28, 0x85, 0xb6, 0x98, 0x01, 0xa3, 0xc1, 0x02, 0x48, 0xeb, 0x0a, 0x27, 0xab,
        0x6e, 0x52, 0x2f, 0xfe, 0xb2, 0x0c, 0x99, 0x1c, 0x66, 0x0f, 0x00, 0x14, 0x75, 0xd7, 0x3a, 0x4e,
        0x16, 0x7f, 0x78, 0x2c, 0x18, 0xe9, 0x7e, 0x92, 0x97, 0x6d, 0x9c, 0x1d, 0x97, 0x08, 0x31, 0xea,
        0x78, 0xcc, 0xb8, 0x79, 0xf6, 0x70, 0x68, 0xcd, 0xac, 0x19, 0x10, 0x74, 0x08, 0x44, 0xe8, 0x30
    };

    printf("RFC 9337 Appendix A -- PBKDF2/HMAC_GOSTR3411 known-answer test:\n");

    if (!pbkdf2_kat("c=1", "password", 8, (const unsigned char *)"salt", 4, 1, 64, dk1))
        return 0;
    if (!pbkdf2_kat("c=2", "password", 8, (const unsigned char *)"salt", 4, 2, 64, dk2))
        return 0;
    if (!pbkdf2_kat("c=4096", "password", 8, (const unsigned char *)"salt", 4, 4096, 64, dk3))
        return 0;
    /* c=16777216 skipped deliberately: correct but ~16M HMAC iterations
     * make it too slow for a unit test run on every build; the c=1/2/4096
     * cases already exercise the same code path. */
    if (!pbkdf2_kat("long P/S", "passwordPASSWORDpassword", 24,
                    (const unsigned char *)"saltSALTsaltSALTsaltSALTsaltSALTsalt", 36,
                    4096, 100, dk5))
        return 0;
    if (!pbkdf2_kat("embedded NUL", "pass\0word", 9,
                    (const unsigned char *)"sa\0lt", 5, 4096, 64, dk6))
        return 0;

    return 1;
}

/* ====================================================================
 * Part B -- PKCS12_create()/PKCS12_set_mac()/PKCS12_parse() round-trip.
 * ==================================================================== */

static const char kPassword[] = "gost-provider-test-password";

static int make_keypair_and_cert(EVP_PKEY **out_pkey, X509 **out_cert)
{
    EVP_PKEY_CTX *kctx;
    EVP_PKEY *privkey = NULL;
    X509 *cert;
    X509_NAME *name;
    EVP_MD *md;
    int signed_ok;

    kctx = EVP_PKEY_CTX_new_from_name(NULL, "gost2012_512", NULL);
    ASSERT(kctx != NULL);
    if (EVP_PKEY_keygen_init(kctx) <= 0
        || EVP_PKEY_CTX_ctrl_str(kctx, "paramset", "A") <= 0
        || EVP_PKEY_keygen(kctx, &privkey) <= 0) {
        EVP_PKEY_CTX_free(kctx);
        ASSERT(0 && "gost2012_512 key generation failed");
    }
    EVP_PKEY_CTX_free(kctx);

    cert = X509_new();
    ASSERT(cert != NULL);
    ASSERT(X509_set_version(cert, 2));
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 60 * 60 * 24);
    name = X509_NAME_new();
    ASSERT(name != NULL);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               (const unsigned char *)"gost-provider pkcs12 test", -1, -1, 0);
    X509_set_subject_name(cert, name);
    X509_set_issuer_name(cert, name);
    X509_NAME_free(name);
    ASSERT(X509_set_pubkey(cert, privkey));

    md = EVP_MD_fetch(NULL, "md_gost12_512", NULL);
    ASSERT(md != NULL);
    signed_ok = X509_sign(cert, privkey, md) > 0;
    EVP_MD_free(md);
    ASSERT(signed_ok);

    *out_pkey = privkey;
    *out_cert = cert;
    return 1;
}

/*
 * Inside a DER-encoded PFX, find the first occurrence of `cipher_nid`'s OID
 * and return the AlgorithmIdentifier `parameters` blob (full TLV: header +
 * body) that follows it. PBES2's encryptionScheme is `SEQUENCE { OID
 * cipher, parameters }`, so the bytes right after the OID are exactly that.
 */
static int find_cipher_params(const unsigned char *file, size_t flen,
                              int cipher_nid,
                              const unsigned char **pbytes, size_t *plen)
{
    const ASN1_OBJECT *o = OBJ_nid2obj(cipher_nid);
    int oid_der_len = i2d_ASN1_OBJECT((ASN1_OBJECT *)o, NULL);
    unsigned char *oid_der;
    unsigned char *q;
    const unsigned char *hit = NULL;
    const unsigned char *p;
    long len;
    int tag, xclass;
    size_t i;

    if (oid_der_len <= 0)
        return 0;
    oid_der = OPENSSL_malloc((size_t)oid_der_len);
    if (oid_der == NULL)
        return 0;
    q = oid_der;
    i2d_ASN1_OBJECT((ASN1_OBJECT *)o, &q);

    for (i = 0; i + (size_t)oid_der_len <= flen; i++) {
        if (memcmp(file + i, oid_der, (size_t)oid_der_len) == 0) {
            hit = file + i;
            break;
        }
    }
    OPENSSL_free(oid_der);
    if (hit == NULL)
        return 0;

    p = hit + oid_der_len;
    if (ASN1_get_object(&p, &len, &tag, &xclass, flen - (size_t)(p - file)) & 0x80)
        return 0;
    *pbytes = hit + oid_der_len;
    *plen = (size_t)((p - hit - oid_der_len) + len);
    return 1;
}

/*
 * Assert the AlgorithmIdentifier params blob at cp[0..cp_len) matches RFC
 * 9337 section 7.3's Gost3412-15-Encryption-Parameters ::= SEQUENCE { ukm
 * OCTET STRING }, with ukm of exactly `expected_ukm` octets. At these sizes
 * (12 or 16) both the outer SEQUENCE and inner OCTET STRING headers stay in
 * the single-byte short-form length range, so a fixed 4-byte header check
 * is sufficient and exact.
 */
static int assert_ukm_shape(const unsigned char *cp, size_t cp_len, int expected_ukm)
{
    ASSERT(cp_len == (size_t)(4 + expected_ukm));
    ASSERT(cp[0] == 0x30);              /* outer SEQUENCE */
    ASSERT(cp[1] == 2 + expected_ukm);  /* SEQUENCE body length */
    ASSERT(cp[2] == 0x04);              /* inner OCTET STRING */
    ASSERT(cp[3] == expected_ukm);      /* ukm length, n */
    return 1;
}

/*
 * Locate the n-th (0-based) occurrence of id-PBES2 in the file, decode the
 * PBE2PARAM that follows, and assert its keyDerivationFunc.prf OID is
 * exactly id-tc26-hmac-gost-3411-12-512 -- the PRF RFC 9337 section 7.1
 * MUST-mandates for this scheme (not a free choice of GOST hash).
 */
static const unsigned char *find_nth_oid_after(const unsigned char *file, size_t flen,
                                                int nid, int n)
{
    const ASN1_OBJECT *o = OBJ_nid2obj(nid);
    int oid_der_len = i2d_ASN1_OBJECT((ASN1_OBJECT *)o, NULL);
    unsigned char *oid_der;
    unsigned char *q;
    const unsigned char *hit = NULL;
    int found = 0;
    size_t i;

    if (oid_der_len <= 0)
        return NULL;
    oid_der = OPENSSL_malloc((size_t)oid_der_len);
    if (oid_der == NULL)
        return NULL;
    q = oid_der;
    i2d_ASN1_OBJECT((ASN1_OBJECT *)o, &q);

    for (i = 0; i + (size_t)oid_der_len <= flen; i++) {
        if (memcmp(file + i, oid_der, (size_t)oid_der_len) == 0) {
            if (found == n) {
                hit = file + i + oid_der_len;
                break;
            }
            found++;
        }
    }
    OPENSSL_free(oid_der);
    return hit;
}

static int assert_pbkdf2_prf(const unsigned char *file, size_t flen, int idx)
{
    const unsigned char *p = find_nth_oid_after(file, flen, NID_pbes2, idx);
    PBE2PARAM *pbe;
    PBKDF2PARAM *pbkdf2 = NULL;
    const ASN1_OBJECT *kdf_oid, *prf_oid;
    int ok = 0;

    ASSERT(p != NULL);
    pbe = d2i_PBE2PARAM(NULL, &p, (long)(flen - (size_t)(p - file)));
    ASSERT(pbe != NULL);

    X509_ALGOR_get0(&kdf_oid, NULL, NULL, pbe->keyfunc);
    if (OBJ_obj2nid(kdf_oid) != NID_id_pbkdf2
        || pbe->keyfunc->parameter == NULL
        || pbe->keyfunc->parameter->type != V_ASN1_SEQUENCE)
        goto out;

    {
        const ASN1_STRING *kdf_seq = pbe->keyfunc->parameter->value.sequence;
        const unsigned char *kp = ASN1_STRING_get0_data(kdf_seq);

        pbkdf2 = d2i_PBKDF2PARAM(NULL, &kp, ASN1_STRING_get_length(kdf_seq));
    }
    if (pbkdf2 == NULL || pbkdf2->prf == NULL)
        goto out;

    X509_ALGOR_get0(&prf_oid, NULL, NULL, pbkdf2->prf);
    ok = (OBJ_obj2nid(prf_oid) == NID_id_tc26_hmac_gost_3411_2012_512);

out:
    PBKDF2PARAM_free(pbkdf2);
    PBE2PARAM_free(pbe);
    ASSERT(ok && "PBKDF2 prf is not id-tc26-hmac-gost-3411-12-512 (RFC 9337 7.1 MUST)");
    return 1;
}

static int run_case(EVP_PKEY *pkey, X509 *cert,
                    int cipher_nid, const char *cipher_name,
                    int expected_ukm /* 0 for the legacy gost89 case: no ukm/PBES2 shape */)
{
    const char *macalg_name = expected_ukm ? "md_gost12_512" : "md_gost94";
    EVP_MD *macmd;
    PKCS12 *p12;
    unsigned char *enc = NULL;
    int enc_len;
    const unsigned char *q;
    PKCS12 *p12r;
    EVP_PKEY *pkey2 = NULL;
    X509 *cert2 = NULL;

    printf("  [%-26s / %s] ", cipher_name, macalg_name);
    fflush(stdout);

    p12 = PKCS12_create(kPassword, "gost-provider-test", pkey, cert,
                        NULL, cipher_nid, cipher_nid, 2048, 2048, 0);
    ASSERT(p12 != NULL);

    macmd = EVP_MD_fetch(NULL, macalg_name, NULL);
    ASSERT(macmd != NULL);
    if (!PKCS12_set_mac(p12, kPassword, -1, NULL, 0, 2048, macmd)) {
        EVP_MD_free(macmd);
        ASSERT(0 && "PKCS12_set_mac failed");
    }
    EVP_MD_free(macmd);

    enc_len = i2d_PKCS12(p12, &enc);
    PKCS12_free(p12);
    ASSERT(enc_len > 0);

    q = enc;
    p12r = d2i_PKCS12(NULL, &q, enc_len);
    if (p12r == NULL) {
        OPENSSL_free(enc);
        ASSERT(0 && "d2i_PKCS12 failed to re-parse what PKCS12_create produced");
    }

    if (expected_ukm) {
        const unsigned char *cp;
        size_t cp_len;

        if (!find_cipher_params(enc, (size_t)enc_len, cipher_nid, &cp, &cp_len)
            || !assert_ukm_shape(cp, cp_len, expected_ukm)) {
            PKCS12_free(p12r);
            OPENSSL_free(enc);
            return 0;
        }
        /* idx=0: cert bag's encryptedContentInfo; idx=1: shroudedKeyBag.
         * PKCS12_create lays out the AuthenticatedSafe as
         * [encrypted-cert-bag, shrouded-key-bag] in that order. */
        if (!assert_pbkdf2_prf(enc, (size_t)enc_len, 0)
            || !assert_pbkdf2_prf(enc, (size_t)enc_len, 1)) {
            PKCS12_free(p12r);
            OPENSSL_free(enc);
            return 0;
        }
    }

    /* PKCS12_parse() itself verifies the outer MacData (RFC 9548 section 7)
     * before returning anything -- a wrong MAC key derivation would fail
     * right here, not silently produce garbage key/cert. */
    if (!PKCS12_parse(p12r, kPassword, &pkey2, &cert2, NULL)) {
        PKCS12_free(p12r);
        OPENSSL_free(enc);
        ASSERT(0 && "PKCS12_parse failed (bad outer MAC or bad PBE decrypt)");
    }

    if (X509_cmp(cert, cert2) != 0 || EVP_PKEY_eq(pkey, pkey2) != 1) {
        EVP_PKEY_free(pkey2);
        X509_free(cert2);
        PKCS12_free(p12r);
        OPENSSL_free(enc);
        ASSERT(0 && "recovered key/cert does not match the original");
    }

    EVP_PKEY_free(pkey2);
    X509_free(cert2);
    PKCS12_free(p12r);
    OPENSSL_free(enc);

    printf(cGREEN "ok" cNORM "\n");
    return 1;
}

static int test_pkcs12_roundtrip_matrix(void)
{
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    int ok = 1;

    static const struct { int nid; const char *name; int ukm; } cases[] = {
        /* Legacy RFC 7292 Appendix B.2 PBE -- no PBES2/ukm to check. */
        { NID_id_Gost28147_89,          "gost89",                     0 },
        /* RFC 9337 section 5.1.1 plain CTR-ACPKM. */
        { NID_magma_ctr_acpkm,          "magma-ctr-acpkm",            12 },
        { NID_kuznyechik_ctr_acpkm,     "kuznyechik-ctr-acpkm",       16 },
        /* RFC 9337 section 7.3 combined CTR-ACPKM-OMAC. */
        { NID_magma_ctr_acpkm_omac,     "magma-ctr-acpkm-omac",       12 },
        { NID_kuznyechik_ctr_acpkm_omac,"kuznyechik-ctr-acpkm-omac",  16 },
    };
    size_t i;

    printf("PKCS12_create/set_mac/parse round-trip matrix:\n");

    if (!make_keypair_and_cert(&pkey, &cert))
        return 0;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if (!run_case(pkey, cert, cases[i].nid, cases[i].name, cases[i].ukm))
            ok = 0;
    }

    EVP_PKEY_free(pkey);
    X509_free(cert);
    return ok;
}

/* ====================================================================
 * Part C -- optional private-key masking (GOST_PK_FORMAT=MASK), see
 * gost_ameth.c's internal_mask_priv_key().
 * Round-trip correctness is exactly what run_case() already checks
 * (PKCS12_parse -> EVP_PKEY_eq); this additionally reaches past
 * PKCS12_parse() into the still-encrypted shrouded key bag to confirm
 * masking actually changed the wire format (k=1: raw PrivateKey OCTET
 * STRING doubles from `len` to `2*len` bytes), not just that decode
 * happens to be a no-op inverse of encode.
 * ==================================================================== */

static int assert_masked_keybag_shape(const unsigned char *enc, size_t enc_len,
                                      int expected_raw_len)
{
    const unsigned char *q = enc;
    PKCS12 *p12r;
    STACK_OF(PKCS7) *authsafes;
    int i, found = 0, ok = 0;

    p12r = d2i_PKCS12(NULL, &q, (long)enc_len);
    ASSERT(p12r != NULL);

    authsafes = PKCS12_unpack_authsafes(p12r);
    ASSERT(authsafes != NULL);

    for (i = 0; i < sk_PKCS7_num(authsafes) && !found; i++) {
        PKCS7 *p7 = sk_PKCS7_value(authsafes, i);
        STACK_OF(PKCS12_SAFEBAG) *bags;
        int j;

        if (OBJ_obj2nid(p7->type) != NID_pkcs7_data)
            continue;
        bags = PKCS12_unpack_p7data(p7);
        if (bags == NULL)
            continue;

        for (j = 0; j < sk_PKCS12_SAFEBAG_num(bags); j++) {
            PKCS12_SAFEBAG *bag = sk_PKCS12_SAFEBAG_value(bags, j);
            const X509_SIG *p8sig;
            PKCS8_PRIV_KEY_INFO *p8;
            const ASN1_OBJECT *algobj;
            const unsigned char *praw;
            int prawlen;

            if (PKCS12_SAFEBAG_get_nid(bag) != NID_pkcs8ShroudedKeyBag)
                continue;
            found = 1;

            p8sig = PKCS12_SAFEBAG_get0_pkcs8(bag);
            p8 = PKCS8_decrypt(p8sig, kPassword, -1);
            if (p8 == NULL
                || !PKCS8_pkey_get0(&algobj, &praw, &prawlen, NULL, p8)
                || prawlen != expected_raw_len) {
                PKCS8_PRIV_KEY_INFO_free(p8);
                sk_PKCS12_SAFEBAG_pop_free(bags, PKCS12_SAFEBAG_free);
                goto out;
            }
            PKCS8_PRIV_KEY_INFO_free(p8);
        }
        sk_PKCS12_SAFEBAG_pop_free(bags, PKCS12_SAFEBAG_free);
    }
    ok = found;

out:
    sk_PKCS7_pop_free(authsafes, PKCS7_free);
    PKCS12_free(p12r);
    ASSERT(found && "no PKCS8ShroudedKeyBag found in the PFX");
    ASSERT(ok && "shrouded key bag's raw PrivateKey length does not match masked (2*len) shape");
    return 1;
}

static int test_pkcs12_masked_key(void)
{
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    PKCS12 *p12;
    unsigned char *enc = NULL;
    int enc_len;
    const unsigned char *q;
    PKCS12 *p12r;
    EVP_PKEY *pkey2 = NULL;
    X509 *cert2 = NULL;
    EVP_MD *macmd;
    int raw_len;
    int ok = 0;

    printf("PKCS12 export with GOST_PK_FORMAT=MASK:\n  [gost89] ");
    fflush(stdout);

    if (setenv("GOST_PK_FORMAT", "MASK", 1) != 0)
        ASSERT(0 && "setenv failed");

    if (!make_keypair_and_cert(&pkey, &cert)) {
        unsetenv("GOST_PK_FORMAT");
        return 0;
    }
    /* gost2012_512 -> EC_GROUP degree 512 bits -> 64-byte raw scalar;
     * masked wire format is 2*64 = 128 bytes. */
    raw_len = 64;

    p12 = PKCS12_create(kPassword, "gost-provider-test", pkey, cert,
                        NULL, NID_id_Gost28147_89, NID_id_Gost28147_89,
                        2048, 2048, 0);
    ASSERT(p12 != NULL);

    macmd = EVP_MD_fetch(NULL, "md_gost94", NULL);
    ASSERT(macmd != NULL);
    if (!PKCS12_set_mac(p12, kPassword, -1, NULL, 0, 2048, macmd)) {
        EVP_MD_free(macmd);
        ASSERT(0 && "PKCS12_set_mac failed");
    }
    EVP_MD_free(macmd);

    enc_len = i2d_PKCS12(p12, &enc);
    PKCS12_free(p12);
    ASSERT(enc_len > 0);

    if (!assert_masked_keybag_shape(enc, (size_t)enc_len, raw_len * 2)) {
        OPENSSL_free(enc);
        unsetenv("GOST_PK_FORMAT");
        return 0;
    }

    /* Masking must be transparent to the normal decode path -- our own
     * decoder unmasks via internal_unmask_priv_key() automatically, no
     * GOST_PK_FORMAT needed on import. */
    unsetenv("GOST_PK_FORMAT");

    q = enc;
    p12r = d2i_PKCS12(NULL, &q, enc_len);
    if (p12r == NULL) {
        OPENSSL_free(enc);
        ASSERT(0 && "d2i_PKCS12 failed to re-parse what PKCS12_create produced");
    }
    if (!PKCS12_parse(p12r, kPassword, &pkey2, &cert2, NULL)) {
        PKCS12_free(p12r);
        OPENSSL_free(enc);
        ASSERT(0 && "PKCS12_parse failed to unmask the recovered key");
    }
    if (X509_cmp(cert, cert2) != 0 || EVP_PKEY_eq(pkey, pkey2) != 1) {
        EVP_PKEY_free(pkey2);
        X509_free(cert2);
        PKCS12_free(p12r);
        OPENSSL_free(enc);
        ASSERT(0 && "unmasked recovered key/cert does not match the original");
    }

    EVP_PKEY_free(pkey2);
    X509_free(cert2);
    PKCS12_free(p12r);
    OPENSSL_free(enc);
    EVP_PKEY_free(pkey);
    X509_free(cert);

    printf(cGREEN "ok" cNORM "\n");
    ok = 1;
    return ok;
}

int main(void)
{
    OSSL_PROVIDER *gost;

    /* This binary is registered with TEST_ENVIRONMENT_PROVIDER in
     * CMakeLists.txt (OPENSSL_CONF=tests/provider.cnf), which autoloads
     * the "gost" provider -- but PKCS12_create()/PKCS5_PBKDF2_HMAC() also
     * need the default provider (RSA-free MacData/ASN.1 plumbing), which
     * provider.cnf also activates. Load explicitly as a defensive check
     * in case that ever changes, matching the other *-with-provider tests'
     * convention of not silently running against an unintended fetch.
     */
    gost = OSSL_PROVIDER_load(NULL, "gost");
    if (gost == NULL) {
        fprintf(stderr, "Could not load the gost provider\n");
        return 1;
    }

    if (!test_pbkdf2_rfc9337_appendix_a())
        failures++;
    if (!test_pkcs12_roundtrip_matrix())
        failures++;
    if (!test_pkcs12_masked_key())
        failures++;

    OSSL_PROVIDER_unload(gost);

    if (failures) {
        printf(cRED "%d failure(s)" cNORM "\n", failures);
        return 1;
    }
    printf(cGREEN "All tests passed!" cNORM "\n");
    return 0;
}

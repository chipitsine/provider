/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * X.509 certificate / CRL / PKCS#10 certificate request round-trip
 * test for GOST R 34.10-2012 keys -- RFC 9215 "Using GOST R 34.10-
 * 2012 and GOST R 34.11-2012 Algorithms with the Internet X.509
 * Public Key Infrastructure" and its Russian national counterpart
 * Р 1323565.1.023-2018/2022 "Использование алгоритмов ГОСТ Р
 * 34.10-2012, ГОСТ Р 34.11-2012 в сертификате, списке аннулированных
 * сертификатов (CRL) и запросе на сертификат PKCS #10 инфраструктуры
 * открытых ключей X.509".
 *
 * Both documents say the same thing: encoding a GOST 2012
 * key/signature into signatureAlgorithm/subjectPublicKeyInfo for an
 * X.509 certificate, a CRL, and a PKCS#10 request needs no dedicated
 * provider code -- it is generic OpenSSL ASN.1
 * (X509/X509_CRL/X509_REQ) driven by whatever
 * OSSL_OP_SIGNATURE/OSSL_OP_KEYMGMT/encoder the provider registers.
 * This had never actually been exercised end to end in this project
 * ("openssl ca/CRL/OCSP scenarios with GOST keys" were listed as
 * untested) -- this test closes exactly that gap for the certificate
 * + CRL + PKCS#10 trio the two documents above actually define (OCSP
 * is a separate, not-yet-researched topic, deliberately left out).
 *
 * For each of gost2012_256/gost2012_512, this test:
 *   - builds a self-signed CA certificate (CA:TRUE) and verifies its
 *     own signature against its own public key;
 *   - builds a PKCS#10 request for a second (end-entity) key pair,
 *     signs it, and verifies the request's self-signature (proof of
 *     possession, exactly what "openssl req -verify" checks);
 *   - issues an end-entity certificate from that request, signed by
 *     the CA key, and verifies it against the CA's public key;
 *   - builds a CRL, signed by the CA key, listing the end-entity
 *     certificate's serial number as revoked, and verifies it
 *     against the CA's public key;
 *   - round-trips the request, the end-entity certificate, and the
 *     CRL through i2d/d2i DER encoding and re-verifies every
 *     signature on the decoded copy -- the direct regression check
 *     for the AlgorithmIdentifier encoding both RFC 9215 and Р
 *     1323565.1.023 actually specify (a wrong-but-decodable OID or a
 *     lost parameter would not be caught by checking the in-memory
 *     object alone, same lesson as this suite's own test_cms.c).
 *
 * All signing goes through EVP_DigestSignInit()/X509_*_sign_ctx()
 * with a NULL digest, the same "let the key supply its own mandatory
 * digest" convention tests/test_tls.c's certgen() already uses --
 * this incidentally re-exercises keymgmt/keymgmt.c's
 * OSSL_PKEY_PARAM_MANDATORY_DIGEST on the certificate/CRL/request
 * code paths specifically, not just TLS/CMS.
 */

#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/provider.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <stdio.h>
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

static EVP_PKEY *make_keypair(const char *keytype, const char *paramset)
{
    EVP_PKEY_CTX *kctx;
    EVP_PKEY *pkey = NULL;

    kctx = EVP_PKEY_CTX_new_from_name(NULL, keytype, NULL);
    if (kctx == NULL
        || EVP_PKEY_keygen_init(kctx) <= 0
        || EVP_PKEY_CTX_ctrl_str(kctx, "paramset", paramset) <= 0
        || EVP_PKEY_keygen(kctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(kctx);
        return NULL;
    }
    EVP_PKEY_CTX_free(kctx);
    return pkey;
}

static X509_NAME *make_name(const char *cn)
{
    X509_NAME *name = X509_NAME_new();

    if (name == NULL)
        return NULL;
    if (!X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC,
                                    (const unsigned char *)"gost-provider x509 test",
                                    -1, -1, 0)
        || !X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                       (const unsigned char *)cn, -1, -1, 0)) {
        X509_NAME_free(name);
        return NULL;
    }
    return name;
}

/* Sign with the key's own mandatory digest (NULL == "let the provider
 * pick"), the same convention tests/test_tls.c's certgen() uses. */
static int sign_x509(X509 *cert, EVP_PKEY *pkey)
{
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    int ok;

    if (mctx == NULL)
        return 0;
    ok = EVP_DigestSignInit(mctx, NULL, NULL, NULL, pkey) > 0
        && X509_sign_ctx(cert, mctx) > 0;
    EVP_MD_CTX_free(mctx);
    return ok;
}

static int sign_x509_req(X509_REQ *req, EVP_PKEY *pkey)
{
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    int ok;

    if (mctx == NULL)
        return 0;
    ok = EVP_DigestSignInit(mctx, NULL, NULL, NULL, pkey) > 0
        && X509_REQ_sign_ctx(req, mctx) > 0;
    EVP_MD_CTX_free(mctx);
    return ok;
}

static int sign_x509_crl(X509_CRL *crl, EVP_PKEY *pkey)
{
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    int ok;

    if (mctx == NULL)
        return 0;
    ok = EVP_DigestSignInit(mctx, NULL, NULL, NULL, pkey) > 0
        && X509_CRL_sign_ctx(crl, mctx) > 0;
    EVP_MD_CTX_free(mctx);
    return ok;
}

static X509 *make_ca_cert(EVP_PKEY *ca_pkey, X509_NAME *ca_name)
{
    X509 *ca = X509_new();
    X509V3_CTX v3ctx;
    X509_EXTENSION *ext;

    if (ca == NULL)
        return NULL;
    if (!X509_set_version(ca, 2)
        || !ASN1_INTEGER_set(X509_get_serialNumber(ca), 1)
        || !X509_set_issuer_name(ca, ca_name)
        || !X509_set_subject_name(ca, ca_name)
        || !X509_gmtime_adj(X509_getm_notBefore(ca), 0)
        || !X509_time_adj_ex(X509_getm_notAfter(ca), 3650, 0, NULL)
        || !X509_set_pubkey(ca, ca_pkey)) {
        X509_free(ca);
        return NULL;
    }

    X509V3_set_ctx_nodb(&v3ctx);
    X509V3_set_ctx(&v3ctx, ca, ca, NULL, NULL, 0);
    if ((ext = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_basic_constraints,
                                   "critical,CA:TRUE")) == NULL) {
        X509_free(ca);
        return NULL;
    }
    X509_add_ext(ca, ext, -1);
    X509_EXTENSION_free(ext);
    if ((ext = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_key_usage,
                                   "critical,keyCertSign,cRLSign")) == NULL) {
        X509_free(ca);
        return NULL;
    }
    X509_add_ext(ca, ext, -1);
    X509_EXTENSION_free(ext);

    if (!sign_x509(ca, ca_pkey)) {
        X509_free(ca);
        return NULL;
    }
    return ca;
}

static X509_REQ *make_csr(EVP_PKEY *ee_pkey, X509_NAME *ee_name)
{
    X509_REQ *req = X509_REQ_new();

    if (req == NULL)
        return NULL;
    if (!X509_REQ_set_version(req, 0L)
        || !X509_REQ_set_subject_name(req, ee_name)
        || !X509_REQ_set_pubkey(req, ee_pkey)
        || !sign_x509_req(req, ee_pkey)) {
        X509_REQ_free(req);
        return NULL;
    }
    return req;
}

static X509 *issue_cert_from_csr(X509_REQ *csr, X509 *ca_cert, EVP_PKEY *ca_pkey,
                                 long serial)
{
    X509 *cert = X509_new();
    X509V3_CTX v3ctx;
    X509_EXTENSION *ext;
    EVP_PKEY *csr_pubkey;

    if (cert == NULL)
        return NULL;
    csr_pubkey = X509_REQ_get0_pubkey(csr);
    if (csr_pubkey == NULL
        || !X509_set_version(cert, 2)
        || !ASN1_INTEGER_set(X509_get_serialNumber(cert), serial)
        || !X509_set_issuer_name(cert, X509_get_subject_name(ca_cert))
        || !X509_set_subject_name(cert, X509_REQ_get_subject_name(csr))
        || !X509_gmtime_adj(X509_getm_notBefore(cert), 0)
        || !X509_time_adj_ex(X509_getm_notAfter(cert), 365, 0, NULL)
        || !X509_set_pubkey(cert, csr_pubkey)) {
        X509_free(cert);
        return NULL;
    }

    X509V3_set_ctx_nodb(&v3ctx);
    X509V3_set_ctx(&v3ctx, ca_cert, cert, NULL, NULL, 0);
    if ((ext = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_basic_constraints,
                                   "critical,CA:FALSE")) == NULL) {
        X509_free(cert);
        return NULL;
    }
    X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);
    if ((ext = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_key_usage,
                                   "critical,digitalSignature")) == NULL) {
        X509_free(cert);
        return NULL;
    }
    X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);

    if (!sign_x509(cert, ca_pkey)) {
        X509_free(cert);
        return NULL;
    }
    return cert;
}

static X509_CRL *make_crl(X509 *ca_cert, EVP_PKEY *ca_pkey, X509 *revoked_cert)
{
    X509_CRL *crl = X509_CRL_new();
    X509_REVOKED *rev = NULL;
    ASN1_INTEGER *serial = NULL;
    /* X509_gmtime_adj()/X509_time_adj_ex() allocate a fresh ASN1_TIME when
     * given NULL; X509_CRL_set1_*Update()/X509_REVOKED_set_revocationDate()
     * copy the value in, so these two stay owned by this function. */
    ASN1_TIME *last = X509_gmtime_adj(NULL, 0);
    ASN1_TIME *next = X509_time_adj_ex(NULL, 30, 0, NULL);

    if (crl == NULL || last == NULL || next == NULL
        || !X509_CRL_set_version(crl, 1)
        || !X509_CRL_set_issuer_name(crl, X509_get_subject_name(ca_cert))
        || !X509_CRL_set1_lastUpdate(crl, last)
        || !X509_CRL_set1_nextUpdate(crl, next)) {
        ASN1_TIME_free(last);
        ASN1_TIME_free(next);
        X509_CRL_free(crl);
        return NULL;
    }

    rev = X509_REVOKED_new();
    serial = ASN1_INTEGER_dup(X509_get_serialNumber(revoked_cert));
    if (rev == NULL || serial == NULL
        || !X509_REVOKED_set_serialNumber(rev, serial)
        || !X509_REVOKED_set_revocationDate(rev, last)
        || !X509_CRL_add0_revoked(crl, rev)) {
        ASN1_INTEGER_free(serial);
        X509_REVOKED_free(rev);
        ASN1_TIME_free(last);
        ASN1_TIME_free(next);
        X509_CRL_free(crl);
        return NULL;
    }
    ASN1_INTEGER_free(serial);
    ASN1_TIME_free(last);
    ASN1_TIME_free(next);
    /* rev is now owned by crl. */

    if (!sign_x509_crl(crl, ca_pkey)) {
        X509_CRL_free(crl);
        return NULL;
    }
    return crl;
}

static int run_case(const char *label, const char *keytype,
                    const char *paramset)
{
    EVP_PKEY *ca_pkey = NULL, *ee_pkey = NULL;
    X509_NAME *ca_name = NULL, *ee_name = NULL;
    X509 *ca_cert = NULL, *ee_cert = NULL, *ee_cert2 = NULL;
    X509_REQ *csr = NULL, *csr2 = NULL;
    X509_CRL *crl = NULL, *crl2 = NULL;
    unsigned char *der = NULL;
    const unsigned char *p;
    int derlen;
    int ok = 0;

    printf("  [%s] ", label);
    fflush(stdout);

    ASSERT((ca_pkey = make_keypair(keytype, paramset)) != NULL);
    ASSERT((ee_pkey = make_keypair(keytype, paramset)) != NULL);
    ASSERT((ca_name = make_name("gost-provider test CA")) != NULL);
    ASSERT((ee_name = make_name("gost-provider test EE")) != NULL);

    /* --- CA certificate: self-signed, must verify against itself. --- */
    ASSERT((ca_cert = make_ca_cert(ca_pkey, ca_name)) != NULL);
    if (X509_verify(ca_cert, ca_pkey) != 1) {
        ASSERT(0 && "CA certificate self-signature does not verify");
    }

    /* --- PKCS#10 request: proof of possession, "openssl req -verify". --- */
    ASSERT((csr = make_csr(ee_pkey, ee_name)) != NULL);
    if (X509_REQ_verify(csr, ee_pkey) != 1) {
        ASSERT(0 && "PKCS#10 request signature does not verify");
    }

    derlen = i2d_X509_REQ(csr, &der);
    if (derlen <= 0) {
        ASSERT(0 && "i2d_X509_REQ failed");
    }
    p = der;
    csr2 = d2i_X509_REQ(NULL, &p, derlen);
    OPENSSL_free(der);
    der = NULL;
    if (csr2 == NULL || X509_REQ_verify(csr2, X509_REQ_get0_pubkey(csr2)) != 1) {
        ASSERT(0 && "PKCS#10 request signature does not survive a DER round-trip");
    }

    /* --- End-entity certificate, issued by the CA from the request. --- */
    ASSERT((ee_cert = issue_cert_from_csr(csr, ca_cert, ca_pkey, 2)) != NULL);
    if (X509_verify(ee_cert, ca_pkey) != 1) {
        ASSERT(0 && "end-entity certificate signature does not verify against the CA key");
    }

    derlen = i2d_X509(ee_cert, &der);
    if (derlen <= 0) {
        ASSERT(0 && "i2d_X509 failed");
    }
    p = der;
    ee_cert2 = d2i_X509(NULL, &p, derlen);
    OPENSSL_free(der);
    der = NULL;
    if (ee_cert2 == NULL || X509_verify(ee_cert2, ca_pkey) != 1) {
        ASSERT(0 && "end-entity certificate signature does not survive a DER round-trip");
    }

    /* --- CRL, signed by the CA, revoking the end-entity certificate. --- */
    ASSERT((crl = make_crl(ca_cert, ca_pkey, ee_cert)) != NULL);
    if (X509_CRL_verify(crl, ca_pkey) != 1) {
        ASSERT(0 && "CRL signature does not verify against the CA key");
    }

    derlen = i2d_X509_CRL(crl, &der);
    if (derlen <= 0) {
        ASSERT(0 && "i2d_X509_CRL failed");
    }
    p = der;
    crl2 = d2i_X509_CRL(NULL, &p, derlen);
    OPENSSL_free(der);
    der = NULL;
    if (crl2 == NULL || X509_CRL_verify(crl2, ca_pkey) != 1) {
        ASSERT(0 && "CRL signature does not survive a DER round-trip");
    }

    printf(cGREEN "ok" cNORM "\n");
    ok = 1;

    X509_CRL_free(crl2);
    X509_CRL_free(crl);
    X509_free(ee_cert2);
    X509_free(ee_cert);
    X509_REQ_free(csr2);
    X509_REQ_free(csr);
    X509_free(ca_cert);
    X509_NAME_free(ee_name);
    X509_NAME_free(ca_name);
    EVP_PKEY_free(ee_pkey);
    EVP_PKEY_free(ca_pkey);
    return ok;
}

static int test_x509_pkcs10_roundtrip(void)
{
    int ok = 1;

    printf("X.509 certificate / CRL / PKCS#10 (RFC 9215, "
          "Р 1323565.1.023):\n");

    if (!run_case("gost2012_256", "gost2012_256", "TCA"))
        ok = 0;
    if (!run_case("gost2012_512", "gost2012_512", "A"))
        ok = 0;

    return ok;
}

int main(void)
{
    OSSL_PROVIDER *gost;

    gost = OSSL_PROVIDER_load(NULL, "gost");
    if (gost == NULL) {
        fprintf(stderr, "Could not load the gost provider\n");
        return 1;
    }

    if (!test_x509_pkcs10_roundtrip())
        failures++;

    OSSL_PROVIDER_unload(gost);

    if (failures) {
        printf(cRED "%d failure(s)" cNORM "\n", failures);
        return 1;
    }
    printf(cGREEN "All tests passed!" cNORM "\n");
    return 0;
}

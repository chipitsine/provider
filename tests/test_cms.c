/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * CMS EnvelopedData round-trip test for GOST keys (RFC 4490 section
 * 10.1 KeyTransRecipientInfo).
 *
 * Before the CMS patch, `openssl cms -encrypt`
 * with a GOST recipient certificate failed with "illegal zero
 * content" while DER-encoding the CMS structure: RecipientInfo type
 * resolution (CMS_RECIPINFO_TRANS) and the actual key-transport
 * crypto (VKO + wrap + GOST_KEY_TRANSPORT/PSKeyTransport_gost ASN.1,
 * entirely inside source/asymciphers/a_cipher.c) already worked; the one
 * missing piece was ossl_cms_env_asn1_ctrl() never populating
 * KeyTransRecipientInfo's keyEncryptionAlgorithm for GOST keys,
 * leaving it as an empty (NID_undef) AlgorithmIdentifier that cannot
 * be DER-encoded. RFC 4490 section 10.1: "keyEncryptionAlgorithm and
 * parameters MUST be identical to the recipient public key algorithm
 * and parameters" -- i.e. copied verbatim from the recipient
 * certificate's SubjectPublicKeyInfo, which is what libcrypto now
 * does when the provider leaves "algorithm-id" unset
 * (crypto/cms/cms_prov.c).
 *
 * This test, for each of gost2012_256/gost2012_512:
 *   - generates a key pair + self-signed certificate;
 *   - CMS_encrypt()s a plaintext buffer for that one recipient;
 *   - structurally asserts RecipientInfo type == CMS_RECIPINFO_TRANS
 *     and that keyEncryptionAlgorithm's OID/parameters match the
 *     recipient certificate's own SubjectPublicKeyInfo algorithm
 *     (the RFC 4490 section 10.1 rule itself, not just "it decodes
 *     back" -- self-consistent round-trip alone would not catch a
 *     wrong-but-decodable OID);
 *   - round-trips the whole CMS_ContentInfo through i2d/d2i (this IS
 *     the exact DER encode step that used to fail with "illegal zero
 *     content" -- the most direct regression check for the bug);
 *   - CMS_decrypt()s and compares the recovered plaintext byte for
 *     byte against the original.
 *
 * SignedData, CMS_sign() and PKCS7_sign() (patches/sign-openssl-
 * 4.0.patch): asserts TK26CMS section 5 algorithm identifiers in
 * the SignerInfo -- digestAlgorithm {id-tc26-gost3411-2012-*, NULL},
 * signatureAlgorithm {id-tc26-gost3410-2012-*, NULL} (as gost-engine
 * did), and verifies the signature.
 */

#include <openssl/bio.h>
#include <openssl/cms.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pkcs7.h>
#include <openssl/provider.h>
#include <openssl/x509.h>
#include <gost/asn1.h>
#include <gost/compat.h>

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

/* ASSERT() that jumps to the cleanup label instead of returning */
#define CHECK(expr) do {                                                   \
    if (!(expr)) {                                                         \
        fprintf(stderr, cRED "FAIL %s:%d: %s" cNORM "\n",                  \
                __FILE__, __LINE__, #expr);                                \
        ERR_print_errors_fp(stderr);                                       \
        failures++;                                                        \
        goto end;                                                          \
    }                                                                      \
} while (0)

static const unsigned char kPlaintext[] =
    "gost-provider CMS EnvelopedData test message, RFC 4490 section 10.1";

static int make_keypair_and_cert(const char *keytype, const char *paramset,
                                 const char *sigmd, EVP_PKEY **out_pkey,
                                 X509 **out_cert)
{
    EVP_PKEY_CTX *kctx;
    EVP_PKEY *privkey = NULL;
    X509 *cert;
    X509_NAME *name;
    EVP_MD *md;
    int signed_ok;

    kctx = EVP_PKEY_CTX_new_from_name(NULL, keytype, NULL);
    ASSERT(kctx != NULL);
    if (EVP_PKEY_keygen_init(kctx) <= 0
        || EVP_PKEY_CTX_ctrl_str(kctx, "paramset", paramset) <= 0
        || EVP_PKEY_keygen(kctx, &privkey) <= 0) {
        EVP_PKEY_CTX_free(kctx);
        ASSERT(0 && "key generation failed");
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
                               (const unsigned char *)"gost-provider cms test", -1, -1, 0);
    X509_set_subject_name(cert, name);
    X509_set_issuer_name(cert, name);
    X509_NAME_free(name);
    ASSERT(X509_set_pubkey(cert, privkey));

    md = EVP_MD_fetch(NULL, sigmd, NULL);
    ASSERT(md != NULL);
    signed_ok = X509_sign(cert, privkey, md) > 0;
    EVP_MD_free(md);
    ASSERT(signed_ok);

    *out_pkey = privkey;
    *out_cert = cert;
    return 1;
}

/* RFC 4490 section 10.1: "keyEncryptionAlgorithm and parameters MUST be
 * identical to the recipient public key algorithm and parameters." Assert
 * this literally, against the recipient certificate's own SubjectPublicKeyInfo
 * AlgorithmIdentifier -- not just "some non-empty OID got written". */
static int assert_ktri_algid_matches_recipient(CMS_ContentInfo *cms, X509 *cert)
{
    STACK_OF(CMS_RecipientInfo) *ris;
    CMS_RecipientInfo *ri;
    X509_ALGOR *ktri_alg = NULL;
    const X509_PUBKEY *xpk;
    X509_ALGOR *cert_alg = NULL;
    const ASN1_OBJECT *ktri_oid, *cert_oid;
    int ktri_ptype, cert_ptype;
    const void *ktri_pval, *cert_pval;

    ris = CMS_get0_RecipientInfos(cms);
    ASSERT(ris != NULL && sk_CMS_RecipientInfo_num(ris) == 1);

    ri = sk_CMS_RecipientInfo_value(ris, 0);
    ASSERT(CMS_RecipientInfo_type(ri) == CMS_RECIPINFO_TRANS
          && "expected KeyTransRecipientInfo (RFC 4490 section 10.1), not KARI/KEM");

    ASSERT(CMS_RecipientInfo_ktri_get0_algs(ri, NULL, NULL, &ktri_alg));
    ASSERT(ktri_alg != NULL);

    xpk = X509_get_X509_PUBKEY(cert);
    ASSERT(xpk != NULL);
    ASSERT(X509_PUBKEY_get0_param(NULL, NULL, NULL, &cert_alg, xpk));
    ASSERT(cert_alg != NULL);

    X509_ALGOR_get0(&ktri_oid, &ktri_ptype, &ktri_pval, ktri_alg);
    X509_ALGOR_get0(&cert_oid, &cert_ptype, &cert_pval, cert_alg);

    ASSERT(OBJ_cmp(ktri_oid, cert_oid) == 0
          && "keyEncryptionAlgorithm OID does not match recipient certificate's SPKI algorithm");
    ASSERT(X509_ALGOR_cmp(ktri_alg, cert_alg) == 0
          && "keyEncryptionAlgorithm parameters do not match recipient certificate's SPKI parameters");

    return 1;
}

/*
 * Р 1323565.1.025-2019 section 8.4.1: with Magma/Kuznyechik content the CEK
 * is exported with KExp15, keyEncryptionAlgorithm is
 * id-gostr3412-2015-{magma,kuznyechik}-wrap-kexp15 and its parameters are
 * GostR3410-12-KEG-Parameters ::= SEQUENCE { algorithm } naming the KEG
 * of the recipient key size.
 */
static int assert_ktri_kexp15(CMS_ContentInfo *cms, int kexp_nid,
                              int agreement_nid)
{
    CMS_RecipientInfo *ri;
    X509_ALGOR *alg = NULL;
    const ASN1_OBJECT *oid;
    const void *pval;
    const ASN1_STRING *seq;
    const unsigned char *p;
    ASN1_OBJECT *agreement = NULL;
    int ptype, ok = 0;

    CHECK(OBJ_obj2nid(CMS_get0_type(cms)) == NID_pkcs7_enveloped
          && "MAC ciphers go into EnvelopedData, not AuthEnvelopedData");
    ri = sk_CMS_RecipientInfo_value(CMS_get0_RecipientInfos(cms), 0);
    CHECK(ri != NULL && CMS_RecipientInfo_type(ri) == CMS_RECIPINFO_TRANS);
    CHECK(CMS_RecipientInfo_ktri_get0_algs(ri, NULL, NULL, &alg));
    X509_ALGOR_get0(&oid, &ptype, &pval, alg);
    CHECK(OBJ_obj2nid(oid) == kexp_nid);
    CHECK(ptype == V_ASN1_SEQUENCE);
    seq = pval;
    p = ASN1_STRING_get0_data(seq);
    CHECK(ASN1_STRING_get_length(seq) > 2 && p[0] == 0x30
          && (size_t)p[1] == ASN1_STRING_get_length(seq) - 2);
    p += 2;
    agreement = d2i_ASN1_OBJECT(NULL, &p, ASN1_STRING_get_length(seq) - 2);
    CHECK(agreement != NULL && OBJ_obj2nid(agreement) == agreement_nid);
    ok = 1;
end:
    ASN1_OBJECT_free(agreement);
    return ok;
}

/* Enters (constructed) or skips (otherwise) the next DER element. */
static int der_next(const unsigned char **p, long *len, int want_tag,
                    int want_class, int enter)
{
    const unsigned char *q = *p;
    long l;
    int tag, xclass, ret;

    ret = ASN1_get_object(&q, &l, &tag, &xclass, *len);
    if ((ret & 0x80) != 0 || (ret & 0x01) != 0 /* indefinite */
        || tag != want_tag || xclass != want_class)
        return 0;
    if (enter) {
        *len = l;
        *p = q;
    } else {
        *len -= (q - *p) + l;
        *p = q + l;
    }
    return 1;
}

/*
 * TK26CMS section 7.1 / RFC 4490 section 5.1: GOST 28147-89 content
 * encryption MUST carry Gost28147-89-Parameters (IV + S-box OID) in
 * contentEncryptionAlgorithm. There is no public getter for it, so walk
 * ContentInfo -> EnvelopedData -> EncryptedContentInfo in the DER.
 */
static int assert_gost89_content_algid(const unsigned char *der, long derlen)
{
    const unsigned char *p = der;
    long len = derlen;
    X509_ALGOR *calg = NULL;
    GOST_CIPHER_PARAMS *gcp = NULL;
    const ASN1_OBJECT *oid;
    const void *pval;
    const ASN1_STRING *seq;
    int ptype;
    int ok = 0;

    CHECK(der_next(&p, &len, V_ASN1_SEQUENCE, V_ASN1_UNIVERSAL, 1));   /* ContentInfo */
    CHECK(der_next(&p, &len, V_ASN1_OBJECT, V_ASN1_UNIVERSAL, 0));     /* contentType */
    CHECK(der_next(&p, &len, 0, V_ASN1_CONTEXT_SPECIFIC, 1));          /* [0] */
    CHECK(der_next(&p, &len, V_ASN1_SEQUENCE, V_ASN1_UNIVERSAL, 1));   /* EnvelopedData */
    CHECK(der_next(&p, &len, V_ASN1_INTEGER, V_ASN1_UNIVERSAL, 0));    /* version */
    (void)der_next(&p, &len, 0, V_ASN1_CONTEXT_SPECIFIC, 0);            /* originatorInfo */
    CHECK(der_next(&p, &len, V_ASN1_SET, V_ASN1_UNIVERSAL, 0));        /* recipientInfos */
    CHECK(der_next(&p, &len, V_ASN1_SEQUENCE, V_ASN1_UNIVERSAL, 1));   /* EncryptedContentInfo */
    CHECK(der_next(&p, &len, V_ASN1_OBJECT, V_ASN1_UNIVERSAL, 0));     /* contentType */

    calg = d2i_X509_ALGOR(NULL, &p, len);
    CHECK(calg != NULL);
    X509_ALGOR_get0(&oid, &ptype, &pval, calg);
    CHECK(OBJ_obj2nid(oid) == NID_id_Gost28147_89);
    CHECK(ptype == V_ASN1_SEQUENCE
          && "contentEncryptionAlgorithm parameters must be Gost28147-89-Parameters");

    seq = pval;
    p = ASN1_STRING_get0_data(seq);
    gcp = d2i_GOST_CIPHER_PARAMS(NULL, &p, ASN1_STRING_get_length(seq));
    CHECK(gcp != NULL);
    CHECK(ASN1_STRING_get_length(gcp->iv) == 8);
    CHECK(OBJ_obj2nid(gcp->enc_param_set) == NID_id_tc26_gost_28147_param_Z);
    ok = 1;

end:
    GOST_CIPHER_PARAMS_free(gcp);
    X509_ALGOR_free(calg);
    return ok;
}

/*
 * kexp_nid: expected KExp15 keyEncryptionAlgorithm, or NID_undef for the
 * RFC 4490 rule (recipient's public key algorithm).
 */
static int run_case(const char *label, const char *keytype,
                    const char *paramset, const char *sigmd,
                    const char *cipher_name, int kexp_nid)
{
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    STACK_OF(X509) *certs = NULL;
    EVP_CIPHER *content_cipher = NULL;
    BIO *inbio = NULL;
    CMS_ContentInfo *cms = NULL;
    unsigned char *der = NULL;
    int derlen;
    const unsigned char *p;
    CMS_ContentInfo *cms2 = NULL;
    BIO *outbio = NULL;
    BUF_MEM *outmem = NULL;
    int ok = 0;

    printf("  [%s] ", label);
    fflush(stdout);

    if (!make_keypair_and_cert(keytype, paramset, sigmd, &pkey, &cert))
        return 0;

    certs = sk_X509_new_null();
    ASSERT(certs != NULL);
    ASSERT(sk_X509_push(certs, cert));

    /* AES-256-CBC matches the original CLI repro
     * ("openssl cms -encrypt ... -aes256"); "gost89" is RFC 4490's own
     * content cipher (TK26CMS section 7.1). */
    content_cipher = EVP_CIPHER_fetch(NULL, cipher_name, NULL);
    ASSERT(content_cipher != NULL);

    inbio = BIO_new_mem_buf(kPlaintext, (int)sizeof(kPlaintext) - 1);
    ASSERT(inbio != NULL);

    cms = CMS_encrypt(certs, inbio, content_cipher, CMS_BINARY);
    if (cms == NULL) {
        EVP_CIPHER_free(content_cipher);
        ASSERT(0 && "CMS_encrypt failed");
    }
    EVP_CIPHER_free(content_cipher);

    if (kexp_nid != NID_undef
        ? !assert_ktri_kexp15(cms, kexp_nid,
                              strcmp(keytype, "gost2012_512") == 0
                              ? NID_id_tc26_agreement_gost_3410_2012_512
                              : NID_id_tc26_agreement_gost_3410_2012_256)
        : !assert_ktri_algid_matches_recipient(cms, cert)) {
        CMS_ContentInfo_free(cms);
        return 0;
    }

    /* This i2d call is the exact step that used to fail with "illegal zero
     * content" before the CMS patch -- the most direct regression
     * check for the original bug. */
    derlen = i2d_CMS_ContentInfo(cms, &der);
    CMS_ContentInfo_free(cms);
    if (derlen <= 0) {
        ASSERT(0 && "i2d_CMS_ContentInfo failed (\"illegal zero content\"?)");
    }

    if (strcmp(cipher_name, "gost89") == 0
        && !assert_gost89_content_algid(der, derlen)) {
        OPENSSL_free(der);
        return 0;
    }

    p = der;
    cms2 = d2i_CMS_ContentInfo(NULL, &p, derlen);
    if (cms2 == NULL) {
        OPENSSL_free(der);
        ASSERT(0 && "d2i_CMS_ContentInfo failed to re-parse what CMS_encrypt produced");
    }

    outbio = BIO_new(BIO_s_mem());
    ASSERT(outbio != NULL);
    if (!CMS_decrypt(cms2, pkey, cert, NULL, outbio, 0)) {
        ASSERT(0 && "CMS_decrypt failed");
    }

    BIO_get_mem_ptr(outbio, &outmem);
    ASSERT(outmem != NULL);
    if (outmem->length != sizeof(kPlaintext) - 1
        || memcmp(outmem->data, kPlaintext, outmem->length) != 0) {
        ASSERT(0 && "recovered plaintext does not match the original");
    }

    printf(cGREEN "ok" cNORM "\n");
    ok = 1;

    BIO_free(outbio);
    CMS_ContentInfo_free(cms2);
    OPENSSL_free(der);
    BIO_free(inbio);
    sk_X509_free(certs);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    return ok;
}

static int test_cms_envelopeddata_roundtrip(void)
{
    int ok = 1;

    printf("CMS EnvelopedData (RFC 4490 section 10.1 KeyTransRecipientInfo):\n");

    if (!run_case("gost2012_256, aes-256-cbc", "gost2012_256", "TCA",
                  "md_gost12_256", "aes-256-cbc", NID_undef))
        ok = 0;
    if (!run_case("gost2012_512, aes-256-cbc", "gost2012_512", "A",
                  "md_gost12_512", "aes-256-cbc", NID_undef))
        ok = 0;
    if (!run_case("gost2012_256, gost89", "gost2012_256", "TCA",
                  "md_gost12_256", "gost89", NID_undef))
        ok = 0;
    if (!run_case("gost2012_512, gost89", "gost2012_512", "A",
                  "md_gost12_512", "gost89", NID_undef))
        ok = 0;
    if (!run_case("gost2012_256, kuznyechik-ctr-acpkm", "gost2012_256", "TCA",
                  "md_gost12_256", "kuznyechik-ctr-acpkm", NID_kuznyechik_kexp15))
        ok = 0;
    if (!run_case("gost2012_512, kuznyechik-ctr-acpkm", "gost2012_512", "A",
                  "md_gost12_512", "kuznyechik-ctr-acpkm", NID_kuznyechik_kexp15))
        ok = 0;
    if (!run_case("gost2012_256, magma-ctr-acpkm-omac", "gost2012_256", "TCA",
                  "md_gost12_256", "magma-ctr-acpkm-omac", NID_magma_kexp15))
        ok = 0;
    if (!run_case("gost2012_512, kuznyechik-ctr-acpkm-omac", "gost2012_512", "A",
                  "md_gost12_512", "kuznyechik-ctr-acpkm-omac", NID_kuznyechik_kexp15))
        ok = 0;

    return ok;
}

/*
 * TK26CMS section 5, examples B.3/B.4 (as gost-engine did): in a SignerInfo
 * digestAlgorithm is {id-tc26-gost3411-2012-*, NULL} and signatureAlgorithm
 * is the public key algorithm {id-tc26-gost3410-2012-*, NULL}, not the
 * signwithdigest OID used in certificates. The provider supplies it as the
 * "cms-signature-algorithm-id" key parameter (patches/openssl-4.0.3.patch).
 */
static int check_tk26_algs(const char *what, const X509_ALGOR *dig,
                           const X509_ALGOR *sig, int md_nid, int key_nid)
{
    const ASN1_OBJECT *oid;
    int ptype;

    X509_ALGOR_get0(&oid, &ptype, NULL, dig);
    if (OBJ_obj2nid(oid) != md_nid || ptype != V_ASN1_NULL) {
        printf("  %s: digestAlgorithm is not {%s, NULL}\n", what,
               OBJ_nid2sn(md_nid));
        return 0;
    }
    X509_ALGOR_get0(&oid, &ptype, NULL, sig);
    if (OBJ_obj2nid(oid) != key_nid || ptype != V_ASN1_NULL) {
        printf("  %s: signatureAlgorithm is %s, not {%s, NULL}\n", what,
               OBJ_nid2sn(OBJ_obj2nid(oid)), OBJ_nid2sn(key_nid));
        return 0;
    }
    return 1;
}

static int run_sign_case(const char *label, const char *keytype,
                         const char *paramset, const char *mdname,
                         int md_nid, int key_nid)
{
    EVP_PKEY *pkey = NULL;
    X509 *cert = NULL;
    EVP_MD *md = NULL;
    BIO *in = NULL;
    CMS_ContentInfo *cms = NULL;
    PKCS7 *p7 = NULL;
    X509_ALGOR *dig, *sig;
    int ok = 0;

    printf("  [%s] ", label);
    if (!make_keypair_and_cert(keytype, paramset, mdname, &pkey, &cert))
        return 0;
    md = EVP_MD_fetch(NULL, mdname, NULL);
    CHECK(md != NULL);

    /* CMS */
    in = BIO_new_mem_buf(kPlaintext, sizeof(kPlaintext) - 1);
    CHECK(in != NULL);
    cms = CMS_sign(NULL, NULL, NULL, NULL, CMS_BINARY | CMS_PARTIAL);
    CHECK(cms != NULL);
    CHECK(CMS_add1_signer(cms, cert, pkey, md, CMS_BINARY) != NULL);
    CHECK(CMS_final(cms, in, NULL, CMS_BINARY));
    CMS_SignerInfo_get0_algs(sk_CMS_SignerInfo_value(CMS_get0_SignerInfos(cms), 0),
                             NULL, NULL, &dig, &sig);
    if (!check_tk26_algs("CMS", dig, sig, md_nid, key_nid))
        goto end;
    CHECK(CMS_verify(cms, NULL, NULL, NULL, NULL, CMS_NO_SIGNER_CERT_VERIFY));

    /* PKCS#7: signer's default digest */
    BIO_free(in);
    in = BIO_new_mem_buf(kPlaintext, sizeof(kPlaintext) - 1);
    CHECK(in != NULL);
    p7 = PKCS7_sign(cert, pkey, NULL, in, PKCS7_BINARY);
    CHECK(p7 != NULL);
    PKCS7_SIGNER_INFO_get0_algs(sk_PKCS7_SIGNER_INFO_value(PKCS7_get_signer_info(p7), 0),
                                NULL, &dig, &sig);
    if (!check_tk26_algs("PKCS7", dig, sig, md_nid, key_nid))
        goto end;
    CHECK(PKCS7_verify(p7, NULL, NULL, NULL, NULL, PKCS7_NOVERIFY));

    ok = 1;
    printf(cGREEN "ok" cNORM "\n");
end:
    if (!ok) {
        printf(cRED "FAILED" cNORM "\n");
        ERR_print_errors_fp(stdout);
    }
    PKCS7_free(p7);
    CMS_ContentInfo_free(cms);
    BIO_free(in);
    EVP_MD_free(md);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    return ok;
}

static int test_signeddata(void)
{
    int ok = 1;

    printf("CMS/PKCS#7 SignedData (TK26CMS section 5):\n");
    if (!run_sign_case("gost2012_256", "gost2012_256", "TCA", "md_gost12_256",
                       NID_id_GostR3411_2012_256, NID_id_GostR3410_2012_256))
        ok = 0;
    if (!run_sign_case("gost2012_512", "gost2012_512", "A", "md_gost12_512",
                       NID_id_GostR3411_2012_512, NID_id_GostR3410_2012_512))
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

    if (!test_cms_envelopeddata_roundtrip())
        failures++;
    if (!test_signeddata())
        failures++;

    OSSL_PROVIDER_unload(gost);

    if (failures) {
        printf(cRED "%d failure(s)" cNORM "\n", failures);
        return 1;
    }
    printf(cGREEN "All tests passed!" cNORM "\n");
    return 0;
}

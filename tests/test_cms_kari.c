/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * CMS KeyAgreeRecipientInfo (KARI) round-trip test for GOST keys
 * (Р 50.1.112-2016 section 6 / TK26CMS section 6.1 DH/VKO-based
 * transport key container protection).
 *
 * Unlike the RFC 4490 KeyTransRecipientInfo path (test_cms.c), GOST
 * CMS never picks KARI automatically -- for GOST keys
 * ossl_cms_pkey_get_ri_type() always resolves to KTRI, so this test
 * asks for KARI explicitly: CMS_add1_recipient(..., CMS_KEY_AGREE)
 * (patches/openssl-4.0.3.patch), bypassing CMS_encrypt()'s
 * automatic RecipientInfo-type dispatch entirely.
 *
 * For each of gost2012_256/gost2012_512, this test:
 *   - generates an "originator" (sender) key pair + self-signed
 *     certificate and a separate "recipient" key pair + certificate
 *     of the same GOST key type (VKO requires a shared group);
 *   - builds an EnvelopedData with CMS_EnvelopedData_create() +
 *     CMS_add1_recipient(recip, orig_key, NULL, CMS_KEY_AGREE) +
 *     CMS_final() -- the originator's static key pair is embedded
 *     as originatorKey (an embedded public key), per Р 50.1.112-2016
 *     section 6 ("предварительно распределённой ключевой пары"),
 *     not referenced by certificate and not ephemeral;
 *   - structurally asserts RecipientInfo type == CMS_RECIPINFO_AGREE,
 *     keyEncryptionAlgorithm == id-tc26-agreement-gost-3410-2012-
 *     {256,512} with an 8-octet ukm (TK26CMS section 6.1), and its
 *     embedded KeyWrapAlgorithm == id-Gost28147-89-CryptoPro-KeyWrap
 *     with a Gost28147-89-KeyWrapParameters{encryptionParamSet}
 *     parameter (no ukm at that level, TK26CMS Appendix A) --
 *     the same "assert the actual rule, not just that it decodes
 *     back" discipline test_cms.c already applies to the KTRI path;
 *   - round-trips the whole CMS_ContentInfo through i2d/d2i;
 *   - with Magma/Kuznyechik content, asserts the Р 1323565.1.025-
 *     2019 section 8.4.1 form instead: keyEncryptionAlgorithm ==
 *     id-gostr3412-2015-*-wrap-kexp15 with GostR3410-12-KEG-
 *     Parameters{id-tc26-agreement-gost-3410-2012-*}, 32-octet ukm;
 *   - CMS_decrypt()s, with and without the recipient certificate
 *     (CMS_decrypt() itself must pick the KARI recipient for a GOST
 *     key, whose default RecipientInfo type is KTRI; the embedded
 *     originatorKey is self-contained, no peer certificate needed),
 *     and compares the recovered plaintext byte for byte.
 * Plus the magma-kexp15/kuznyechik-kexp15 key wrap ciphers on their
 * own (ciphers/kexp15.c): Magma KAT, Kuznyechik round trip.
 */

#include <openssl/bio.h>
#include <openssl/cms.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/x509.h>

#include <stdio.h>
#include <string.h>

#include <gost/asn1.h>
#include <gost/compat.h>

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

static const unsigned char kPlaintext[] =
    "gost-provider CMS KeyAgreeRecipientInfo test message, "
    "Р 50.1.112-2016 section 6";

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
                               (const unsigned char *)"gost-provider cms kari test", -1, -1, 0);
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

/*
 * Дословно из TK26CMS Приложение А:
 *   KeyAgreeRecipientInfo.keyEncryptionAlgorithm =
 *       id-tc26-agreement-gost-3410-12-{256,512}, parameter = KeyWrapAlgorithm
 *   KeyWrapAlgorithm = id-Gost28147-89-CryptoPro-KeyWrap,
 *       parameter = Gost28147-89-KeyWrapParameters{encryptionParamSet}
 *       (ukm absent at this level -- it lives on KeyAgreeRecipientInfo.ukm)
 * Verified against the actual rule, not just "some AlgorithmIdentifier
 * round-trips" -- same discipline test_cms.c applies to the KTRI path.
 */
static int assert_kari_algids(CMS_RecipientInfo *ri, int expect_agreement_nid)
{
    X509_ALGOR *alg = NULL;
    ASN1_OCTET_STRING *ukm = NULL;
    const ASN1_OBJECT *aobj;
    int ptype;
    const void *pval;
    X509_ALGOR *wrap_alg = NULL;
    const ASN1_OBJECT *wobj;
    int wptype;
    const void *wpval;
    const unsigned char *p;
    GOST28147_KEYWRAP_PARAMS *kp = NULL;
    int ok = 0;

    ASSERT(CMS_RecipientInfo_type(ri) == CMS_RECIPINFO_AGREE
          && "expected KeyAgreeRecipientInfo (Р 50.1.112-2016 section 6), not KTRI/KEM");

    ASSERT(CMS_RecipientInfo_kari_get0_alg(ri, &alg, &ukm));
    ASSERT(alg != NULL && ukm != NULL);
    ASSERT(ASN1_STRING_get_length(ukm) == 8
          && "KeyAgreeRecipientInfo.ukm must be 8 octets (RFC 4357 section 5.3/TK26CMS section 6.1)");

    X509_ALGOR_get0(&aobj, &ptype, &pval, alg);
    ASSERT(OBJ_obj2nid(aobj) == expect_agreement_nid
          && "keyEncryptionAlgorithm is not the expected id-tc26-agreement-gost-3410-12-{256,512}");
    ASSERT(ptype == V_ASN1_SEQUENCE && pval != NULL
          && "keyEncryptionAlgorithm.parameters must carry the KeyWrapAlgorithm DER");

    p = ASN1_STRING_get0_data((const ASN1_STRING *)pval);
    wrap_alg = d2i_X509_ALGOR(NULL, &p, ASN1_STRING_get_length((const ASN1_STRING *)pval));
    ASSERT(wrap_alg != NULL && "KeyWrapAlgorithm does not decode as an AlgorithmIdentifier");

    X509_ALGOR_get0(&wobj, &wptype, &wpval, wrap_alg);
    ASSERT(OBJ_obj2nid(wobj) == NID_id_Gost28147_89_CryptoPro_KeyWrap
          && "KeyWrapAlgorithm is not id-Gost28147-89-CryptoPro-KeyWrap");
    ASSERT(wptype == V_ASN1_SEQUENCE && wpval != NULL
          && "KeyWrapAlgorithm.parameters must carry Gost28147-89-KeyWrapParameters");

    p = ASN1_STRING_get0_data((const ASN1_STRING *)wpval);
    kp = d2i_GOST28147_KEYWRAP_PARAMS(NULL, &p, ASN1_STRING_get_length((const ASN1_STRING *)wpval));
    ASSERT(kp != NULL && "Gost28147-89-KeyWrapParameters does not decode");
    /* Provider default (no explicit OSSL_CIPHER_PARAM_SBOX override was
     * made here), see ciphers/keywrap.c/get_encryption_params(). */
    ASSERT(kp->encryption_param_set != NULL
          && OBJ_obj2nid(kp->encryption_param_set) == NID_id_tc26_gost_28147_param_Z
          && "encryptionParamSet is not the expected default TC26 Z S-box OID");
    if (kp->ukm != NULL) {
        fprintf(stderr, cRED
                "FAIL: Gost28147-89-KeyWrapParameters.ukm MUST be absent at this "
                "level (TK26CMS Appendix A) -- it lives on "
                "KeyAgreeRecipientInfo.ukm instead" cNORM "\n");
        failures++;
        goto err;
    }

    ok = 1;

err:
    GOST28147_KEYWRAP_PARAMS_free(kp);
    X509_ALGOR_free(wrap_alg);
    return ok;
}

/*
 * Р 1323565.1.025-2019 8.4.1 (content encrypted with Magma/Kuznyechik):
 *   keyEncryptionAlgorithm = id-gostr3412-2015-{magma,kuznyechik}-wrap-kexp15,
 *       parameter = GostR3410-12-KEG-Parameters ::= SEQUENCE {
 *                       id-tc26-agreement-gost-3410-12-{256,512} }
 *   ukm = 32 octets (KEG)
 */
static int assert_kari_kexp15(CMS_RecipientInfo *ri, int expect_agreement_nid,
                              int expect_kexp15_nid)
{
    X509_ALGOR *alg = NULL;
    ASN1_OCTET_STRING *ukm = NULL;
    const ASN1_OBJECT *aobj;
    const void *pval;
    const ASN1_STRING *params;
    const unsigned char *p;
    STACK_OF(ASN1_TYPE) *seq;
    const ASN1_TYPE *oid;
    int ptype, ok;

    ASSERT(CMS_RecipientInfo_type(ri) == CMS_RECIPINFO_AGREE);
    ASSERT(CMS_RecipientInfo_kari_get0_alg(ri, &alg, &ukm));
    X509_ALGOR_get0(&aobj, &ptype, &pval, alg);
    ASSERT(OBJ_obj2nid(aobj) == expect_kexp15_nid);
    ASSERT(ptype == V_ASN1_SEQUENCE && pval != NULL);
    params = pval;
    p = ASN1_STRING_get0_data(params);
    seq = d2i_ASN1_SEQUENCE_ANY(NULL, &p, ASN1_STRING_get_length(params));
    ok = seq != NULL && sk_ASN1_TYPE_num(seq) == 1
        && (oid = sk_ASN1_TYPE_value(seq, 0))->type == V_ASN1_OBJECT
        && OBJ_obj2nid(oid->value.object) == expect_agreement_nid;
    sk_ASN1_TYPE_pop_free(seq, ASN1_TYPE_free);
    ASSERT(ok && "GostR3410-12-KEG-Parameters must name the recipient key's KEG");
    ASSERT(ukm != NULL && ASN1_STRING_get_length(ukm) == 32);
    return 1;
}

static int run_case(const char *label, const char *keytype,
                    const char *paramset, const char *sigmd,
                    int agreement_nid, const char *cipher, int kexp15_nid,
                    int ephemeral)
{
    EVP_PKEY *orig_pkey = NULL, *recip_pkey = NULL;
    X509 *orig_cert = NULL, *recip_cert = NULL;
    EVP_CIPHER *content_cipher = NULL;
    BIO *inbio = NULL;
    CMS_ContentInfo *cms = NULL;
    CMS_RecipientInfo *ri;
    STACK_OF(CMS_RecipientInfo) *ris;
    unsigned char *der = NULL;
    int derlen;
    const unsigned char *p;
    CMS_ContentInfo *cms2 = NULL;
    BIO *outbio = NULL;
    BUF_MEM *outmem = NULL;
    int ok = 0;

    printf("  [%s] ", label);
    fflush(stdout);

    if (!make_keypair_and_cert(keytype, paramset, sigmd, &orig_pkey, &orig_cert))
        return 0;
    if (!make_keypair_and_cert(keytype, paramset, sigmd, &recip_pkey, &recip_cert)) {
        EVP_PKEY_free(orig_pkey);
        X509_free(orig_cert);
        return 0;
    }

    /* The content cipher selects the scheme: Magma/Kuznyechik -> KEG +
     * KExp15 (Р 1323565.1.025-2019 8.4.1), anything else -> VKO + CryptoPro
     * Key Wrap (TK26CMS 6.1). */
    content_cipher = EVP_CIPHER_fetch(NULL, cipher, NULL);
    ASSERT(content_cipher != NULL);

    cms = CMS_EnvelopedData_create(content_cipher);
    if (cms == NULL) {
        EVP_CIPHER_free(content_cipher);
        ASSERT(0 && "CMS_EnvelopedData_create failed");
    }
    EVP_CIPHER_free(content_cipher);

    /* CMS_encrypt_ex() (crypto/cms/cms_smime.c) always does this before
     * CMS_final() for non-detached content -- without it the encrypted
     * content never gets embedded and CMS_decrypt() later fails with
     * "no content" (check_content(), cms_smime.c). */
    CMS_set_detached(cms, 0);

    /* Private key without a certificate: originator is a static (long-term) key
     * pair embedded as originatorKey, not a certificate reference --
     * Р 50.1.112-2016 section 6's "предварительно распределённой ключевой
     * пары". No key: an ephemeral one, as in Р 1323565.1.025-2019 A.7.1. */
    ri = CMS_add1_recipient(cms, recip_cert, ephemeral ? NULL : orig_pkey,
                            NULL, CMS_KEY_AGREE);
    if (ri == NULL) {
        CMS_ContentInfo_free(cms);
        ASSERT(0 && "CMS_add1_recipient(CMS_KEY_AGREE) failed");
    }

    inbio = BIO_new_mem_buf(kPlaintext, (int)sizeof(kPlaintext) - 1);
    ASSERT(inbio != NULL);

    if (!CMS_final(cms, inbio, NULL, CMS_BINARY)) {
        CMS_ContentInfo_free(cms);
        ASSERT(0 && "CMS_final failed");
    }

    ris = CMS_get0_RecipientInfos(cms);
    ASSERT(ris != NULL && sk_CMS_RecipientInfo_num(ris) == 1);
    ri = sk_CMS_RecipientInfo_value(ris, 0);

    if (kexp15_nid != NID_undef
        ? !assert_kari_kexp15(ri, agreement_nid, kexp15_nid)
        : !assert_kari_algids(ri, agreement_nid)) {
        CMS_ContentInfo_free(cms);
        return 0;
    }

    derlen = i2d_CMS_ContentInfo(cms, &der);
    CMS_ContentInfo_free(cms);
    if (derlen <= 0) {
        ASSERT(0 && "i2d_CMS_ContentInfo failed");
    }

    p = der;
    cms2 = d2i_CMS_ContentInfo(NULL, &p, derlen);
    if (cms2 == NULL) {
        OPENSSL_free(der);
        ASSERT(0 && "d2i_CMS_ContentInfo failed to re-parse what we built");
    }

    /*
     * CMS_decrypt() picks the KeyAgreeRecipientInfo by itself: a GOST key's
     * default RecipientInfo type is KTRI, but crypto/cms/cms_env.c's
     * ossl_cms_pkey_is_ri_type_supported() also matches KARI for provider keys
     * whose key exchange context declares "algorithm-id" (cms_prov.c,
     * patches/openssl-4.0.3.patch). The originator's public key is embedded
     * in the message (originatorKey), so no peer certificate is needed.
     * First with the recipient certificate (RecipientEncryptedKey matched by
     * issuerAndSerialNumber), then without it (every recipient is tried).
     */
    outbio = BIO_new(BIO_s_mem());
    ASSERT(outbio != NULL);
    if (!CMS_decrypt(cms2, recip_pkey, recip_cert, NULL, outbio, 0)) {
        ERR_print_errors_fp(stderr);
        ASSERT(0 && "CMS_decrypt with recipient certificate failed");
    }
    BIO_get_mem_ptr(outbio, &outmem);
    ASSERT(outmem != NULL);
    if (outmem->length != sizeof(kPlaintext) - 1
        || memcmp(outmem->data, kPlaintext, outmem->length) != 0) {
        ASSERT(0 && "recovered plaintext does not match the original");
    }
    BIO_free(outbio);

    CMS_ContentInfo_free(cms2);
    p = der;
    cms2 = d2i_CMS_ContentInfo(NULL, &p, derlen);
    ASSERT(cms2 != NULL);
    outbio = BIO_new(BIO_s_mem());
    ASSERT(outbio != NULL);
    if (!CMS_decrypt(cms2, recip_pkey, NULL, NULL, outbio, CMS_DEBUG_DECRYPT)) {
        ERR_print_errors_fp(stderr);
        ASSERT(0 && "CMS_decrypt without recipient certificate failed");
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
    X509_free(orig_cert);
    X509_free(recip_cert);
    EVP_PKEY_free(orig_pkey);
    EVP_PKEY_free(recip_pkey);
    return ok;
}

/* EVP_CipherUpdate() of |in| with a fresh context; -1 on error */
static int kexp15_run(const char *name, int enc, const unsigned char *key,
                      const unsigned char *iv, const unsigned char *ukm,
                      const unsigned char *in, int inl, unsigned char *out)
{
    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, name, NULL);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    OSSL_PARAM params[2] = { OSSL_PARAM_END, OSSL_PARAM_END };
    int outl = -1;

    if (ukm != NULL)
        params[0] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_UKM,
                                                      (void *)ukm, 32);
    if (c == NULL || ctx == NULL
        || EVP_CIPHER_get_mode(c) != EVP_CIPH_WRAP_MODE
        || EVP_CIPHER_get_key_length(c) != 64
        || !EVP_CipherInit_ex2(ctx, c, key, iv, enc, params)
        || !EVP_CipherUpdate(ctx, out, &outl, in, inl))
        outl = -1;
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(c);
    return outl;
}

/*
 * magma-kexp15/kuznyechik-kexp15 key wrap ciphers (ciphers/kexp15.c): key =
 * mac_key || cipher_key (KEG output layout), IV = n/2 octets or the tail of
 * the 32-octet "ukm". Magma: the KExp15 KAT of test_keyexpimp.c (gost-engine
 * test_tls12additional.c); Kuznyechik: no published KAT, round trip.
 */
static int test_kexp15_cipher(void)
{
    static const unsigned char shared_key[32] = {
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10,
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF
    };
    /* mac_key || cipher_key */
    static const unsigned char key[64] = {
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F,
        0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
    };
    static const unsigned char iv[4] = { 0x67, 0xBE, 0xD6, 0x54 };
    static const unsigned char etalon_export[40] = {
        0xCF, 0xD5, 0xA1, 0x2D, 0x5B, 0x81, 0xB6, 0xE1,
        0xE9, 0x9C, 0x91, 0x6D, 0x07, 0x90, 0x0C, 0x6A,
        0xC1, 0x27, 0x03, 0xFB, 0x3A, 0xBD, 0xED, 0x55,
        0x56, 0x7B, 0xF3, 0x74, 0x2C, 0x89, 0x9C, 0x75,
        0x5D, 0xAF, 0xE7, 0xB4, 0x2E, 0x3A, 0x8B, 0xD9
    };
    unsigned char ukm[32], out[64], out2[64], back[64], tampered[40];
    size_t i;

    printf("KExp15 key wrap ciphers (ciphers/kexp15.c):\n");

    printf("  [magma-kexp15 KAT] ");
    ASSERT(kexp15_run("magma-kexp15", 1, key, iv, NULL,
                      shared_key, 32, out) == 40);
    ASSERT(memcmp(out, etalon_export, 40) == 0);
    ASSERT(kexp15_run("1.2.643.7.1.1.7.1.1", 0, key, iv, NULL,
                      etalon_export, 40, back) == 32);
    ASSERT(memcmp(back, shared_key, 32) == 0);
    memcpy(tampered, etalon_export, 40);
    tampered[39] ^= 0x01;
    ERR_set_mark();
    ASSERT(kexp15_run("magma-kexp15", 0, key, iv, NULL,
                      tampered, 40, back) < 0);
    ERR_pop_to_mark();
    printf(cGREEN "ok" cNORM "\n");

    printf("  [kuznyechik-kexp15, IV from ukm] ");
    for (i = 0; i < sizeof(ukm); i++)
        ukm[i] = (unsigned char)(0xA0 + i);
    ASSERT(kexp15_run("kuznyechik-kexp15", 1, key, NULL, ukm,
                      shared_key, 32, out) == 48);
    ASSERT(kexp15_run("kuznyechik-kexp15", 1, key, ukm + 24, NULL,
                      shared_key, 32, out2) == 48);
    ASSERT(memcmp(out, out2, 48) == 0);
    ASSERT(kexp15_run("1.2.643.7.1.1.7.2.1", 0, key, NULL, ukm,
                      out, 48, back) == 32);
    ASSERT(memcmp(back, shared_key, 32) == 0);
    printf(cGREEN "ok" cNORM "\n");
    return 1;
}

static int test_cms_kari_roundtrip(void)
{
    int ok = 1;

    printf("CMS KeyAgreeRecipientInfo (Р 50.1.112-2016 section 6 / TK26CMS section 6.1):\n");

    if (!run_case("gost2012_256", "gost2012_256", "TCA", "md_gost12_256",
                  NID_id_tc26_agreement_gost_3410_2012_256,
                  "aes-256-cbc", NID_undef, 0))
        ok = 0;
    if (!run_case("gost2012_512", "gost2012_512", "A", "md_gost12_512",
                  NID_id_tc26_agreement_gost_3410_2012_512,
                  "aes-256-cbc", NID_undef, 0))
        ok = 0;

    printf("CMS KeyAgreeRecipientInfo, KEG + KExp15 (Р 1323565.1.025-2019 section 8.4.1):\n");

    if (!run_case("gost2012_256, magma-ctr-acpkm", "gost2012_256", "TCA",
                  "md_gost12_256", NID_id_tc26_agreement_gost_3410_2012_256,
                  "magma-ctr-acpkm", NID_magma_kexp15, 0))
        ok = 0;
    if (!run_case("gost2012_256, kuznyechik-ctr-acpkm-omac", "gost2012_256",
                  "TCA", "md_gost12_256",
                  NID_id_tc26_agreement_gost_3410_2012_256,
                  "kuznyechik-ctr-acpkm-omac", NID_kuznyechik_kexp15, 0))
        ok = 0;
    if (!run_case("gost2012_512, magma-ctr-acpkm-omac", "gost2012_512", "A",
                  "md_gost12_512", NID_id_tc26_agreement_gost_3410_2012_512,
                  "magma-ctr-acpkm-omac", NID_magma_kexp15, 0))
        ok = 0;
    if (!run_case("gost2012_512, kuznyechik-ctr-acpkm", "gost2012_512", "A",
                  "md_gost12_512", NID_id_tc26_agreement_gost_3410_2012_512,
                  "kuznyechik-ctr-acpkm", NID_kuznyechik_kexp15, 0))
        ok = 0;

    printf("CMS KeyAgreeRecipientInfo, ephemeral originator key:\n");

    if (!run_case("gost2012_256, aes-256-cbc", "gost2012_256", "TCA",
                  "md_gost12_256", NID_id_tc26_agreement_gost_3410_2012_256,
                  "aes-256-cbc", NID_undef, 1))
        ok = 0;
    if (!run_case("gost2012_512, kuznyechik-ctr-acpkm-omac", "gost2012_512",
                  "A", "md_gost12_512",
                  NID_id_tc26_agreement_gost_3410_2012_512,
                  "kuznyechik-ctr-acpkm-omac", NID_kuznyechik_kexp15, 1))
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

    if (!test_kexp15_cipher())
        failures++;
    if (!test_cms_kari_roundtrip())
        failures++;

    OSSL_PROVIDER_unload(gost);

    if (failures) {
        printf(cRED "%d failure(s)" cNORM "\n", failures);
        return 1;
    }
    printf(cGREEN "All tests passed!" cNORM "\n");
    return 0;
}

/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * PFX (PKCS#12) transport key container protected by the
 * Diffie-Hellman/VKO method, Р 50.1.112-2016 section 6/7.
 *
 * This is the "password protection" PFX's opposite number: instead
 * of authSafe = data / MacData integrity, section 7 specifies, for
 * the DH/VKO method:
 *
 *   PFX ::= SEQUENCE { version INTEGER, authSafe ContentInfo }
 *           -- macData ABSENT: integrity comes from the signature
 *           -- below instead
 *   authSafe.contentType = signedData -- sender's signature over
 *           the AuthenticatedSafe bytes, RFC 5652 section 5
 *   AuthenticatedSafe ::= SEQUENCE OF ContentInfo -- as usual, but
 *           each element's contentType = envelopedData (not
 *           data/encryptedData) -- the already-implemented and
 *           already-tested GOST KARI EnvelopedData (see
 *           test_cms_kari.c), not a new mechanism.
 *
 * Neither PKCS12_pack_authsafes() nor the PKCS12/PKCS7 C structs are
 * used here: PKCS7's own ASN.1 template for EnvelopedData predates
 * CMS's KeyAgreeRecipientInfo and cannot represent it, so
 * ContentInfo/AuthenticatedSafe/PFX are assembled directly at the
 * DER level from already-encoded pieces: i2d_CMS_ContentInfo()
 * output for the inner EnvelopedData and outer SignedData, wrapped
 * in hand-written SEQUENCE headers -- the same "hand-roll DER for
 * a fully understood, fixed structure instead of fighting an
 * incompatible template" principle ciphers/cipher_omac.c's ukm
 * encoding already follows.
 *
 * No official KAT exists for this mode (Приложение А of Р
 * 50.1.112-2016 only covers the password method) -- round-trip is
 * the only available check, same as test_cms_kari.c.
 */

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/cms.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pkcs12.h>
#include <openssl/provider.h>
#include <openssl/x509.h>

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

static const unsigned char kPassword[] = "gost-provider-dh-pfx-test";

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
                               (const unsigned char *)"gost-provider dh pfx test", -1, -1, 0);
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

/* DER length octets: DEFINITE, minimal (DER-correct) long/short form. `buf`
 * must have room for 5 bytes. Returns the number of octets written. */
static int der_length_header(size_t len, unsigned char *buf)
{
    if (len < 128) {
        buf[0] = (unsigned char)len;
        return 1;
    }
    if (len < 256) {
        buf[0] = 0x81; buf[1] = (unsigned char)len;
        return 2;
    }
    if (len < 65536) {
        buf[0] = 0x82; buf[1] = (unsigned char)(len >> 8); buf[2] = (unsigned char)len;
        return 3;
    }
    buf[0] = 0x83;
    buf[1] = (unsigned char)(len >> 16);
    buf[2] = (unsigned char)(len >> 8);
    buf[3] = (unsigned char)len;
    return 4;
}

/* Wrap `content` (already DER-encoded, `contentlen` bytes) as
 * SEQUENCE { content } -- e.g. AuthenticatedSafe ::= SEQUENCE OF ContentInfo
 * from one already-encoded ContentInfo, or PFX ::= SEQUENCE {...} from an
 * already-concatenated version INTEGER + authSafe ContentInfo. */
static unsigned char *der_wrap_sequence(const unsigned char *content, size_t contentlen,
                                        size_t *outlen)
{
    unsigned char lenhdr[5];
    int lenhdrlen = der_length_header(contentlen, lenhdr);
    unsigned char *out = OPENSSL_malloc(1 + (size_t)lenhdrlen + contentlen);

    if (out == NULL)
        return NULL;
    out[0] = 0x30; /* SEQUENCE */
    memcpy(out + 1, lenhdr, (size_t)lenhdrlen);
    memcpy(out + 1 + lenhdrlen, content, contentlen);
    *outlen = 1 + (size_t)lenhdrlen + contentlen;
    return out;
}

/* Skip one DER TLV's tag+length octets, returning a pointer to its content
 * and setting *contentlen -- used to reach into the hand-built SEQUENCE
 * wrappers above without a full generic ASN.1 parse (their shape is fully
 * known: this test built them). */
static const unsigned char *der_content(const unsigned char *p, size_t inlen,
                                        size_t *contentlen)
{
    size_t len;
    int i, nbytes;

    if (inlen < 2)
        return NULL;
    p++; inlen--; /* skip tag */
    if ((p[0] & 0x80) == 0) {
        len = p[0];
        p++; inlen--;
    } else {
        nbytes = p[0] & 0x7f;
        p++; inlen--;
        if ((size_t)nbytes > inlen || nbytes > (int)sizeof(size_t))
            return NULL;
        len = 0;
        for (i = 0; i < nbytes; i++)
            len = (len << 8) | p[i];
        p += nbytes; inlen -= (size_t)nbytes;
    }
    if (len > inlen)
        return NULL;
    *contentlen = len;
    return p;
}

static int run_case(const char *label, const char *keytype,
                    const char *paramset, const char *sigmd)
{
    EVP_PKEY *orig_pkey = NULL, *recip_pkey = NULL;
    X509 *orig_cert = NULL, *recip_cert = NULL;
    STACK_OF(PKCS12_SAFEBAG) *bags = NULL;
    unsigned char *safecontents_der = NULL;
    int safecontents_len;
    BIO *safecontents_bio = NULL;
    EVP_CIPHER *content_cipher = NULL;
    CMS_ContentInfo *env_cms = NULL;
    CMS_RecipientInfo *ri;
    unsigned char *env_ci_der = NULL;
    int env_ci_len;
    unsigned char *authsafe_der = NULL;
    size_t authsafe_len;
    BIO *authsafe_bio = NULL;
    STACK_OF(X509) *signers = NULL;
    CMS_ContentInfo *sig_cms = NULL;
    unsigned char *sig_ci_der = NULL;
    int sig_ci_len;
    ASN1_INTEGER *version = NULL;
    unsigned char *version_der = NULL;
    int version_len;
    unsigned char *pfx_body = NULL;
    size_t pfx_body_len;
    unsigned char *pfx_der = NULL;
    size_t pfx_len;
    const unsigned char *p, *q;
    size_t pfx_contentlen, authsafe_contentlen;
    CMS_ContentInfo *sig_cms2 = NULL;
    BIO *verify_out = NULL;
    BUF_MEM *authsafe_recovered = NULL;
    CMS_ContentInfo *env_cms2 = NULL;
    BIO *content_out = NULL;
    BUF_MEM *safecontents_recovered = NULL;
    STACK_OF(PKCS12_SAFEBAG) *bags2 = NULL;
    int i;
    PKCS12_SAFEBAG *keybag = NULL, *certbag = NULL;
    EVP_PKEY *recovered_pkey = NULL;
    X509 *recovered_cert = NULL;
    int ok = 0;
    int r;

    printf("  [%s] ", label);
    fflush(stdout);

    if (!make_keypair_and_cert(keytype, paramset, sigmd, &orig_pkey, &orig_cert))
        return 0;
    if (!make_keypair_and_cert(keytype, paramset, sigmd, &recip_pkey, &recip_cert)) {
        EVP_PKEY_free(orig_pkey);
        X509_free(orig_cert);
        return 0;
    }

    /* ---- 1. SafeContents: a plain (unencrypted) keyBag + certBag for
     * the recipient -- confidentiality comes from the outer EnvelopedData,
     * not PBE (RFC 9548 section 5's rationale for the password method
     * does not apply here at all). nid_key == -1 selects the plain
     * PKCS8_PRIV_KEY_INFO keyBag over PKCS12_add_key_ex()'s PBE-shrouded
     * alternative. ---- */
    ASSERT(PKCS12_add_key(&bags, recip_pkey, 0, 0, -1, NULL) != NULL);
    ASSERT(PKCS12_add_cert(&bags, recip_cert) != NULL);

    safecontents_len = ASN1_item_i2d((ASN1_VALUE *)bags, &safecontents_der,
                                     ASN1_ITEM_rptr(PKCS12_SAFEBAGS));
    ASSERT(safecontents_len > 0);

    /* ---- 2. Wrap SafeContents in a GOST KARI EnvelopedData -- the exact
     * same mechanism test_cms_kari.c already validates end to end, just
     * with SafeContents as the plaintext instead of an arbitrary message. ---- */
    content_cipher = EVP_CIPHER_fetch(NULL, "aes-256-cbc", NULL);
    ASSERT(content_cipher != NULL);
    env_cms = CMS_EnvelopedData_create(content_cipher);
    if (env_cms == NULL) {
        EVP_CIPHER_free(content_cipher);
        ASSERT(0 && "CMS_EnvelopedData_create failed");
    }
    EVP_CIPHER_free(content_cipher);
    CMS_set_detached(env_cms, 0);

    ri = CMS_add1_recipient(env_cms, recip_cert, orig_pkey, NULL,
                            CMS_KEY_AGREE);
    if (ri == NULL) {
        CMS_ContentInfo_free(env_cms);
        ASSERT(0 && "CMS_add1_recipient(CMS_KEY_AGREE) failed");
    }

    safecontents_bio = BIO_new_mem_buf(safecontents_der, safecontents_len);
    ASSERT(safecontents_bio != NULL);
    if (!CMS_final(env_cms, safecontents_bio, NULL, CMS_BINARY)) {
        CMS_ContentInfo_free(env_cms);
        ASSERT(0 && "CMS_final (EnvelopedData) failed");
    }

    env_ci_len = i2d_CMS_ContentInfo(env_cms, &env_ci_der);
    CMS_ContentInfo_free(env_cms);
    ASSERT(env_ci_len > 0);

    /* ---- 3. AuthenticatedSafe ::= SEQUENCE OF ContentInfo -- one element
     * for this test. ---- */
    authsafe_der = der_wrap_sequence(env_ci_der, (size_t)env_ci_len, &authsafe_len);
    ASSERT(authsafe_der != NULL);

    /* ---- 4. authSafe = SignedData over the AuthenticatedSafe bytes,
     * signed by the sender/originator's own key (Р 50.1.112-2016 section 7:
     * "целостность контейнера ... обеспечивается электронной подписью на
     * ключе отправителя") -- no macData at all in this mode. ---- */
    authsafe_bio = BIO_new_mem_buf(authsafe_der, (int)authsafe_len);
    ASSERT(authsafe_bio != NULL);
    signers = sk_X509_new_null();
    ASSERT(signers != NULL);
    ASSERT(sk_X509_push(signers, orig_cert));
    sig_cms = CMS_sign(orig_cert, orig_pkey, NULL, authsafe_bio, CMS_BINARY);
    if (sig_cms == NULL) {
        sk_X509_free(signers);
        ASSERT(0 && "CMS_sign (authSafe) failed");
    }

    sig_ci_len = i2d_CMS_ContentInfo(sig_cms, &sig_ci_der);
    CMS_ContentInfo_free(sig_cms);
    ASSERT(sig_ci_len > 0);

    /* ---- 5. PFX ::= SEQUENCE { version INTEGER, authSafe ContentInfo }
     * (macData OPTIONAL, absent here). version = 3, as in every PKCS#12
     * file regardless of protection method (RFC 7292 section 4). ---- */
    version = ASN1_INTEGER_new();
    ASSERT(version != NULL);
    ASSERT(ASN1_INTEGER_set(version, 3));
    version_len = i2d_ASN1_INTEGER(version, &version_der);
    ASN1_INTEGER_free(version);
    ASSERT(version_len > 0);

    pfx_body_len = (size_t)version_len + (size_t)sig_ci_len;
    pfx_body = OPENSSL_malloc(pfx_body_len);
    ASSERT(pfx_body != NULL);
    memcpy(pfx_body, version_der, (size_t)version_len);
    memcpy(pfx_body + version_len, sig_ci_der, (size_t)sig_ci_len);
    pfx_der = der_wrap_sequence(pfx_body, pfx_body_len, &pfx_len);
    ASSERT(pfx_der != NULL);

    printf("(PFX: %zu bytes) ", pfx_len);

    /* ============================================================
     * Round-trip: parse pfx_der back exactly as an independent reader
     * would, from raw bytes only -- no reuse of any live object built
     * above.
     * ============================================================ */

    p = der_content(pfx_der, pfx_len, &pfx_contentlen);
    ASSERT(p != NULL && "PFX outer SEQUENCE does not parse");
    {
        ASN1_INTEGER *vint = d2i_ASN1_INTEGER(NULL, &p, (long)pfx_contentlen);

        ASSERT(vint != NULL && "PFX.version does not decode as an INTEGER");
        ASSERT(ASN1_INTEGER_get(vint) == 3 && "PFX.version must be 3");
        ASN1_INTEGER_free(vint);
    }
    /* p now points at authSafe's ContentInfo TLV (the rest of pfx_body). */
    sig_cms2 = d2i_CMS_ContentInfo(NULL, &p, (long)(pfx_der + pfx_len - p));
    ASSERT(sig_cms2 != NULL && "PFX.authSafe does not decode as a ContentInfo");
    ASSERT(OBJ_obj2nid(CMS_get0_type(sig_cms2)) == NID_pkcs7_signed
          && "PFX.authSafe.contentType must be signedData (Р 50.1.112-2016 section 7)");

    verify_out = BIO_new(BIO_s_mem());
    ASSERT(verify_out != NULL);
    /* CMS_NOVERIFY: skip X509_STORE chain-of-trust validation (the test
     * cert is self-signed, not issued by any CA) -- the signature itself
     * is still cryptographically checked. */
    if (!CMS_verify(sig_cms2, NULL, NULL, NULL, verify_out, CMS_NOVERIFY | CMS_BINARY)) {
        CMS_ContentInfo_free(sig_cms2);
        OPENSSL_free(pfx_der);
        ASSERT(0 && "CMS_verify (authSafe signature) failed");
    }
    CMS_ContentInfo_free(sig_cms2);
    BIO_get_mem_ptr(verify_out, &authsafe_recovered);
    ASSERT(authsafe_recovered != NULL);
    ASSERT(authsafe_recovered->length == authsafe_len
          && memcmp(authsafe_recovered->data, authsafe_der, authsafe_len) == 0
          && "recovered AuthenticatedSafe does not match the original bytes");

    q = der_content((const unsigned char *)authsafe_recovered->data,
                    authsafe_recovered->length, &authsafe_contentlen);
    ASSERT(q != NULL && "AuthenticatedSafe outer SEQUENCE does not parse");
    env_cms2 = d2i_CMS_ContentInfo(NULL, &q, (long)authsafe_contentlen);
    ASSERT(env_cms2 != NULL && "AuthenticatedSafe[0] does not decode as a ContentInfo");
    ASSERT(OBJ_obj2nid(CMS_get0_type(env_cms2)) == NID_pkcs7_enveloped
          && "AuthenticatedSafe[0].contentType must be envelopedData (Р 50.1.112-2016 section 7)");

    /* Manual KARI decrypt -- see test_cms_kari.c for why CMS_decrypt()'s
     * automatic recipient matching cannot be used for a GOST key. */
    {
        STACK_OF(CMS_RecipientInfo) *ris;
        STACK_OF(CMS_RecipientEncryptedKey) *reks;
        CMS_RecipientEncryptedKey *rek;

        ris = CMS_get0_RecipientInfos(env_cms2);
        ASSERT(ris != NULL && sk_CMS_RecipientInfo_num(ris) == 1);
        ri = sk_CMS_RecipientInfo_value(ris, 0);
        ASSERT(CMS_RecipientInfo_type(ri) == CMS_RECIPINFO_AGREE);

        reks = CMS_RecipientInfo_kari_get0_reks(ri);
        ASSERT(reks != NULL && sk_CMS_RecipientEncryptedKey_num(reks) == 1);
        rek = sk_CMS_RecipientEncryptedKey_value(reks, 0);

        ASSERT(CMS_RecipientInfo_kari_set0_pkey_and_peer(ri, recip_pkey, NULL));
        r = CMS_RecipientInfo_kari_decrypt(env_cms2, ri, rek);
        CMS_RecipientInfo_kari_set0_pkey(ri, NULL);
        if (r <= 0) {
            CMS_ContentInfo_free(env_cms2);
            OPENSSL_free(pfx_der);
            ASSERT(0 && "CMS_RecipientInfo_kari_decrypt (AuthenticatedSafe[0]) failed");
        }
    }

    content_out = BIO_new(BIO_s_mem());
    ASSERT(content_out != NULL);
    if (!CMS_decrypt(env_cms2, NULL, NULL, NULL, content_out, 0)) {
        CMS_ContentInfo_free(env_cms2);
        OPENSSL_free(pfx_der);
        ASSERT(0 && "CMS_decrypt (SafeContents) failed");
    }
    CMS_ContentInfo_free(env_cms2);

    BIO_get_mem_ptr(content_out, &safecontents_recovered);
    ASSERT(safecontents_recovered != NULL);
    ASSERT((int)safecontents_recovered->length == safecontents_len
          && memcmp(safecontents_recovered->data, safecontents_der, (size_t)safecontents_len) == 0
          && "recovered SafeContents does not match the original bytes");

    {
        const unsigned char *bp = (const unsigned char *)safecontents_recovered->data;

        bags2 = (STACK_OF(PKCS12_SAFEBAG) *)
            ASN1_item_d2i(NULL, &bp, (long)safecontents_recovered->length,
                          ASN1_ITEM_rptr(PKCS12_SAFEBAGS));
    }
    ASSERT(bags2 != NULL && "recovered SafeContents does not decode as SafeBags");
    ASSERT(sk_PKCS12_SAFEBAG_num(bags2) == 2);

    for (i = 0; i < sk_PKCS12_SAFEBAG_num(bags2); i++) {
        PKCS12_SAFEBAG *bag = sk_PKCS12_SAFEBAG_value(bags2, i);

        if (PKCS12_SAFEBAG_get_nid(bag) == NID_keyBag)
            keybag = bag;
        else if (PKCS12_SAFEBAG_get_nid(bag) == NID_certBag)
            certbag = bag;
    }
    ASSERT(keybag != NULL && "recovered SafeContents has no keyBag");
    ASSERT(certbag != NULL && "recovered SafeContents has no certBag");

    recovered_pkey = EVP_PKEY_new();
    ASSERT(recovered_pkey != NULL);
    {
        const PKCS8_PRIV_KEY_INFO *p8 = PKCS12_SAFEBAG_get0_p8inf(keybag);

        ASSERT(p8 != NULL);
        EVP_PKEY_free(recovered_pkey);
        recovered_pkey = EVP_PKCS82PKEY(p8);
    }
    ASSERT(recovered_pkey != NULL && "recovered keyBag does not decode as a private key");
    ASSERT(EVP_PKEY_eq(recovered_pkey, recip_pkey) == 1
          && "recovered private key does not match the original recipient key");

    recovered_cert = PKCS12_SAFEBAG_get1_cert(certbag);
    ASSERT(recovered_cert != NULL && "recovered certBag does not decode as a certificate");
    ASSERT(X509_cmp(recovered_cert, recip_cert) == 0
          && "recovered certificate does not match the original recipient certificate");

    printf(cGREEN "ok" cNORM "\n");
    ok = 1;

    X509_free(recovered_cert);
    EVP_PKEY_free(recovered_pkey);
    sk_PKCS12_SAFEBAG_pop_free(bags2, PKCS12_SAFEBAG_free);
    BIO_free(content_out);
    BIO_free(verify_out);
    OPENSSL_free(pfx_der);
    OPENSSL_free(pfx_body);
    OPENSSL_free(version_der);
    OPENSSL_free(sig_ci_der);
    sk_X509_free(signers);
    OPENSSL_free(authsafe_der);
    OPENSSL_free(env_ci_der);
    BIO_free(safecontents_bio);
    BIO_free(authsafe_bio);
    OPENSSL_free(safecontents_der);
    sk_PKCS12_SAFEBAG_pop_free(bags, PKCS12_SAFEBAG_free);
    X509_free(orig_cert);
    X509_free(recip_cert);
    EVP_PKEY_free(orig_pkey);
    EVP_PKEY_free(recip_pkey);
    (void)kPassword;
    return ok;
}

static int test_pkcs12_dh_roundtrip(void)
{
    int ok = 1;

    printf("PFX with DH/VKO protection (Р 50.1.112-2016 sections 6-7):\n");

    if (!run_case("gost2012_256", "gost2012_256", "TCA", "md_gost12_256"))
        ok = 0;
    if (!run_case("gost2012_512", "gost2012_512", "A", "md_gost12_512"))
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

    if (!test_pkcs12_dh_roundtrip())
        failures++;

    OSSL_PROVIDER_unload(gost);

    if (failures) {
        printf(cRED "%d failure(s)" cNORM "\n", failures);
        return 1;
    }
    printf(cGREEN "All tests passed!" cNORM "\n");
    return 0;
}

/*
 * Copyright (C) 2019 vt@altlinux.org. All Rights Reserved.
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on test_tls.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * Live TLS 1.2 client/server handshake test, driven entirely through
 * the public SSL_CTX/SSL and EVP_PKEY APIs against the "gost"
 * provider -- exactly like a real application, not a KAT.
 *
 * Ported from gost-engine's test_tls.c. The only change needed was
 * certgen()'s key generation, which used ENGINE-only APIs:
 *   - EVP_PKEY_new() + EVP_PKEY_set_type_str(tkey, algname, ...) +
 *     EVP_PKEY_CTX_new(tkey, NULL) (build an EVP_PKEY_CTX from a
 *     type-only template key, the pre-3.0 way to select an algorithm
 *     for keygen) -> replaced with EVP_PKEY_CTX_new_from_name(NULL,
 *     algname, NULL), the direct OpenSSL 3.x/provider equivalent
 *     (same replacement tests/test_sign.c already made for its own
 *     keygen; the "paramset" EVP_PKEY_CTX_ctrl_str() call gost-
 *     engine's original already used is unchanged -- gost-provider's
 *     keymgmt implements it the same way, see keymgmt/keymgmt.c).
 * Everything else -- X509_REQ/X509 cert building, X509_sign_ctx(),
 *   SSL_CTX/SSL setup, the non-blocking mem-BIO handshake loop, data
 *   transfer -- is standard EVP/X509/libssl API with no ENGINE
 *   dependency in the original either, so it is carried forward
 *   unchanged.
 * Also dropped: the OpenSSLDie()-based T() macro (an ENGINE-era
 *   internal helper from gost-engine's own headers, not available
 *   here) in favor of the T()/TE() convention tests/test_sign.c
 *   already established for this suite; OPENSSL_add_all_algorithms_
 *   conf() (superseded by OPENSSL_CONF/OPENSSL_MODULES-driven
 *   provider auto-activation, see tests/provider.cnf, the same
 *   convention every other "-with-provider" test in this suite
 *   follows); and the unused `cipher_list` variable, which gost-
 *   engine's original set to "LEGACY-GOST2012-GOST8912-GOST89"-style
 *   legacy names but never actually applied via
 *   SSL_CTX_set_cipher_list() (dead code in the original -- the
 *   handshake below always negotiates whatever the default cipher
 *   list picks for a GOST2012 certificate). In its place, this port
 *   asserts on SSL_get_cipher_name() after the handshake instead, to
 *   actually verify a GOST cipher suite -- not some fallback -- got
 *   negotiated. The legacy GOST2001-GOST89-GOST89 suite (GOST R
 *   34.10-2001 keys) is handshaken only when the provider is built
 *   with GOST_LEGACY_TLS; otherwise the test checks that libssl does
 *   not offer it at all.
 *
 * Reference: TLS 1.2 GOST cipher suites -- Р 1323565.1.020-2018 (and
 * its RFC-style predecessor draft-smyshlyaev-tls12-gost-suites), RFC
 * 9189.
 */

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/ssl.h>
#include <openssl/bio.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/asn1.h>
#include <openssl/obj_mac.h>
#include <openssl/x509v3.h>
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <string.h>
#include <stdlib.h>

#ifdef __GNUC__
/* For X509_NAME_add_entry_by_txt */
# pragma GCC diagnostic ignored "-Wpointer-sign"
#endif

#define T(e) \
    if (!(e)) { \
        ERR_print_errors_fp(stderr); \
        fprintf(stderr, "Fatal error at %s:%d: %s\n", __FILE__, __LINE__, #e); \
        exit(1); \
    }

#define cRED	"\033[1;31m"
#define cDRED	"\033[0;31m"
#define cGREEN	"\033[1;32m"
#define cDGREEN	"\033[0;32m"
#define cBLUE	"\033[1;34m"
#define cDBLUE	"\033[0;34m"
#define cNORM	"\033[m"

struct certkey {
    EVP_PKEY *pkey;
    X509 *cert;
};

static int verbose;

/*
 * TLS 1.2 CTR_OMAC suites (RFC 9189): the client's first application data
 * record is decrypted here independently of libssl, from the key block,
 * as record number 1 (Finished is 0). Both peers agreeing on a wrong
 * record number (and so on the wrong TLSTREE key and IV) would pass the
 * data transfer below but break interoperability with other
 * implementations; this catches it.
 */
struct ctr_omac_suite {
    const char *name;
    const char *cipher;
    const char *mac;
    int mac_nid;
    size_t iv_len;
    size_t mac_len;
};

static const struct ctr_omac_suite ctr_omac_suites[] = {
    { "GOST2012-MAGMA-MAGMAOMAC", SN_magma_ctr_acpkm, SN_magma_mac,
      NID_magma_mac, 4, 8 },
    { "GOST2012-KUZNYECHIK-KUZNYECHIKOMAC", SN_kuznyechik_ctr_acpkm,
      SN_kuznyechik_mac, NID_kuznyechik_mac, 8, 16 },
    { NULL, NULL, NULL, 0, 0, 0 }
};

#define CTR_OMAC_KEY_LEN 32

static int check_ctr_omac_record(const struct ctr_omac_suite *cs, SSL *client,
                                 BIO *c_to_s)
{
    static const unsigned char seq1[8] = { 0, 0, 0, 0, 0, 0, 0, 1 };
    unsigned char pt[100], master[SSL_MAX_MASTER_KEY_LENGTH];
    unsigned char seed[13 + 2 * SSL3_RANDOM_SIZE];
    unsigned char kb[4 * CTR_OMAC_KEY_LEN + 2 * 8];
    unsigned char out[sizeof(pt) + 16], mac[16], hdr[13];
    const unsigned char *mac_key, *enc_key, *iv, *rec, *recv_mac = NULL;
    size_t master_len, kb_len, maclen = sizeof(mac);
    char *data;
    long len;
    int outl = 0, version = TLS1_2_VERSION, ok;
    size_t tls_mac_size = cs->mac_len;
    EVP_KDF *kdf;
    EVP_KDF_CTX *kctx;
    EVP_CIPHER *ciph;
    EVP_CIPHER_CTX *cctx;
    EVP_PKEY *pkey;
    EVP_MD_CTX *mctx;
    OSSL_PARAM params[5];

    /* key_block = PRF(master_secret, "key expansion",
     *                 server_random || client_random) */
    master_len = SSL_SESSION_get_master_key(SSL_get0_session(client), master,
                                            sizeof(master));
    memcpy(seed, "key expansion", 13);
    T(SSL_get_server_random(client, seed + 13, SSL3_RANDOM_SIZE)
      == SSL3_RANDOM_SIZE);
    T(SSL_get_client_random(client, seed + 13 + SSL3_RANDOM_SIZE,
                            SSL3_RANDOM_SIZE) == SSL3_RANDOM_SIZE);
    kb_len = 4 * CTR_OMAC_KEY_LEN + 2 * cs->iv_len;
    T(kdf = EVP_KDF_fetch(NULL, OSSL_KDF_NAME_TLS1_PRF, NULL));
    T(kctx = EVP_KDF_CTX_new(kdf));
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
                                                 SN_id_GostR3411_2012_256, 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SECRET,
                                                  master, master_len);
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SEED,
                                                  seed, sizeof(seed));
    params[3] = OSSL_PARAM_construct_end();
    T(EVP_KDF_derive(kctx, kb, kb_len, params) > 0);
    EVP_KDF_CTX_free(kctx);
    EVP_KDF_free(kdf);
    /* client_write_MAC_key, server_write_MAC_key, client_write_key,
     * server_write_key, client_write_IV, server_write_IV */
    mac_key = kb;
    enc_key = kb + 2 * CTR_OMAC_KEY_LEN;
    iv = kb + 4 * CTR_OMAC_KEY_LEN;

    /* The client's first application data record, left in the BIO */
    memset(pt, 'r', sizeof(pt));
    T(SSL_write(client, pt, sizeof(pt)) == sizeof(pt));
    len = BIO_get_mem_data(c_to_s, &data);
    rec = (const unsigned char *)data;
    T(len == (long)(5 + sizeof(pt) + cs->mac_len));
    T(rec[0] == 0x17);

    /* Record number 1: key TLSTREE(K, 1), IV + 1 */
    T(ciph = EVP_CIPHER_fetch(NULL, cs->cipher, NULL));
    T(cctx = EVP_CIPHER_CTX_new());
    T(EVP_DecryptInit_ex(cctx, ciph, NULL, enc_key, iv));
    params[0] = OSSL_PARAM_construct_int(OSSL_CIPHER_PARAM_TLS_VERSION,
                                         &version);
    params[1] = OSSL_PARAM_construct_size_t(OSSL_CIPHER_PARAM_TLS_MAC_SIZE,
                                            &tls_mac_size);
    params[2] = OSSL_PARAM_construct_end();
    T(EVP_CIPHER_CTX_set_params(cctx, params));
    T(EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_TLSTREE, 0, (void *)seq1) > 0);
    T(EVP_DecryptUpdate(cctx, out, &outl, rec + 5, (int)(len - 5)));
    T((size_t)outl == sizeof(pt));
    params[0] = OSSL_PARAM_construct_octet_ptr(OSSL_CIPHER_PARAM_TLS_MAC,
                                               (void **)&recv_mac, cs->mac_len);
    params[1] = OSSL_PARAM_construct_end();
    T(EVP_CIPHER_CTX_get_params(cctx, params) && recv_mac != NULL);

    T(pkey = EVP_PKEY_new_mac_key(cs->mac_nid, NULL, mac_key, CTR_OMAC_KEY_LEN));
    T(mctx = EVP_MD_CTX_new());
    T(EVP_DigestSignInit_ex(mctx, NULL, cs->mac, NULL, NULL, pkey, NULL) > 0);
    T(EVP_MD_CTX_ctrl(mctx, EVP_MD_CTRL_TLSTREE, 0, (void *)seq1) > 0);
    memcpy(hdr, seq1, 8);
    hdr[8] = 0x17;
    hdr[9] = 0x03;
    hdr[10] = 0x03;
    hdr[11] = (unsigned char)(outl >> 8);
    hdr[12] = (unsigned char)outl;
    T(EVP_DigestSignUpdate(mctx, hdr, sizeof(hdr)) > 0);
    T(EVP_DigestSignUpdate(mctx, out, outl) > 0);
    T(EVP_DigestSignFinal(mctx, mac, &maclen) > 0 && maclen == cs->mac_len);

    ok = memcmp(out, pt, sizeof(pt)) == 0
        && memcmp(mac, recv_mac, cs->mac_len) == 0;
    printf("\tFirst record decrypts as record 1:\t%s" cNORM "\n",
           ok ? cGREEN "yes" : cRED "no");

    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    EVP_CIPHER_CTX_free(cctx);
    EVP_CIPHER_free(ciph);
    OPENSSL_cleanse(master, sizeof(master));
    OPENSSL_cleanse(kb, sizeof(kb));
    return !ok;
}

/* Generate simple cert+key pair. Based on req.c */
static void certgen(const char *algname, const char *paramset, struct certkey *ck)
{
    /* Keygen, driven entirely through the public EVP_PKEY_CTX-by-name API
     * (see the file header for why this differs from gost-engine's
     * original ENGINE-era template-key approach). */
    EVP_PKEY_CTX *ctx;
    T(ctx = EVP_PKEY_CTX_new_from_name(NULL, algname, NULL));
    T(EVP_PKEY_keygen_init(ctx));
    if (paramset)
	T(EVP_PKEY_CTX_ctrl_str(ctx, "paramset", paramset));
    EVP_PKEY *pkey = NULL;
    T((EVP_PKEY_keygen(ctx, &pkey)) == 1);
    EVP_PKEY_CTX_free(ctx);

    /* REQ. */
    X509_REQ *req = NULL;
    T(req = X509_REQ_new());
    T(X509_REQ_set_version(req, 0L));
    X509_NAME *name;
    T(name = X509_NAME_new());
    T(X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC, (unsigned char *)"Test CA", -1, -1, 0));
    T(X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (unsigned char *)"Test Key", -1, -1, 0));
    T(X509_REQ_set_subject_name(req, name));
    T(X509_REQ_set_pubkey(req, pkey));
    X509_NAME_free(name);

    /* Cert. */
    X509 *x509ss = NULL;
    T(x509ss = X509_new());
    T(X509_set_version(x509ss, 2));
    BIGNUM *brnd = BN_new();
    T(BN_rand(brnd, 20 * 8 - 1, -1, 0));
    T(BN_to_ASN1_INTEGER(brnd, X509_get_serialNumber(x509ss)));
    T(X509_set_issuer_name(x509ss, X509_REQ_get_subject_name(req)));
    T(X509_gmtime_adj(X509_getm_notBefore(x509ss), 0));
    T(X509_time_adj_ex(X509_getm_notAfter(x509ss), 1, 0, NULL));
    T(X509_set_subject_name(x509ss, X509_REQ_get_subject_name(req)));
    T(X509_set_pubkey(x509ss, X509_REQ_get0_pubkey(req)));
    X509_REQ_free(req);
    BN_free(brnd);

    X509V3_CTX v3ctx;
    X509V3_set_ctx_nodb(&v3ctx);
    X509V3_set_ctx(&v3ctx, x509ss, x509ss, NULL, NULL, 0);
    X509_EXTENSION *ext;
    T(ext = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_basic_constraints, "critical,CA:TRUE"));
    T(X509_add_ext(x509ss, ext, 0));
    X509_EXTENSION_free(ext);
    T(ext = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_subject_key_identifier, "hash"));
    T(X509_add_ext(x509ss, ext, 1));
    X509_EXTENSION_free(ext);
    T(ext = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_authority_key_identifier, "keyid:always,issuer"));
    T(X509_add_ext(x509ss, ext, 2));
    X509_EXTENSION_free(ext);

    EVP_MD_CTX *mctx;
    T(mctx = EVP_MD_CTX_new());
    T(EVP_DigestSignInit(mctx, NULL, NULL, NULL, pkey));
    T(X509_sign_ctx(x509ss, mctx));
    EVP_MD_CTX_free(mctx);

    ck->pkey = pkey;
    ck->cert = x509ss;
}

/*
 * Non-blocking BIO test mechanic is based on sslapitest.c.
 * gost_key: non-NULL for a GOST cert/key -- asserts a GOST cipher suite
 * actually got negotiated (replacing gost-engine's original unused
 * cipher_list variable, see the file header).
 * suite: if non-NULL, both sides are limited to this TLS 1.2 cipher suite
 * and it must be the one negotiated.
 */
static int test(const char *algname, const char *paramset, int gost_key,
                const char *suite)
{
    int ret = 0;

    printf(cBLUE "Test %s", algname);
    if (paramset)
	printf(cBLUE ":%s", paramset);
    if (suite)
	printf(cBLUE " %s", suite);
    printf(cNORM "\n");

    struct certkey ck;
    certgen(algname, paramset, &ck);

    SSL_CTX *cctx, *sctx;

    T(sctx = SSL_CTX_new(TLS_server_method()));
    T(SSL_CTX_use_certificate(sctx, ck.cert));
    T(SSL_CTX_use_PrivateKey(sctx, ck.pkey));
    T(SSL_CTX_check_private_key(sctx));
    T(SSL_CTX_set_min_proto_version(sctx, TLS1_2_VERSION));
    T(SSL_CTX_set_max_proto_version(sctx, TLS1_2_VERSION));

    T(cctx = SSL_CTX_new(TLS_client_method()));
    T(SSL_CTX_set_min_proto_version(cctx, TLS1_2_VERSION));
    T(SSL_CTX_set_max_proto_version(cctx, TLS1_2_VERSION));
    SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, NULL);
    if (suite) {
        T(SSL_CTX_set_cipher_list(sctx, suite));
        T(SSL_CTX_set_cipher_list(cctx, suite));
    }

    /* create_ssl_objects */
    SSL *serverssl, *clientssl;
    T(serverssl = SSL_new(sctx));
    T(clientssl = SSL_new(cctx));
    BIO *s_to_c_bio, *c_to_s_bio;
    T(s_to_c_bio = BIO_new(BIO_s_mem()));
    T(c_to_s_bio = BIO_new(BIO_s_mem()));
    /* Non-blocking IO. */
    BIO_set_mem_eof_return(s_to_c_bio, -1);
    BIO_set_mem_eof_return(c_to_s_bio, -1);
    /* Transfer BIOs to SSL objects. */
    SSL_set_bio(serverssl, c_to_s_bio, s_to_c_bio);
    BIO_up_ref(s_to_c_bio);
    BIO_up_ref(c_to_s_bio);
    SSL_set_bio(clientssl, s_to_c_bio, c_to_s_bio);

    /* create_ssl_connection */
    int retc = -1, rets = -1, err;
    do {
        err = SSL_ERROR_WANT_WRITE;
        while (retc <= 0 && err == SSL_ERROR_WANT_WRITE) {
            retc = SSL_connect(clientssl);
            if (retc <= 0)
                err = SSL_get_error(clientssl, retc);
            if (verbose)
                printf("SSL_connect: %d %d\n", retc, err);
        }
        if (retc <= 0 && err != SSL_ERROR_WANT_READ) {
            ERR_print_errors_fp(stderr);
            fprintf(stderr, "Fatal error at %s:%d: SSL_connect\n", __FILE__, __LINE__);
            exit(1);
        }
        err = SSL_ERROR_WANT_WRITE;
        while (rets <= 0 && err == SSL_ERROR_WANT_WRITE) {
            rets = SSL_accept(serverssl);
            if (rets <= 0)
                err = SSL_get_error(serverssl, rets);
            if (verbose)
                printf("SSL_accept: %d %d\n", rets, err);
        }
        if (rets <= 0 && err != SSL_ERROR_WANT_READ &&
            err != SSL_ERROR_WANT_X509_LOOKUP) {
            ERR_print_errors_fp(stderr);
            fprintf(stderr, "Fatal error at %s:%d: SSL_accept\n", __FILE__, __LINE__);
            exit(1);
        }
    } while (retc <=0 || rets <= 0);

    /* Two SSL_read_ex should fail. */
    unsigned char buf;
    size_t readbytes;
    T(!SSL_read_ex(clientssl, &buf, sizeof(buf), &readbytes));
    T(!SSL_read_ex(clientssl, &buf, sizeof(buf), &readbytes));

    /* Connect client to the server. */
    T(SSL_do_handshake(clientssl) == 1);
    printf("Protocol: %s\n", SSL_get_version(clientssl));
    printf("Cipher:   %s\n", SSL_get_cipher_name(clientssl));
    if (verbose) {
        SSL_SESSION *sess = SSL_get0_session(clientssl);
        SSL_SESSION_print_fp(stdout, sess);
    }

    if (gost_key) {
        const char *cipher = SSL_get_cipher_name(clientssl);
        int is_gost = strstr(cipher, "GOST") != NULL;
        printf("\tNegotiated a GOST cipher suite:\t");
        if (is_gost)
            printf(cGREEN "yes (%s)" cNORM "\n", cipher);
        else
            printf(cRED "no (got %s)" cNORM "\n", cipher);
        ret |= !is_gost;
    }
    if (suite) {
        int is_suite = strcmp(SSL_get_cipher_name(clientssl), suite) == 0;

        printf("\tNegotiated the requested suite:\t%s" cNORM "\n",
               is_suite ? cGREEN "yes" : cRED "no");
        ret |= !is_suite;

        const struct ctr_omac_suite *cs;

        for (cs = ctr_omac_suites; cs->name != NULL; cs++) {
            if (strcmp(suite, cs->name) == 0) {
                char rbuf[100];

                ret |= check_ctr_omac_record(cs, clientssl, c_to_s_bio);
                /* ... and the server reads it as usual */
                T(SSL_read(serverssl, rbuf, sizeof(rbuf)) == sizeof(rbuf));
            }
        }
    }

    /* Transfer some data. */
    int i;
    for (i = 0; i < 16; i++) {
        char pbuf[512], lbuf[512];

        memset(pbuf, 'c' + i, sizeof(pbuf));
        T(SSL_write(serverssl, pbuf, sizeof(pbuf)) == sizeof(pbuf));
        T(SSL_read(clientssl, lbuf, sizeof(lbuf)) == sizeof(lbuf));
        T(memcmp(pbuf, lbuf, sizeof(pbuf)) == 0);

        memset(lbuf, 's' + i, sizeof(lbuf));
        T(SSL_write(clientssl, lbuf, sizeof(lbuf)) == sizeof(lbuf));
        T(SSL_read(serverssl, pbuf, sizeof(pbuf)) == sizeof(pbuf));
        T(memcmp(pbuf, lbuf, sizeof(pbuf)) == 0);
    }

    SSL_shutdown(clientssl);
    SSL_shutdown(serverssl);

    SSL_free(serverssl);
    SSL_free(clientssl);
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);

    /* Every responsible process should free this. */
    X509_free(ck.cert);
    EVP_PKEY_free(ck.pkey);
    return ret;
}

#ifndef GOST_LEGACY_TLS
/*
 * The legacy suite GOST2001-GOST89-GOST89 exists only when the provider is
 * built with GOST_LEGACY_TLS; otherwise libssl must not offer it at all.
 */
static int test_legacy_suite_absent(const char *suite)
{
    SSL_CTX *ctx;
    int absent;

    printf(cBLUE "Test %s is not available" cNORM "\n", suite);
    T(ctx = SSL_CTX_new(TLS_method()));
    ERR_set_mark();
    absent = !SSL_CTX_set_cipher_list(ctx, suite);
    ERR_pop_to_mark();
    SSL_CTX_free(ctx);
    printf("\tSuite disabled:\t%s" cNORM "\n",
           absent ? cGREEN "yes" : cRED "no");
    return !absent;
}
#endif

int main(void)
{
    int ret = 0;

    char *p;
    if ((p = getenv("VERBOSE")))
	verbose = atoi(p);

    ret |= test("rsa", NULL, 0, NULL);
    ret |= test("gost2012_256", "A", 1, NULL);
    ret |= test("gost2012_256", "B", 1, NULL);
    ret |= test("gost2012_256", "C", 1, NULL);
    ret |= test("gost2012_256", "TCA", 1, NULL);
    ret |= test("gost2012_512", "A", 1, NULL);
    ret |= test("gost2012_512", "B", 1, NULL);
    ret |= test("gost2012_512", "C", 1, NULL);

    /* RFC 9189 TLS_GOSTR341112_256_WITH_28147_CNT_IMIT, IANA code point
     * {0xC1,0x02} and the pre-RFC private one {0xFF,0x85} */
    ret |= test("gost2012_256", "A", 1, "IANA-GOST2012-GOST8912-GOST8912");
    ret |= test("gost2012_512", "A", 1, "IANA-GOST2012-GOST8912-GOST8912");
    ret |= test("gost2012_256", "TCA", 1, "LEGACY-GOST2012-GOST8912-GOST8912");

    /* RFC 9189 TLS_GOSTR341112_256_WITH_{KUZNYECHIK,MAGMA}_CTR_OMAC */
    ret |= test("gost2012_256", "A", 1, "GOST2012-KUZNYECHIK-KUZNYECHIKOMAC");
    ret |= test("gost2012_512", "A", 1, "GOST2012-MAGMA-MAGMAOMAC");

#ifdef GOST_LEGACY_TLS
    /* Legacy TLS_GOSTR341001_WITH_28147_CNT_IMIT {0x00,0x81} */
    ret |= test("gost2001", "A", 1, "GOST2001-GOST89-GOST89");
#else
    ret |= test_legacy_suite_absent("GOST2001-GOST89-GOST89");
#endif

    if (ret)
	printf(cDRED "= Some tests FAILED!\n" cNORM);
    else
	printf(cDGREEN "= All tests passed!\n" cNORM);
    return ret;
}

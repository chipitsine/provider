**English** | [Русский](README.ru.md)

# gost-provider

An OpenSSL provider implementing Russian GOST cryptographic algorithms:
GOST R 34.10, 34.11, 34.12, 34.13 and the related TC 26 recommendations
and RFCs, including TLS 1.2/1.3 cipher suites, CMS and PKCS#12.

gost-provider is a pure OpenSSL provider (`OSSL_PROVIDER` API) with no
`ENGINE` code. It is loaded under the name `gost`. The provider requires
a patched OpenSSL; the patches are in [`patches/`](patches/).

## Features

| Area | Algorithms |
|---|---|
| Hash functions | GOST R 34.11-2012 (Streebog-256/512), GOST R 34.11-94 |
| Digital signature | GOST R 34.10-2012 (256/512 bit), GOST R 34.10-2001 |
| Block ciphers | GOST R 34.12-2015 Kuznyechik and Magma (ECB, CBC, CTR, CTR-ACPKM, MGM; Kuznyechik also CFB and OFB), GOST 28147-89 (CFB, CNT, CBC) |
| MAC | GOST R 34.13-2015 OMAC, HMAC-Streebog, GOST 28147-89 MAC |
| Key agreement and transport | VKO, KEG, KExp15, KDF_TREE, TLSTREE, CryptoPro Key Wrap |
| TLS 1.2 | CTR-OMAC suites (RFC 9189); legacy suites for compatibility |
| TLS 1.3 | MGM suites (RFC 9367) |
| CMS | SignedData, EnvelopedData (KTRI, KARI), time stamps (RFC 3161) |
| PKCS#12 | Password-based and VKO-based protection (RFC 9337, RFC 9548) |

The full specification with OIDs, parameter sets and the normative
documents for every algorithm is in [FEATURES.md](FEATURES.md)
([in Russian](FEATURES.ru.md)).

Legacy algorithms (GOST 28147-89, GOST R 34.10-2001, GOST R 34.11-94)
are kept for compatibility with existing systems. See section 11 of
[FEATURES.md](FEATURES.md) for their regulatory status.

## Quick start

```sh
# 1. Build a patched OpenSSL into a separate prefix
V=4.1.1
git clone --depth 1 -b openssl-$V https://github.com/openssl/openssl.git
cd openssl
patch -p1 < ../gost-provider/patches/openssl-$V.patch
./Configure shared --prefix=/opt/openssl-gost --libdir=lib64 \
    -Wl,-rpath,/opt/openssl-gost/lib64
make -j"$(nproc)" && sudo make install_sw
cd ..

# 2. Build, test and install the provider
cd gost-provider
cmake -S . -B build -DOPENSSL_ROOT_DIR=/opt/openssl-gost
cmake --build build          # also runs the test suite
sudo cmake --install build

# 3. Try it
/opt/openssl-gost/bin/openssl list -providers -provider gost
echo hello | /opt/openssl-gost/bin/openssl dgst -provider gost -md_gost12_256
```

See [INSTALL.md](INSTALL.md) for build options, enabling the provider in
`openssl.cnf`, and usage examples.

## License

Apache License 2.0, see [LICENSE](LICENSE). Copyright holders are listed
in [AUTHORS.md](AUTHORS.md); third-party code is listed in
[NOTICE](NOTICE).

#!/bin/bash -efux

# OpenSSL release to build; patches/openssl-$OPENSSL_VERSION.patch must exist
OPENSSL_VERSION="${OPENSSL_VERSION:-4.1.1}"

git clone --depth 1 -b "openssl-${OPENSSL_VERSION}" https://github.com/openssl/openssl.git

case "$(uname -m)" in
    aarch64|arm64)
        TARGET="linux-aarch64"
        ;;
    x86_64|amd64)
        TARGET="linux-x86_64"
        ;;
    *)
        echo "Unsupported architecture: $(uname -m)" >&2
        exit 1
        ;;
esac

# clang's -fsanitize=undefined includes -fsanitize=function (clang 17+),
# which reports OpenSSL calling its own functions through pointers of
# another type: crypto/sparse_array.c and PEM_read_bio_* in 4.0.x; in
# 4.1.1 (and master as of December 2026) PEM_write_bio_* (i2d_of_void),
# ASN1_d2i_bio (d2i_of_void), the free thunk of stacks decoded as
# SEQUENCE OF (sk_ASN1_TYPE_pop_free() after d2i_ASN1_SEQUENCE_ANY(),
# PKCS12_parse()) and the v3_conf.c extension methods. OpenSSL's own
# enable-ubsan builds with clang add -fno-sanitize=function too (4.1 and
# later). Only OpenSSL is built without the check; the provider keeps it.
EXTRA_CFLAGS=()
case " ${CFLAGS:-} " in
    *-fsanitize=undefined*)
        if "${CC:-cc}" -dM -E - < /dev/null | grep -q '__clang__'; then
            EXTRA_CFLAGS+=(-fno-sanitize=function)
        fi
        ;;
esac

pushd openssl
patch -p1 < "../patches/openssl-${OPENSSL_VERSION}.patch"
./Configure \
    "${TARGET}" \
    shared \
    --prefix="${PREFIX}" \
    --openssldir="${PREFIX}/ssl" \
    --libdir=lib64 \
    -Wl,-rpath,"${PREFIX}/lib64" \
    "${EXTRA_CFLAGS[@]}"
make -j$(nproc)
make install_sw
popd

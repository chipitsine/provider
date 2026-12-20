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
# another type. Our patches fix two of them (group 9 in patches/README.md);
# many remain: in 4.1.1 (and master as of December 2026) the X.509v3
# extension methods (v3_conf.c, v3_prn.c), the free/compare thunk of
# stacks decoded as SEQUENCE OF, MD5_Update in the default provider; in
# 4.0.x also sparse_array, *_do_all_provided, ASN1_d2i_bio and others.
# OpenSSL chose to suppress the check rather than fix the calls
# (openssl/openssl#31837, 4.1 and later add -fno-sanitize=function to
# their enable-ubsan builds with clang; the general issue is
# openssl/openssl#22896).
#
# Here the check stays on in OpenSSL but is made recoverable: a call made
# by OpenSSL through a pointer of another type is reported (written to
# the UBSan log, see UBSAN_OPTIONS log_path in CI) and the program goes
# on. -fsanitize-recover=function follows -fno-sanitize-recover=all of
# CFLAGS and overrides it for this check only. The provider is built with
# -fno-sanitize-recover=all, so its own findings still abort; calls from
# OpenSSL into provider functions are reported too, where the callee's
# "defined here" note names a provider file.
EXTRA_CFLAGS=()
case " ${CFLAGS:-} " in
    *-fsanitize=undefined*)
        if "${CC:-cc}" -dM -E - < /dev/null | grep -q '__clang__'; then
            EXTRA_CFLAGS+=(-fsanitize-recover=function)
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

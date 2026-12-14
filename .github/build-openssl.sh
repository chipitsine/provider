#!/bin/bash -efux

git clone --depth 1 -b openssl-4.0.3 https://github.com/openssl/openssl.git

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

pushd openssl
patch -p1 < ../patches/openssl-4.0.3.patch
./Configure \
    "${TARGET}" \
    shared \
    --prefix="${PREFIX}" \
    --openssldir="${PREFIX}/ssl" \
    --libdir=lib64 \
    -Wl,-rpath,"${PREFIX}/lib64"
make -j$(nproc)
make install_sw
popd



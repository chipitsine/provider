**English** | [Русский](INSTALL.ru.md)

# Building and installing gost-provider

1. [Requirements](#requirements)
2. [Building OpenSSL](#building-openssl)
3. [Building the provider](#building-the-provider)
4. [Build options](#build-options)
5. [Installing](#installing)
6. [Enabling the provider](#enabling-the-provider)
7. [Checking the installation](#checking-the-installation)
8. [Usage examples](#usage-examples)
9. [The gostsum and gost12sum tools](#the-gostsum-and-gost12sum-tools)

The main platform is Linux: CI builds and tests the provider there
(x86_64 and arm64, gcc and clang). For Windows the provider can be built
in two ways: on Windows itself with MSVC, or on Linux with the MinGW-w64
cross-compiler.

## Requirements

- OpenSSL source code of a version that has a patch in
  [`patches/`](patches/) (see the table in the next section). OpenSSL
  without the patch, including the one from your distribution, will not
  do: the provider neither builds nor works with it.
- CMake 3.18 or newer.

### Linux

- A C compiler (gcc or clang), `make`, `git`, `patch`.
- Perl 5 with its core modules: OpenSSL's `Configure` is a Perl script.
- Optional, for the Perl part of the provider's test suite: `prove` and
  the `Test2::V0` module.

Debian/Ubuntu:

```sh
sudo apt install build-essential git patch perl cmake libtest2-suite-perl
```

Fedora/RHEL:

```sh
sudo dnf install gcc make git patch perl-core cmake perl-Test2-Suite
```

### Windows (MSVC)

- Visual Studio 2019 or newer, or Build Tools for Visual Studio, with the
  C/C++ workload (MSVC compiler, `nmake`).
- Perl for Windows, such as Strawberry Perl. The Perl from MSYS2 or Git
  for Windows does not work for OpenSSL's `VC-*` targets.
- NASM, for OpenSSL's assembly code (or configure OpenSSL with `no-asm`).
- Git for Windows.

Run all commands in the "x64 Native Tools Command Prompt for VS", which
sets up the compiler environment.

### Windows: cross-compiling on Linux (MinGW-w64)

In addition to the Linux requirements above:

- The MinGW-w64 cross-compiler for x86_64 (`x86_64-w64-mingw32-gcc`).
- Optional: Wine. CMake uses it to run its check programs at configure
  time, and ctest uses it to run the provider's tests.

Debian/Ubuntu:

```sh
sudo apt install gcc-mingw-w64-x86-64 wine wine64
```

Fedora:

```sh
sudo dnf install mingw64-gcc wine
```

## Building OpenSSL

The provider relies on changes in libcrypto/libssl that the provider API
cannot express: TLS cipher suite registration, CMS and PKCS#7 support for
provider keys, time stamps, and the GOST object identifiers. Each
supported OpenSSL version has its own patch:

| OpenSSL | Patch |
|---|---|
| 4.1.1 | `patches/openssl-4.1.1.patch` |
| 4.0.4 | `patches/openssl-4.0.4.patch` |
| 4.0.3 | `patches/openssl-4.0.3.patch` |

Patches for new OpenSSL versions are added to `patches/` as those
versions come out. What each patch changes is described in
[patches/README.md](patches/README.md) (in Russian).

Install the patched OpenSSL into its own prefix rather than in place of
the system OpenSSL: the rest of the system keeps using the system
libraries, and the patched `openssl` binary finds its own libraries
through rpath.

### Linux

```sh
V=4.1.1
PREFIX=/opt/openssl-gost

git clone --depth 1 -b openssl-$V https://github.com/openssl/openssl.git
cd openssl
patch -p1 < /path/to/gost-provider/patches/openssl-$V.patch

./Configure shared \
    --prefix=$PREFIX \
    --openssldir=$PREFIX/ssl \
    --libdir=lib64 \
    -Wl,-rpath,$PREFIX/lib64
make -j"$(nproc)"
sudo make install_sw install_ssldirs
```

`install_sw` installs the libraries, headers and the `openssl` binary;
`install_ssldirs` adds `$PREFIX/ssl` with a default `openssl.cnf`.
[`.github/build-openssl.sh`](.github/build-openssl.sh) is the script CI
uses for the same steps.

Notes:

- `--libdir` and the rpath must name the same directory. `lib64` is what
  OpenSSL picks on 64-bit Linux by default; `--libdir=lib` together with
  `-Wl,-rpath,$PREFIX/lib` works just as well.
- To install without root, use a prefix in your home directory, such as
  `PREFIX=$HOME/opt/openssl-gost`, and run `make install_sw
  install_ssldirs` without `sudo`.
- To debug the provider together with OpenSSL, add `-d` (`--debug`) to
  `./Configure` for a debug build of OpenSSL itself.

### Windows (MSVC)

```bat
set V=4.1.1
set PREFIX=C:\openssl-gost

git clone -c core.autocrlf=false --depth 1 -b openssl-%V% https://github.com/openssl/openssl.git
cd openssl
git apply C:\path\to\gost-provider\patches\openssl-%V%.patch

perl Configure VC-WIN64A --prefix=%PREFIX% --openssldir=%PREFIX%\ssl
nmake
nmake install_sw install_ssldirs
```

- Clone both OpenSSL and gost-provider with `core.autocrlf=false`. With
  CRLF line endings in the working tree the patch does not apply.
- Windows has no rpath. The OpenSSL DLLs are installed into
  `%PREFIX%\bin`; add that directory to `PATH` so that `openssl.exe`, the
  provider's tests and your programs load the patched libraries and not
  some other OpenSSL found on the system.
- Installing into `C:\Program Files` needs an administrator prompt; a
  prefix such as `C:\openssl-gost` does not.

### Windows: cross-compiling on Linux (MinGW-w64)

```sh
V=4.1.1
PREFIX=$HOME/opt/openssl-gost-mingw64

git clone --depth 1 -b openssl-$V https://github.com/openssl/openssl.git
cd openssl
patch -p1 < /path/to/gost-provider/patches/openssl-$V.patch

./Configure mingw64 shared \
    --cross-compile-prefix=x86_64-w64-mingw32- \
    --prefix=$PREFIX \
    --openssldir=$PREFIX/ssl \
    --libdir=lib
make -j"$(nproc)"
make install_sw install_ssldirs
```

- `mingw64` is OpenSSL's target for 64-bit Windows.
  `--cross-compile-prefix` is the prefix of the cross-compiler's program
  names (`x86_64-w64-mingw32-gcc`, `x86_64-w64-mingw32-windres` and so
  on).
- The result is the same as a build on Windows: the DLLs
  (`libcrypto-*.dll`, `libssl-*.dll`) and `openssl.exe` in `$PREFIX/bin`,
  the `*.dll.a` import libraries in `$PREFIX/lib`, OpenSSL's modules in
  `$PREFIX/lib/ossl-modules`. No rpath is needed.
- The OPENSSLDIR and MODULESDIR compiled into the libraries are paths on
  the Linux machine (`$PREFIX/...`) and do not exist on Windows. How to
  run such a build on Windows is described under
  [Installing](#installing).

### Checking the patch

The patch defines `OPENSSL_GOST_PATCH` in `<openssl/opensslv.h>`. The
provider's build checks it, and the provider itself refuses to load into
an OpenSSL without the patch (`openssl not patched for gost-provider`).

## Building the provider

### Linux

```sh
cd gost-provider
cmake -S . -B build -DOPENSSL_ROOT_DIR=/opt/openssl-gost
cmake --build build -j"$(nproc)"
```

`OPENSSL_ROOT_DIR` points CMake at the patched OpenSSL. Without it CMake
finds the system OpenSSL and stops with an error, because the system
OpenSSL is not patched.

The default build type is `RelWithDebInfo`. For a debug build add
`-DCMAKE_BUILD_TYPE=Debug` to the first `cmake` call, for an optimized
build without debug information `-DCMAKE_BUILD_TYPE=Release`.

By default the build also runs the test suite and fails if a test fails.
To run the tests by hand:

```sh
ctest --test-dir build --output-on-failure
```

Build results are in `build/bin`: the provider module `gost.so` and the
same code as a shared library `libgost.so`.

### Windows (MSVC)

```bat
cd gost-provider
cmake -S . -B build -DOPENSSL_ROOT_DIR=C:\openssl-gost
cmake --build build --config Release
```

- The Visual Studio generator builds several configurations from one
  build directory, so the build type is chosen with `--config` at build
  time, not with `CMAKE_BUILD_TYPE`. Without `--config` it builds
  `Debug`.
- Results are in `build\bin\<config>`, for example
  `build\bin\Release\gost.dll`, with its debug information in `gost.pdb`.
  The library form (`libgost`) is not built with MSVC.
- `%PREFIX%\bin` must be in `PATH` while the tests run (see above). The
  Perl part of the test suite is skipped on Windows. To run the tests by
  hand: `ctest --test-dir build -C Release --output-on-failure`.

### Windows: cross-compiling on Linux (MinGW-w64)

A CMake toolchain file, for example `mingw64.cmake`:

```cmake
set(CMAKE_SYSTEM_NAME Windows)
set(CMAKE_SYSTEM_PROCESSOR x86_64)
set(CMAKE_C_COMPILER x86_64-w64-mingw32-gcc)
# Optional: run the built programs through Wine
set(CMAKE_CROSSCOMPILING_EMULATOR wine)
```

```sh
PREFIX=$HOME/opt/openssl-gost-mingw64

cd gost-provider
cmake -S . -B build-mingw64 \
    -DCMAKE_TOOLCHAIN_FILE=/path/to/mingw64.cmake \
    -DOPENSSL_ROOT_DIR=$PREFIX \
    -DCMAKE_INSTALL_PREFIX=$PREFIX
cmake --build build-mingw64 -j"$(nproc)"
```

- At configure time CMake compiles and runs two check programs (whether
  unaligned memory access is allowed, and whether `_addcarry_u64` is
  available). With `CMAKE_CROSSCOMPILING_EMULATOR` they run under Wine.
  Without Wine CMake stops and lists the cache variables to set by hand
  (`RELAXED_ALIGNMENT_EXITCODE`, `ADDCARRY_U64_EXITCODE` and the related
  ones); on x86_64 the exit code of both checks is `0`.
- The provider's tests are Windows programs. With Wine, ctest runs them
  through it; for Wine to find the OpenSSL DLLs, set
  `export WINEPATH=$PREFIX/bin`. Without Wine, build with `-DTESTS=OFF`,
  otherwise the build tries to run the tests and fails. The Perl part of
  the test suite is skipped in Windows builds.
- Results are in `build-mingw64/bin`: the provider module `gost.dll` and
  the library form `libgost.dll` (unlike MSVC, MinGW builds it).
- When cross-compiling, CMake cannot ask `openssl version -m` where
  OpenSSL looks for modules, and installs the module into
  `<CMAKE_INSTALL_PREFIX>/lib/ossl-modules`. That is why the example sets
  `CMAKE_INSTALL_PREFIX` to the OpenSSL prefix; another directory can be
  given with `-DOPENSSL_MODULES_DIR`.

## Build options

Pass options to the first `cmake` call as `-D<OPTION>=<value>`.

| Option | Default | Meaning |
|---|---|---|
| `OPENSSL_ROOT_DIR` | — | Prefix of the patched OpenSSL |
| `OPENSSL_MODULES_DIR` | from `openssl version -m` | Where to install the provider module |
| `CMAKE_BUILD_TYPE` | `RelWithDebInfo` | Build type: `Debug`, `Release`, `RelWithDebInfo`, `MinSizeRel` (not used by multi-configuration generators such as Visual Studio) |
| `CMAKE_INSTALL_PREFIX` | `/usr/local` | Install prefix for `libgost.so` and the tools |
| `TESTS` | `ON` | Build the test suite |
| `RUN_TESTS` | `ON` | Run the test suite as part of the build |
| `APPS` | `OFF` | Build the `gostsum` and `gost12sum` tools |
| `GOST_LEGACY_TLS` | `ON` | Enable the legacy TLS 1.2 suite `GOST2001-GOST89-GOST89` |
| `WERROR` | `ON` | Treat compiler warnings as errors |
| `ASAN` | `OFF` | Build with AddressSanitizer (the Perl tests are skipped) |

`GOST_LEGACY_TLS` is kept for compatibility with old systems, as in
gost-engine. The suite uses GOST R 34.10-2001 keys and GOST 28147-89;
see section 11 of [FEATURES.md](FEATURES.md) for its status.

`WERROR=OFF` is useful when building with a compiler newer than the one
the code has been checked with, where a new warning should not stop the
build.

## Installing

Linux:

```sh
sudo cmake --install build
```

Windows (MSVC):

```bat
cmake --install build --config Release
```

Windows, cross-compiled on Linux (MinGW-w64):

```sh
cmake --install build-mingw64
```

| File | Destination |
|---|---|
| `gost.so` (on Windows `gost.dll`, with MSVC also `gost.pdb`), the provider module | `OPENSSL_MODULES_DIR`, by default the `MODULESDIR` of the OpenSSL found at configure time, for example `/opt/openssl-gost/lib64/ossl-modules` |
| `libgost.so` (library form; `libgost.dll` with MinGW, not built with MSVC) | `<prefix>/lib` (or `lib64`, depending on the system), where `<prefix>` is `CMAKE_INSTALL_PREFIX`; `libgost.dll` goes to `<prefix>/bin`, its import library `libgost.dll.a` to `<prefix>/lib` |
| `gostsum`, `gost12sum` and their man pages | `<prefix>/bin`, `<prefix>/share/man/man1` (only with `-DAPPS=ON`) |

Because the module is installed into OpenSSL's own `MODULESDIR`, OpenSSL
finds it by name without extra settings. If you install it elsewhere,
point OpenSSL at it with the `OPENSSL_MODULES` environment variable.

If OpenSSL is installed in your home directory, pass the same prefix as
`-DCMAKE_INSTALL_PREFIX` (for example `-DCMAKE_INSTALL_PREFIX=$HOME/opt/openssl-gost`)
so that `libgost.so` is not installed into `/usr/local`, and run
`cmake --install build` without `sudo`.

### Moving a MinGW-w64 cross build to Windows

Copy the whole `$PREFIX` directory to the Windows machine, for example to
`C:\openssl-gost`. The paths compiled into OpenSSL refer to the Linux
machine, so on Windows set them with environment variables:

```bat
set PATH=C:\openssl-gost\bin;%PATH%
set OPENSSL_MODULES=C:\openssl-gost\lib\ossl-modules
set OPENSSL_CONF=C:\openssl-gost\ssl\openssl.cnf
```

Check which DLLs the built files depend on:

```sh
x86_64-w64-mingw32-objdump -p $PREFIX/lib/ossl-modules/gost.dll | grep 'DLL Name'
```

If the list includes MinGW runtime libraries (such as
`libwinpthread-1.dll` or `libgcc_s_seh-1.dll`), copy them from the
MinGW-w64 toolchain into `C:\openssl-gost\bin`.

## Enabling the provider

There are three ways to make OpenSSL use the provider.

**On the command line**, for a single command:

```sh
openssl <command> -provider default -provider gost ...
```

Once `-provider` is given, OpenSSL loads only the providers named, so
list `default` too if the command also needs non-GOST algorithms.

**In `openssl.cnf`**, for every application that uses this OpenSSL.
The file is `$PREFIX/ssl/openssl.cnf` (see `openssl version -d`). Make
sure it has an `openssl_conf` line at the top and add the provider
sections:

```ini
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
gost = gost_sect

[default_sect]
activate = 1

[gost_sect]
activate = 1
```

The stock `openssl.cnf` already has `openssl_conf`, `[openssl_init]` and
`[provider_sect]` sections with `default` in them: add the `gost` line to
`[provider_sect]` and the `[gost_sect]` section, and make sure
`activate = 1` in `[default_sect]` is uncommented. When `[provider_sect]`
lists providers explicitly, `default` is no longer loaded implicitly.

**In a separate config file**, to enable the provider only for chosen
programs:

```sh
export OPENSSL_CONF=/path/to/gost.cnf
```

On Windows: `set OPENSSL_CONF=C:\path\to\gost.cnf`.
[`tests/provider.cnf`](tests/provider.cnf) is a minimal example of such a
file.

## Checking the installation

```sh
openssl list -providers -verbose
```

The output should list `gost` with status `active`, its version and the
OpenSSL it was built for. Then check the algorithms:

```sh
openssl list -digest-algorithms -provider gost
openssl list -cipher-algorithms -provider gost
openssl list -signature-algorithms -provider gost
```

## Usage examples

The examples assume the provider is enabled in `openssl.cnf`.

Hashing with Streebog:

```sh
openssl dgst -md_gost12_256 file.txt
openssl dgst -md_gost12_512 file.txt
```

A GOST R 34.10-2012 key and a self-signed certificate:

```sh
openssl genpkey -algorithm gost2012_256 -pkeyopt paramset:A -out key.pem
openssl req -new -x509 -key key.pem -md_gost12_256 \
    -subj "/CN=Test" -days 365 -out cert.pem
```

Signing and verifying a file:

```sh
openssl pkey -in key.pem -pubout -out pub.pem
openssl dgst -md_gost12_256 -sign key.pem -out file.sig file.txt
openssl dgst -md_gost12_256 -verify pub.pem -signature file.sig file.txt
```

A TLS 1.3 server and client with a GOST cipher suite:

```sh
openssl s_server -cert cert.pem -key key.pem -tls1_3 \
    -ciphersuites TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L
openssl s_client -connect localhost:4433 -tls1_3 \
    -ciphersuites TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L
```

All TLS 1.2 and 1.3 suites, groups and signature schemes are listed in
section 7 of [FEATURES.md](FEATURES.md).

## The gostsum and gost12sum tools

`-DAPPS=ON` builds `gostsum` (GOST R 34.11-94) and `gost12sum`
(GOST R 34.11-2012), checksum tools in the style of `sha256sum`. They are
self-contained and do not need OpenSSL, so they can also be built on
their own:

```sh
cmake -S apps -B build-apps
cmake --build build-apps
```

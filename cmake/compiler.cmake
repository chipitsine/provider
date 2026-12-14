# Compiler settings and platform checks shared by the provider build
# (top-level CMakeLists.txt) and the standalone build of the tools
# (apps/CMakeLists.txt).

include(CheckCSourceRuns)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  message(STATUS "Setting build type to 'RelWithDebInfo' as none was specified.")
  set(CMAKE_BUILD_TYPE "RelWithDebInfo" CACHE STRING "Choose the type of build." FORCE)
endif()

# Optimisation and debug flags come from CMAKE_BUILD_TYPE with CMake's
# own defaults (so Release/RelWithDebInfo get -DNDEBUG), and
# CMAKE_C_FLAGS_<CONFIG> given by the user or a distribution are kept.
#
# Warnings are errors by default, as in gost-engine: new warnings must not
# slip in during development and CI. -DWERROR=OFF is for building with a
# compiler newer than the code has been checked with (e.g. distribution
# packaging), where a new warning must not break the build.
option(WERROR "Treat compiler warnings as errors" ON)
if(CMAKE_C_COMPILER_ID MATCHES "Clang" OR CMAKE_C_COMPILER_ID MATCHES "GNU")
  add_compile_options(-Wall -Wextra)
  if(WERROR)
    add_compile_options(-Werror)
  endif()
elseif(CMAKE_C_COMPILER_ID MATCHES "MSVC")
  add_definitions(-D_CRT_SECURE_NO_WARNINGS)
  add_definitions(-D_CRT_DEPRECATED_NO_WARNINGS)
  add_definitions(-D_CRT_NONSTDC_NO_WARNINGS)
  add_compile_options(/MP /W4 /wd4100 /wd4267 /wd4206 /wd4706 /wd4244 /wd4115 /wd4996)
  if(WERROR)
    add_compile_options(/WX)
  endif()
endif()

# C99: the OpenSSL 4.x headers the provider includes use C99 constructs.
set(CMAKE_C_STANDARD 99)

# Byte order. GOST R 34.11-2012 needs L_ENDIAN on little-endian hosts
# (wrong digests otherwise). CMAKE_C_BYTE_ORDER exists since CMake 3.20
# and is empty when it does not apply (e.g. several macOS architectures
# at once); TestBigEndian, deprecated since 3.20, covers the rest.
if(CMAKE_VERSION VERSION_GREATER_EQUAL 3.20 AND CMAKE_C_BYTE_ORDER)
  set(GOST_BYTE_ORDER ${CMAKE_C_BYTE_ORDER})
else()
  include(TestBigEndian)
  test_big_endian(_gost_big_endian)
  if(_gost_big_endian)
    set(GOST_BYTE_ORDER BIG_ENDIAN)
  else()
    set(GOST_BYTE_ORDER LITTLE_ENDIAN)
  endif()
endif()
message(STATUS "${GOST_BYTE_ORDER}")
if(GOST_BYTE_ORDER STREQUAL "LITTLE_ENDIAN")
  add_definitions(-DL_ENDIAN)
endif()

check_c_source_runs("
  #ifdef _MSC_VER
  # include <intrin.h>
  #else
  # include <x86intrin.h>
  #endif
  int main(void) {
    unsigned long long x = -1, y = 1, r;
    unsigned char cf;
    cf = _addcarry_u64(1, x, y, &r);
    return !(cf == 1 && r == 1);
  }
  " ADDCARRY_U64)
if(ADDCARRY_U64)
  add_definitions(-DHAVE_ADDCARRY_U64)
endif()

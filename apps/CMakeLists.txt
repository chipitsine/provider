# Standalone GOST hash tools gostsum (GOST R 34.11-94) and gost12sum
# (GOST R 34.11-2012), the counterparts of md5sum/sha256sum.
#
# They do not use OpenSSL at all -- neither its headers nor its libraries:
# gost89.c and hashctx.c are compiled without -DOPENSSL_BUILD (only the
# part needed by GOST R 34.11-94 / plain malloc/free, see hashctx.h).
#
# Two ways to build:
#   - as part of the provider build:  cmake -DAPPS=ON <repo>
#   - on their own, without OpenSSL:  cmake -S apps -B <builddir>
cmake_minimum_required(VERSION 3.18 FATAL_ERROR)
project(gost-apps LANGUAGES C)

include(GNUInstallDirs)

get_filename_component(GOST_ROOT_DIR ${CMAKE_CURRENT_SOURCE_DIR} DIRECTORY)

# Compiler flags and platform checks. When built as part of the provider
# (add_subdirectory from the top-level CMakeLists.txt) all of this is
# inherited from there; only a standalone build sets it up itself.
# gost12sum computes wrong digests without L_ENDIAN on little-endian hosts,
# so the endianness check must not be skipped.
if (CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
  include(${GOST_ROOT_DIR}/cmake/compiler.cmake)
endif()

# Drop the include directories inherited from the top-level
# CMakeLists.txt (OpenSSL's among them): the tools must not see OpenSSL
# headers, so that any accidental dependency fails to compile here
# instead of going unnoticed.
set_property(DIRECTORY PROPERTY INCLUDE_DIRECTORIES "")

set(GOST_APPS_INCLUDE_DIRS
    ${GOST_ROOT_DIR}/include
    ${GOST_ROOT_DIR}/source/digests)

add_executable(gostsum
    gostsum.c
    ${GOST_ROOT_DIR}/source/ciphers/gost89.c
    ${GOST_ROOT_DIR}/source/digests/gosthash.c
    ${GOST_ROOT_DIR}/source/digests/hashctx.c)
target_include_directories(gostsum PRIVATE ${GOST_APPS_INCLUDE_DIRS})

add_executable(gost12sum
    gost12sum.c
    ${GOST_ROOT_DIR}/source/digests/gosthash2012.c
    ${GOST_ROOT_DIR}/source/digests/hashctx.c)
target_include_directories(gost12sum PRIVATE ${GOST_APPS_INCLUDE_DIRS})

install(TARGETS gostsum gost12sum RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES gostsum.1 gost12sum.1 DESTINATION ${CMAKE_INSTALL_MANDIR}/man1)
if (MSVC)
  install(FILES $<TARGET_PDB_FILE:gostsum> $<TARGET_PDB_FILE:gost12sum>
          DESTINATION ${CMAKE_INSTALL_BINDIR} OPTIONAL)
endif()

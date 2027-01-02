# OpenSSL headers may be included in src/crypto/backends/ only (decisions.md
# #6), so that a backend can be replaced without touching its callers. The one
# exception makes certificates for the tests, which the product never does.
#
#   cmake -DPLUNG_SOURCE_DIR=<dir> -P openssl_boundary_check.cmake
cmake_minimum_required(VERSION 3.25)

set(_files)
foreach(_dir IN ITEMS include src tests sdk)
  file(GLOB_RECURSE _found RELATIVE "${PLUNG_SOURCE_DIR}"
    "${PLUNG_SOURCE_DIR}/${_dir}/*.c" "${PLUNG_SOURCE_DIR}/${_dir}/*.h"
    "${PLUNG_SOURCE_DIR}/${_dir}/*.inc" "${PLUNG_SOURCE_DIR}/${_dir}/*.cc"
    "${PLUNG_SOURCE_DIR}/${_dir}/*.cpp" "${PLUNG_SOURCE_DIR}/${_dir}/*.hpp")
  list(APPEND _files ${_found})
endforeach()

set(_inside 0)
set(_outside)
foreach(_file IN LISTS _files)
  file(STRINGS "${PLUNG_SOURCE_DIR}/${_file}" _includes
    REGEX "^[ \t]*#[ \t]*include[ \t]*[<\"]openssl[/\\]")
  if(_includes AND _file STREQUAL "tests/harness/test_certs.c")
    continue()
  elseif(_includes AND _file MATCHES "^src/crypto/backends/")
    math(EXPR _inside "${_inside} + 1")
  elseif(_includes)
    list(APPEND _outside "${_file}")
  endif()
endforeach()

if(_outside)
  list(JOIN _outside "\n  " _outside)
  message(FATAL_ERROR
    "openssl_boundary: OpenSSL is included outside src/crypto/backends/:\n  ${_outside}")
endif()
# The backend itself must show up, or the search is broken.
if(_inside EQUAL 0)
  message(FATAL_ERROR "openssl_boundary: no OpenSSL include found at all")
endif()
list(LENGTH _files _count)
message(STATUS "openssl_boundary: ${_count} files checked, OpenSSL in ${_inside} of them")

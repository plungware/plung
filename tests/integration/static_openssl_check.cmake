# static_openssl_check.cmake — asserts that a binary using the OpenSSL backend
# has no run-time dependency on an OpenSSL shared library (decisions.md #6).
#   cmake -DPLUNG_BINARY=<exe> -DPLUNG_COMPILER=<cc> -P static_openssl_check.cmake

if(CMAKE_HOST_WIN32)
  # dumpbin sits next to cl.exe and is not on PATH outside a developer shell.
  cmake_path(GET PLUNG_COMPILER PARENT_PATH _plung_tools)
  set(_plung_command "${_plung_tools}/dumpbin.exe" /nologo /dependents "${PLUNG_BINARY}")
  set(_plung_expected "KERNEL32")
else()
  set(_plung_command ldd "${PLUNG_BINARY}")
  set(_plung_expected "libc")
endif()

execute_process(COMMAND ${_plung_command}
  OUTPUT_VARIABLE _plung_deps
  ERROR_VARIABLE _plung_deps
  RESULT_VARIABLE _plung_rc)
if(NOT _plung_rc EQUAL 0)
  message(FATAL_ERROR "static_openssl_check: dependency listing failed: ${_plung_deps}")
endif()
message(STATUS "static_openssl_check:\n${_plung_deps}")
# Guards against a listing that silently contains nothing.
if(NOT _plung_deps MATCHES "${_plung_expected}")
  message(FATAL_ERROR "static_openssl_check: no ${_plung_expected} in the listing")
endif()
if(_plung_deps MATCHES "libssl|libcrypto|ssleay|libeay")
  message(FATAL_ERROR "static_openssl_check: OpenSSL is linked dynamically")
endif()

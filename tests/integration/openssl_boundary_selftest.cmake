# Proves that openssl_boundary_check.cmake notices a violation: runs it on
# small trees made up in PLUNG_WORK_DIR.
cmake_minimum_required(VERSION 3.25)

# expect(<passes|fails> <file> <line>...): a tree with a legal backend and one
# more file with the given include line.
function(expect outcome file line)
  file(REMOVE_RECURSE "${PLUNG_WORK_DIR}")
  file(WRITE "${PLUNG_WORK_DIR}/src/crypto/backends/a.c" "#include <openssl/evp.h>\n")
  file(WRITE "${PLUNG_WORK_DIR}/${file}" "int x;\n${line}\n")
  execute_process(
    COMMAND "${CMAKE_COMMAND}" "-DPLUNG_SOURCE_DIR=${PLUNG_WORK_DIR}"
            -P "${CMAKE_CURRENT_LIST_DIR}/openssl_boundary_check.cmake"
    RESULT_VARIABLE _rc OUTPUT_QUIET ERROR_QUIET)
  if((outcome STREQUAL "passes" AND NOT _rc EQUAL 0) OR
     (outcome STREQUAL "fails" AND _rc EQUAL 0))
    message(SEND_ERROR "openssl_boundary_selftest: '${line}' in ${file}: wrong result")
  endif()
endfunction()

expect(passes src/crypto/facade.c "#include <plung/plung_crypto.h>")
expect(passes src/crypto/backends/b.h "#include <openssl/rand.h>")
expect(passes src/crypto/facade.c "/* no #include <openssl/evp.h> here */")
expect(fails src/crypto/facade.c "#include <openssl/evp.h>")
expect(fails src/crypto/backends.c "#include <openssl/evp.h>")
expect(fails include/plung/plung_crypto.h "  #  include \"openssl/types.h\"")
expect(fails tests/unit/crypto/deep/test_x.c "#include <openssl/evp.h>")
expect(fails src/keyring/table.inc "#include <openssl/evp.h>")
expect(fails sdk/c/x.cpp "#include <openssl/evp.h>")

# A tree in which nothing is found means that the search does not work.
file(REMOVE "${PLUNG_WORK_DIR}/src/crypto/backends/a.c" "${PLUNG_WORK_DIR}/sdk/c/x.cpp")
execute_process(
  COMMAND "${CMAKE_COMMAND}" "-DPLUNG_SOURCE_DIR=${PLUNG_WORK_DIR}"
          -P "${CMAKE_CURRENT_LIST_DIR}/openssl_boundary_check.cmake"
  RESULT_VARIABLE _rc OUTPUT_QUIET ERROR_QUIET)
if(_rc EQUAL 0)
  message(SEND_ERROR "openssl_boundary_selftest: an empty search must fail")
endif()
file(REMOVE_RECURSE "${PLUNG_WORK_DIR}")

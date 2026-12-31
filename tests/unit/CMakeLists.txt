# Unit tests — one executable per file, registered with CTest. Include only
# the harness wrapper (tests/harness/plung_test.h) so the framework behind it
# can be swapped without touching test bodies (roadmap risk mitigation).

function(plung_add_unit_test name)
  add_executable(${name} ${name}.c)
  plung_set_target_flags(${name})
  target_link_libraries(${name} PRIVATE plung_core)
  target_include_directories(${name} PRIVATE "${PROJECT_SOURCE_DIR}/tests/harness")
  add_test(NAME "unit.${name}" COMMAND ${name})
endfunction()

plung_add_unit_test(test_version)
plung_add_unit_test(test_alloc)

# Links whatever backend this build has, so it covers both the fail-closed
# build and the one with OpenSSL.
plung_add_unit_test(test_backends)
target_link_libraries(test_backends PRIVATE plung_crypto_openssl)
if(PLUNG_WITH_OPENSSL)
  target_compile_definitions(test_backends PRIVATE PLUNG_TEST_WITH_OPENSSL=1)
  add_test(NAME openssl_is_static
    COMMAND "${CMAKE_COMMAND}"
      "-DPLUNG_BINARY=$<TARGET_FILE:test_backends>"
      "-DPLUNG_COMPILER=${CMAKE_C_COMPILER}"
      -P "${PROJECT_SOURCE_DIR}/tests/integration/static_openssl_check.cmake")
endif()

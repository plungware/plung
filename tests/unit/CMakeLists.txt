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
plung_add_unit_test(test_utf8)
plung_add_unit_test(test_alloc)
plung_add_unit_test(test_err)
plung_add_unit_test(test_error_frame)
plung_add_unit_test(test_wire)
plung_add_unit_test(test_frame)
plung_add_unit_test(test_ring)
plung_add_unit_test(test_address)
plung_add_unit_test(test_auth)
plung_add_unit_test(test_conn)
plung_add_unit_test(test_constant_time)
plung_add_unit_test(test_control)
foreach(_plung_test IN ITEMS test_error_frame test_wire test_frame test_ring test_address test_auth
    test_conn test_constant_time)
  target_link_libraries(${_plung_test} PRIVATE plung_transport)
endforeach()
target_link_libraries(test_auth PRIVATE plung_test_support)
target_link_libraries(test_control PRIVATE plung_test_db)

if(WIN32)
  plung_add_unit_test(test_service_win)
  target_sources(test_service_win PRIVATE
    "${PROJECT_SOURCE_DIR}/src/core/service_win.c"
    "${PROJECT_SOURCE_DIR}/src/core/stop_signal.c")
  target_include_directories(test_service_win PRIVATE "${PROJECT_SOURCE_DIR}/src/core")
endif()

# Links whatever backend this build has, so it covers both the fail-closed
# build and the one with OpenSSL.
plung_add_unit_test(test_backends)
target_link_libraries(test_backends PRIVATE plung_crypto_openssl plung_keyring)
if(PLUNG_WITH_OPENSSL)
  target_compile_definitions(test_backends PRIVATE PLUNG_TEST_WITH_OPENSSL=1)
  add_test(NAME openssl_is_static
    COMMAND "${CMAKE_COMMAND}"
      "-DPLUNG_BINARY=$<TARGET_FILE:test_backends>"
      "-DPLUNG_COMPILER=${CMAKE_C_COMPILER}"
      -P "${PROJECT_SOURCE_DIR}/tests/integration/static_openssl_check.cmake")
endif()

add_subdirectory(crypto)
add_subdirectory(db)
add_subdirectory(keyring)
add_subdirectory(transform)
add_subdirectory(policy)

plung_suppress_tsan_reports()

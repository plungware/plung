# Integration tests over real connections, one executable per file.
function(plung_add_integration_test name)
  add_executable(${name} ${name}.c)
  plung_set_target_flags(${name})
  target_link_libraries(${name} PRIVATE plung_reactor plung_test_support)
  add_test(NAME "integration.${name}" COMMAND ${name})
  # Far above any normal run; only there to end a test that hangs.
  set_tests_properties("integration.${name}" PROPERTIES TIMEOUT 600)
endfunction()

plung_add_integration_test(test_io)
plung_add_integration_test(test_reactor)
plung_add_integration_test(test_echo_server)
plung_add_integration_test(test_listeners)
if(WIN32)
  plung_add_integration_test(test_local_win)
  target_link_libraries(test_local_win PRIVATE advapi32)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  plung_add_integration_test(test_local_posix)
endif()
foreach(_plung_test IN ITEMS test_engine test_auditor test_reencrypt)
  plung_add_integration_test(${_plung_test})
  target_link_libraries(${_plung_test} PRIVATE plung_test_server)
endforeach()

if(PLUNG_WITH_OPENSSL)
  plung_add_integration_test(test_tls)
  target_link_libraries(test_tls PRIVATE plung_tls_files plung_crypto_openssl)
endif()

# The same tests over every other kind of connection (docs/v1.2.0/transport.md §6).
set(_plung_transports local)
if(PLUNG_WITH_OPENSSL)
  list(APPEND _plung_transports tls)
endif()
foreach(_plung_transport IN LISTS _plung_transports)
  foreach(_plung_test IN ITEMS test_reactor test_echo_server test_engine test_auditor
      test_reencrypt)
    # A directory of its own, so that the variants can run side by side.
    set(_plung_directory "${CMAKE_CURRENT_BINARY_DIR}/${_plung_transport}")
    file(MAKE_DIRECTORY "${_plung_directory}")
    add_test(NAME "integration.${_plung_test}.${_plung_transport}"
      COMMAND ${_plung_test} ${_plung_transport} WORKING_DIRECTORY "${_plung_directory}")
    set_tests_properties("integration.${_plung_test}.${_plung_transport}" PROPERTIES TIMEOUT 600)
  endforeach()
endforeach()

plung_suppress_tsan_reports()

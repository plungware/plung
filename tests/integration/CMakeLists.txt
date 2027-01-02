# Integration tests over real loopback sockets, one executable per file.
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
foreach(_plung_test IN ITEMS test_engine test_auditor test_reencrypt)
  plung_add_integration_test(${_plung_test})
  target_link_libraries(${_plung_test} PRIVATE plung_test_server)
endforeach()

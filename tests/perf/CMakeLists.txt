# Isolation and load of the complete daemon, in the process of the test, and a
# program that measures it. README.md has its numbers.
add_library(plung_perf_util STATIC perf_util.c)
plung_set_target_flags(plung_perf_util)
target_include_directories(plung_perf_util PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(plung_perf_util PUBLIC plung_test_server)

function(plung_add_perf_test name)
  add_executable(${name} ${ARGN})
  plung_set_target_flags(${name})
  target_link_libraries(${name} PRIVATE plung_perf_util)
  add_test(NAME "perf.${name}" COMMAND ${name})
  # Far above any normal run; only there to end a test that hangs.
  set_tests_properties("perf.${name}" PROPERTIES TIMEOUT 600)
endfunction()

plung_add_perf_test(test_isolation test_isolation.c)
plung_add_perf_test(test_rotation test_rotation.c)
plung_add_perf_test(test_load test_load.c counting_alloc.c)
# The load over every other kind of connection.
set(_plung_transports local)
if(PLUNG_WITH_OPENSSL)
  list(APPEND _plung_transports tls)
endif()
foreach(_plung_transport IN LISTS _plung_transports)
  set(_plung_directory "${CMAKE_CURRENT_BINARY_DIR}/${_plung_transport}")
  file(MAKE_DIRECTORY "${_plung_directory}")
  add_test(NAME "perf.test_load.${_plung_transport}" COMMAND test_load ${_plung_transport}
    WORKING_DIRECTORY "${_plung_directory}")
  set_tests_properties("perf.test_load.${_plung_transport}" PROPERTIES TIMEOUT 600)
endforeach()

add_executable(plung_baseline baseline.c)
plung_set_target_flags(plung_baseline)
target_link_libraries(plung_baseline PRIVATE plung_perf_util)
add_test(NAME perf.baseline COMMAND plung_baseline 200)
set_tests_properties(perf.baseline PROPERTIES TIMEOUT 600)

plung_suppress_tsan_reports()

# tests — CTest is the runner (locked for v1, roadmap/phase-0-foundation.md).
# C tests live in unit/ and integration/ behind the thin
# harness wrapper tests/harness/plung_test.h, fuzz targets in fuzz/; Python
# uses pytest, here for the daemon executable and later for sdk/python.

if(NOT PLUNG_BUILD_TESTS)
  return()
endif()

# Shared by the tests that need files with permissions, sockets or threads.
find_package(Threads REQUIRED)
add_library(plung_test_support STATIC harness/test_support.c)
plung_set_target_flags(plung_test_support)
target_include_directories(plung_test_support PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/harness")
target_link_libraries(plung_test_support PUBLIC plung_transport Threads::Threads)

# Databases and a crypto backend that every build has, for the tests above the
# crypto facade.
add_library(plung_test_db STATIC harness/test_db.c harness/toy_crypto.c)
plung_set_target_flags(plung_test_db)
target_link_libraries(plung_test_db PUBLIC plung_test_support plung_transform plung_crypto_openssl)

# The complete daemon inside a test.
add_library(plung_test_server STATIC harness/test_server.c)
plung_set_target_flags(plung_test_server)
target_link_libraries(plung_test_server PUBLIC plung_test_db plung_engine plung_reactor)

# For the Python tests: a way to set a policy, and the daemon itself, in a
# build without OpenSSL with the toy backend instead of none.
add_executable(plung_test_policy harness/policy_tool.c)
plung_set_target_flags(plung_test_policy)
target_link_libraries(plung_test_policy PRIVATE plung_test_db)
if(PLUNG_WITH_OPENSSL)
  set(_plung_daemon plung)
else()
  set(_plung_daemon plung_test_daemon)
  add_executable(plung_test_daemon
    "${PROJECT_SOURCE_DIR}/src/core/daemon_main.c"
    "${PROJECT_SOURCE_DIR}/src/core/stop_signal.c"
    harness/test_backends.c
    harness/toy_crypto.c)
  plung_set_target_flags(plung_test_daemon)
  target_link_libraries(plung_test_daemon PRIVATE plung_reactor plung_engine)
endif()

add_subdirectory(unit)
add_subdirectory(integration)
add_subdirectory(fuzz)

# Layout guard: asserts the Phase 0 directory tree exists (release-clearance
# exit criterion 6 — "structure matches architecture.md").
add_test(NAME layout_check
  COMMAND "${CMAKE_COMMAND}"
    "-DPLUNG_SOURCE_DIR=${PROJECT_SOURCE_DIR}"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/integration/layout_check.cmake")

# OpenSSL stays behind the crypto facade (roadmap/phase-2 exit criterion 7).
add_test(NAME openssl_boundary
  COMMAND "${CMAKE_COMMAND}"
    "-DPLUNG_SOURCE_DIR=${PROJECT_SOURCE_DIR}"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/integration/openssl_boundary_check.cmake")
add_test(NAME openssl_boundary_selftest
  COMMAND "${CMAKE_COMMAND}"
    "-DPLUNG_WORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/openssl_boundary"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/integration/openssl_boundary_selftest.cmake")

# Python tests: a smoke test that proves pytest runs through ctest, and the
# daemon test, which starts the real executable and speaks the protocol with
# its own small client. sdk/python grows on this wiring in Phase 4.
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND)
  execute_process(
    COMMAND "${Python3_EXECUTABLE}" -c "import pytest"
    RESULT_VARIABLE _plung_pytest_rc
    OUTPUT_QUIET ERROR_QUIET)
  if(_plung_pytest_rc EQUAL 0)
    add_test(NAME python.smoke
      COMMAND "${Python3_EXECUTABLE}" -m pytest -q -p no:cacheprovider
              "${CMAKE_CURRENT_SOURCE_DIR}/python/test_smoke.py"
      WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/python")
    add_test(NAME python.daemon
      COMMAND "${CMAKE_COMMAND}" -E env
              "PLUNG_BIN=$<TARGET_FILE:plung>" "PLUNGCTL_BIN=$<TARGET_FILE:plungctl>"
              "PLUNG_DAEMON_BIN=$<TARGET_FILE:${_plung_daemon}>"
              "PLUNG_POLICY_BIN=$<TARGET_FILE:plung_test_policy>"
              "PYTHONDONTWRITEBYTECODE=1"
              "${Python3_EXECUTABLE}" -m pytest -q -p no:cacheprovider
              "${CMAKE_CURRENT_SOURCE_DIR}/python/test_daemon.py"
      WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/python")
    set_tests_properties(python.daemon PROPERTIES TIMEOUT 600)
  else()
    message(STATUS "plung: pytest not available to ${Python3_EXECUTABLE}; "
                   "Python tests not registered (pip install pytest)")
  endif()
else()
  message(STATUS "plung: Python3 not found; Python tests not registered")
endif()

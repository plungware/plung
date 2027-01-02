# tests — CTest is the runner (locked for v1, roadmap/phase-0-foundation.md).
# C tests live in unit/ and integration/ behind the thin
# harness wrapper tests/harness/plung_test.h, fuzz targets in fuzz/; Python
# uses pytest, for the daemon executable and for sdk/python.

if(NOT PLUNG_BUILD_TESTS)
  return()
endif()

# Shared by the tests that need files with permissions, sockets or threads.
find_package(Threads REQUIRED)
add_library(plung_test_support STATIC harness/test_support.c)
plung_set_target_flags(plung_test_support)
target_include_directories(plung_test_support PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/harness")
target_link_libraries(plung_test_support PUBLIC plung_transport Threads::Threads)
if(PLUNG_WITH_OPENSSL)
  # Certificates for TLS, made when a test needs them. src/crypto/backends has
  # checked already that this is the pinned OpenSSL.
  find_package(OpenSSL 3 REQUIRED)
  add_library(plung_test_pki STATIC harness/test_certs.c)
  plung_set_target_flags(plung_test_pki)
  target_include_directories(plung_test_pki PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/harness")
  target_link_libraries(plung_test_pki PRIVATE OpenSSL::Crypto)
  add_executable(plung_test_certs harness/certs_tool.c)
  plung_set_target_flags(plung_test_certs)
  target_link_libraries(plung_test_certs PRIVATE plung_test_pki)
  target_compile_definitions(plung_test_certs PRIVATE _CRT_SECURE_NO_WARNINGS) # fopen()
  target_compile_definitions(plung_test_support PRIVATE PLUNG_TEST_WITH_OPENSSL=1)
  target_link_libraries(plung_test_support PUBLIC plung_test_pki plung_crypto_openssl)
endif()

# Databases and a crypto backend that every build has, for the tests above the
# crypto facade.
add_library(plung_test_db STATIC harness/test_db.c harness/toy_crypto.c)
plung_set_target_flags(plung_test_db)
target_link_libraries(plung_test_db PUBLIC plung_test_support plung_transform plung_crypto_openssl)

# The complete daemon inside a test.
add_library(plung_test_server STATIC harness/test_server.c)
plung_set_target_flags(plung_test_server)
target_link_libraries(plung_test_server PUBLIC plung_test_db plung_engine plung_reactor)

# For the Python tests: a way to set a policy, and the daemon and plungctl, in a
# build without OpenSSL with the toy backend instead of none.
add_executable(plung_test_policy harness/policy_tool.c)
plung_set_target_flags(plung_test_policy)
target_link_libraries(plung_test_policy PRIVATE plung_test_db)
# The daemon's codec as a program, to compare the conformance vectors with it.
add_executable(plung_test_codec harness/codec_tool.c)
plung_set_target_flags(plung_test_codec)
target_link_libraries(plung_test_codec PRIVATE plung_transport)
if(PLUNG_WITH_OPENSSL)
  set(_plung_daemon plung)
  set(_plung_ctl plungctl)
else()
  set(_plung_daemon plung_test_daemon)
  add_executable(plung_test_daemon
    "${PROJECT_SOURCE_DIR}/src/core/daemon_listen.c"
    "${PROJECT_SOURCE_DIR}/src/core/daemon_main.c"
    "${PROJECT_SOURCE_DIR}/src/core/service_win.c"
    "${PROJECT_SOURCE_DIR}/src/core/stop_signal.c"
    harness/test_backends.c
    harness/toy_crypto.c)
  plung_set_target_flags(plung_test_daemon)
  target_link_libraries(plung_test_daemon PRIVATE plung_reactor plung_engine plung_tls_files)
  set(_plung_ctl plung_test_ctl)
  add_executable(plung_test_ctl
    "${PROJECT_SOURCE_DIR}/src/ctl/main.c"
    harness/test_backends.c
    harness/toy_crypto.c)
  plung_set_target_flags(plung_test_ctl)
  target_link_libraries(plung_test_ctl PRIVATE plung_ctl)
endif()

# Once at the end of every directory with tests: what tsan.supp says holds for
# them and for the programs that they start.
function(plung_suppress_tsan_reports)
  get_property(_tests DIRECTORY PROPERTY TESTS)
  if(PLUNG_TSAN AND _tests)
    set_property(TEST ${_tests} APPEND PROPERTY ENVIRONMENT
      "TSAN_OPTIONS=suppressions=${PROJECT_SOURCE_DIR}/tests/tsan.supp")
  endif()
endfunction()

add_subdirectory(unit)
add_subdirectory(integration)
add_subdirectory(fuzz)
add_subdirectory(perf)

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

# Python tests: a smoke test that proves pytest runs through ctest, the daemon
# test, which starts the real executable and speaks the protocol with its own
# small client, and the tests of sdk/python.
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND)
  add_test(NAME python.fuzz_corpus
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/make_corpus.py" --check)
  execute_process(
    COMMAND "${Python3_EXECUTABLE}" -c "import pytest"
    RESULT_VARIABLE _plung_pytest_rc
    OUTPUT_QUIET ERROR_QUIET)
  if(_plung_pytest_rc EQUAL 0)
    add_test(NAME python.smoke
      COMMAND "${Python3_EXECUTABLE}" -m pytest -q -p no:cacheprovider
              "${CMAKE_CURRENT_SOURCE_DIR}/python/test_smoke.py"
      WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/python")
    # What the compiler and the linker did to the executables, and the rules for
    # the C code.
    add_test(NAME python.hardening
      COMMAND "${CMAKE_COMMAND}" -E env
              "PLUNG_BIN=$<TARGET_FILE:plung>" "PLUNGCTL_BIN=$<TARGET_FILE:plungctl>"
              "PLUNG_BUILD_DIR=${PROJECT_BINARY_DIR}" "PLUNG_BUILD_CONFIG=$<CONFIG>"
              "PYTHONDONTWRITEBYTECODE=1"
              "${Python3_EXECUTABLE}" -m pytest -q -p no:cacheprovider
              "${CMAKE_CURRENT_SOURCE_DIR}/python/test_hardening.py"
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
    # The daemon of a sanitizer build cannot lock memory: its runtime reports
    # mlock as successful without locking (cmake/PlungCompilerFlags.cmake), so
    # the test of the keys in memory asks for less there.
    if(PLUNG_SANITIZE OR PLUNG_TSAN)
      set_tests_properties(python.daemon PROPERTIES ENVIRONMENT "PLUNG_TEST_SANITIZER=1")
    endif()
    foreach(_name ctl canary)
      add_test(NAME python.${_name}
        COMMAND "${CMAKE_COMMAND}" -E env
                "PLUNG_BIN=$<TARGET_FILE:plung>" "PLUNGCTL_BIN=$<TARGET_FILE:plungctl>"
                "PLUNG_DAEMON_BIN=$<TARGET_FILE:${_plung_daemon}>"
                "PLUNG_CTL_BIN=$<TARGET_FILE:${_plung_ctl}>"
                "PLUNG_POLICY_BIN=$<TARGET_FILE:plung_test_policy>"
                "PYTHONDONTWRITEBYTECODE=1"
                "${Python3_EXECUTABLE}" -m pytest -q -p no:cacheprovider
                "${CMAKE_CURRENT_SOURCE_DIR}/python/test_${_name}.py"
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/python")
      # Half a minute, but under valgrind it can take 20 minutes.
      set_tests_properties(python.${_name} PROPERTIES TIMEOUT 3600)
    endforeach()
    # The SDK: the conformance vectors, what needs no daemon, and the rest. The
    # frameworks are optional unless PLUNG_REQUIRE_ALL is in the environment.
    if(Python3_VERSION VERSION_GREATER_EQUAL 3.11)
      set(_plung_sdk_tests "${CMAKE_CURRENT_SOURCE_DIR}/python/sdk")
      # The suites that need a daemon run once per transport (python/transports.py).
      set(_plung_transports local)
      set(_plung_certs_env "")
      if(PLUNG_WITH_OPENSSL)
        list(APPEND _plung_transports tls)
        set(_plung_certs_env "PLUNG_CERTS_BIN=$<TARGET_FILE:plung_test_certs>")
      endif()
      function(plung_add_sdk_test name)
        cmake_parse_arguments(PARSE_ARGV 1 _arg "" "TRANSPORT" "")
        set(ARGN ${_arg_UNPARSED_ARGUMENTS})
        list(TRANSFORM ARGN PREPEND "${_plung_sdk_tests}/test_")
        list(TRANSFORM ARGN APPEND ".py")
        add_test(NAME ${name}
          COMMAND "${CMAKE_COMMAND}" -E env
                  "PLUNG_BIN=$<TARGET_FILE:plung>"
                  "PLUNG_DAEMON_BIN=$<TARGET_FILE:${_plung_daemon}>"
                  "PLUNG_POLICY_BIN=$<TARGET_FILE:plung_test_policy>"
                  "PLUNG_CODEC_BIN=$<TARGET_FILE:plung_test_codec>"
                  "PLUNG_SDK_DIST=${PLUNG_SDK_PYTHON_DIST}"
                  "PLUNG_TEST_TRANSPORT=$<IF:$<BOOL:${_arg_TRANSPORT}>,${_arg_TRANSPORT},tcp>"
                  ${_plung_certs_env}
                  "PYTHONDONTWRITEBYTECODE=1"
                  "${Python3_EXECUTABLE}" -m pytest -q -p no:cacheprovider ${ARGN}
          WORKING_DIRECTORY "${_plung_sdk_tests}")
        set_tests_properties(${name} PROPERTIES TIMEOUT 900)
      endfunction()
      plung_add_sdk_test(python.conformance conformance)
      # The golden suite compares real ciphertexts. Its result is a file that CI
      # compares between the systems.
      if(PLUNG_WITH_OPENSSL)
        plung_add_sdk_test(python.golden golden)
        set_tests_properties(python.golden PROPERTIES ENVIRONMENT
          "PLUNG_GOLDEN_RESULTS=${CMAKE_CURRENT_BINARY_DIR}/golden-results.json")
        # Looks for keys in the memory of the daemon and in all that comes out.
        plung_add_sdk_test(python.keys keys)
        set(_plung_keys_env "PLUNG_CTL_BIN=$<TARGET_FILE:plungctl>")
        if(PLUNG_SANITIZE OR PLUNG_TSAN)
          # plung has all symbols resolved at the start. The libraries of a
          # sanitizer look them up at the first call, and the loader then saves
          # the registers to the stack, with what is left of a key in them.
          list(APPEND _plung_keys_env "PLUNG_TEST_SANITIZER=1" "LD_BIND_NOW=1")
        endif()
        set_tests_properties(python.keys PROPERTIES ENVIRONMENT "${_plung_keys_env}")
        foreach(_transport IN LISTS _plung_transports)
          plung_add_sdk_test(python.golden.${_transport} golden TRANSPORT ${_transport})
          plung_add_sdk_test(python.keys.${_transport} keys TRANSPORT ${_transport})
          set_tests_properties(python.keys.${_transport} PROPERTIES
            ENVIRONMENT "${_plung_keys_env}")
        endforeach()
      endif()
      plung_add_sdk_test(python.sdk connection package sql token types wire)
      set(_plung_daemon_suites statements demo sqlalchemy fastapi django)
      plung_add_sdk_test(python.sdk_daemon ${_plung_daemon_suites})
      plung_add_sdk_test(python.transports transports)
      set_tests_properties(python.transports PROPERTIES
        ENVIRONMENT "PLUNG_CTL_BIN=$<TARGET_FILE:${_plung_ctl}>")
      foreach(_transport IN LISTS _plung_transports)
        plung_add_sdk_test(python.sdk_daemon.${_transport} ${_plung_daemon_suites}
          TRANSPORT ${_transport})
      endforeach()
    else()
      message(STATUS "plung: the Python SDK needs Python 3.11; its tests are not registered")
    endif()
  else()
    message(STATUS "plung: pytest not available to ${Python3_EXECUTABLE}; "
                   "Python tests not registered (pip install pytest)")
  endif()
else()
  message(STATUS "plung: Python3 not found; Python tests not registered")
endif()

plung_suppress_tsan_reports()

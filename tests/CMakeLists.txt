# tests — CTest is the runner (locked for v1, roadmap/phase-0-foundation.md).
# C tests live in unit/ (and integration/ from Phase 1) behind the thin
# harness wrapper tests/harness/plung_test.h; Python uses pytest for
# sdk/python (Phase 4) with a smoke test here from Phase 0.

if(NOT PLUNG_BUILD_TESTS)
  return()
endif()

add_subdirectory(unit)

# Layout guard: asserts the Phase 0 directory tree exists (release-clearance
# exit criterion 6 — "structure matches architecture.md").
add_test(NAME layout_check
  COMMAND "${CMAKE_COMMAND}"
    "-DPLUNG_SOURCE_DIR=${PROJECT_SOURCE_DIR}"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/integration/layout_check.cmake")

# Python smoke test — proves pytest runs through ctest; sdk/python grows on
# this wiring in Phase 4.
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND)
  execute_process(
    COMMAND "${Python3_EXECUTABLE}" -c "import pytest"
    RESULT_VARIABLE _plung_pytest_rc
    OUTPUT_QUIET ERROR_QUIET)
  if(_plung_pytest_rc EQUAL 0)
    add_test(NAME python.smoke
      COMMAND "${Python3_EXECUTABLE}" -m pytest -q -p no:cacheprovider
              "${CMAKE_CURRENT_SOURCE_DIR}/python"
      WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/python")
  else()
    message(STATUS "plung: pytest not available to ${Python3_EXECUTABLE}; "
                   "python.smoke test not registered (pip install pytest)")
  endif()
else()
  message(STATUS "plung: Python3 not found; python.smoke test not registered")
endif()

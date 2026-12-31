# layout_check.cmake — asserts the Phase 0 directory tree exists.
#
# Release-clearance / roadmap exit criterion: "all directories listed exist
# with their expected paths". Run as a CTest test:
#   cmake -DPLUNG_SOURCE_DIR=<repo> -P tests/integration/layout_check.cmake

if(NOT DEFINED PLUNG_SOURCE_DIR)
  message(FATAL_ERROR "layout_check: PLUNG_SOURCE_DIR is not set")
endif()

set(_plung_required_dirs
  # module layout (docs/v1/architecture.md §2 / roadmap phase-0)
  src/core
  src/transform
  src/policy
  src/crypto
  src/crypto/backends
  src/keyring
  src/db
  src/db/sqlite
  src/transport
  src/ctl
  include/plung
  sdk/python
  tests/unit
  tests/integration
  tests/fuzz
  tests/conformance
  tests/perf
  tests/harness
  docs/v1
  docs/v1/roadmap
  .github/workflows
  third_party/sqlite
)

set(_plung_missing "")
foreach(_plung_dir IN LISTS _plung_required_dirs)
  if(NOT IS_DIRECTORY "${PLUNG_SOURCE_DIR}/${_plung_dir}")
    list(APPEND _plung_missing "${_plung_dir}")
  endif()
endforeach()

if(_plung_missing)
  string(REPLACE ";" ", " _plung_missing_str "${_plung_missing}")
  message(FATAL_ERROR "layout_check: missing directories: ${_plung_missing_str}")
endif()

list(LENGTH _plung_required_dirs _plung_count)
message(STATUS "layout_check: OK — ${_plung_count} required directories present")

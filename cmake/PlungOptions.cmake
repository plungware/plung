# PlungOptions.cmake — build options and configuration validation.
# Options follow roadmap/phase-0-foundation.md; validation enforces the
# dependency rules from docs/v1/decisions.md (#6: pinned static OpenSSL via
# vcpkg only, no system fallback).

option(PLUNG_BUILD_TESTS "Build the CTest test suite" ON)
option(PLUNG_BUILD_CTL "Build the plungctl control CLI (Phase 5)" ON)
option(PLUNG_BUILD_SDK_PYTHON "Build the wheel and the source archive of the Python SDK" OFF)
option(PLUNG_WITH_OPENSSL "Link OpenSSL 3.x (Phase 2+); requires static vcpkg" OFF)
option(PLUNG_TSAN "Build with ThreadSanitizer (GCC/Clang only)" OFF)
option(PLUNG_BUILD_FUZZERS "Build the fuzz targets with libFuzzer (Clang or MSVC)" OFF)
set(PLUNG_SANITIZE "" CACHE STRING
  "Comma-separated -fsanitize list, e.g. 'address,undefined'; MSVC has only 'address'")
set_property(CACHE PLUNG_SANITIZE PROPERTY STRINGS "" "address,undefined" "undefined")

# ---------------------------------------------------------------------------
# Sanitizer validation
# ---------------------------------------------------------------------------
if(PLUNG_SANITIZE AND PLUNG_TSAN)
  message(FATAL_ERROR
    "PLUNG_SANITIZE ('${PLUNG_SANITIZE}') and PLUNG_TSAN=ON are mutually "
    "exclusive — use one sanitizer build at a time.")
endif()
if(MSVC AND (PLUNG_TSAN OR (PLUNG_SANITIZE AND NOT PLUNG_SANITIZE STREQUAL "address")))
  message(FATAL_ERROR
    "MSVC has AddressSanitizer only (PLUNG_SANITIZE=address, see the "
    "'fuzz-windows' preset). UBSan and TSan run on the Linux presets and CI "
    "jobs (docs/v1/security.md §8.3).")
endif()
if(PLUNG_SANITIZE AND NOT PLUNG_SANITIZE MATCHES "^[a-z0-9,+-]+$")
  message(FATAL_ERROR
    "PLUNG_SANITIZE must be a comma-separated list of lowercase sanitizer "
    "names (got '${PLUNG_SANITIZE}').")
endif()

if(PLUNG_BUILD_FUZZERS AND NOT CMAKE_C_COMPILER_ID MATCHES "^(Clang|MSVC)$")
  message(FATAL_ERROR
    "PLUNG_BUILD_FUZZERS=ON needs libFuzzer (Clang or MSVC); got "
    "'${CMAKE_C_COMPILER_ID}'. Use the 'fuzz' or 'fuzz-windows' preset.")
endif()

# ---------------------------------------------------------------------------
# vcpkg integration (decisions.md #6: pinned OpenSSL 3.x, static only)
# ---------------------------------------------------------------------------
if(CMAKE_TOOLCHAIN_FILE MATCHES "vcpkg")
  set(PLUNG_VCPKG ON)
else()
  set(PLUNG_VCPKG OFF)
endif()

if(PLUNG_VCPKG AND WIN32 AND NOT VCPKG_TARGET_TRIPLET MATCHES "static")
  message(FATAL_ERROR
    "plung requires a static vcpkg triplet on Windows so the CRT linkage "
    "matches this project's static-CRT setting; got "
    "'${VCPKG_TARGET_TRIPLET}'. Configure with "
    "-DVCPKG_TARGET_TRIPLET=x64-windows-static (see docs/development.md).")
endif()

if(PLUNG_WITH_OPENSSL AND NOT PLUNG_VCPKG)
  message(FATAL_ERROR
    "PLUNG_WITH_OPENSSL=ON requires the vcpkg toolchain "
    "(CMAKE_TOOLCHAIN_FILE=<vcpkg>/scripts/buildsystems/vcpkg.cmake). A "
    "system-OpenSSL fallback is forbidden: OpenSSL 3.x must be pinned and "
    "statically linked (docs/v1/decisions.md #6).")
endif()

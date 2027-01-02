# plung — top-level build (Phase 0 foundation).
# Standards: C11, warnings-as-errors + hardening on all project targets
# (docs/v1/decisions.md #14, docs/v1/security.md §8.2).
cmake_minimum_required(VERSION 3.25)

# Static CRT on Windows — must be set before project() and must match the
# vcpkg x64-windows-static triplet (PlungOptions.cmake enforces the triplet).
# CMAKE_HOST_WIN32 is used because WIN32 is only defined once the platform
# module loads at project().
if(CMAKE_HOST_WIN32)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

project(plung
  VERSION 1.2.0
  DESCRIPTION "Open-source field-level-encryption security middleware"
  LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
# gnu11 dialect: later phases need POSIX (poll) / WinSock APIs behind the
# platform shims; the code itself stays portable C11.
set(CMAKE_C_EXTENSIONS ON)
# For clang-tidy and tooling (ignored by generators that don't support it).
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(PlungOptions)
include(PlungCompilerFlags)

# Referenced here so multi-config generators (Visual Studio) don't warn about
# the preset-supplied CMAKE_BUILD_TYPE; on those generators the configuration
# is selected with `cmake --build --config <cfg>` instead.
if(CMAKE_CONFIGURATION_TYPES AND CMAKE_BUILD_TYPE)
  message(STATUS "plung: multi-config generator — CMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE} "
                 "is informational; build with --config ${CMAKE_BUILD_TYPE}")
endif()

# Module directories each define their own target skeleton; phases add
# subdirectories here as they land.
add_subdirectory(src)
if(PLUNG_BUILD_SDK_PYTHON)
  add_subdirectory(sdk/python)
endif()

if(PLUNG_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()

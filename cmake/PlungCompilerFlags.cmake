# PlungCompilerFlags.cmake — per-target warning, hardening, and sanitizer
# flags (docs/v1/decisions.md #14, docs/v1/security.md §8.2), plus the stub
# target helper used by every module directory from Phase 0 onward.
#
# Flags are applied per target (not directory-wide) so vendored third-party
# code such as third_party/sqlite/ can opt out of -Werror deliberately.

# plung_set_target_flags(<target>)
#   Apply the C11 standard, project warnings-as-errors, compile/link
#   hardening, and any configured sanitizer flags to <target>.
function(plung_set_target_flags target)
  set_target_properties(${target} PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS ON)

  if(MSVC)
    target_compile_options(${target} PRIVATE
      /W4            # high warning level
      /WX            # warnings are errors
      /sdl           # additional security checks (MSVC safe-C enforcement)
      /GS            # stack buffer overrun protection (stated explicitly per #14)
      /guard:cf      # Control Flow Guard — compile side
      /experimental:c11atomics # <stdatomic.h> in C11 mode is behind this switch
      /Brepro        # no time of the build in the files (docs/reproducible-builds.md)
    )
    target_link_options(${target} PRIVATE
      /guard:cf      # Control Flow Guard — link side
      /Brepro
    )
  else()
    target_compile_options(${target} PRIVATE
      -Wall
      -Wextra
      -Werror
      -Wformat-security            # no unchecked format strings (#14)
      -Wvla                        # no arrays of variable length (#14)
      -fstack-protector-strong
      -fstack-clash-protection
      # Every library here ends up in an executable. Stated, because only some
      # distributions make this the default of their compiler.
      -fPIE
    )
    target_link_options(${target} PRIVATE -pie)
    # _FORTIFY_SOURCE only in optimized builds (it needs optimization to do
    # anything), and -U first so a distro hardening default can't turn into a
    # redefinition warning under -Werror.
    target_compile_options(${target} PRIVATE
      "$<$<OR:$<CONFIG:Release>,$<CONFIG:RelWithDebInfo>,$<CONFIG:MinSizeRel>>:-U_FORTIFY_SOURCE>"
      "$<$<OR:$<CONFIG:Release>,$<CONFIG:RelWithDebInfo>,$<CONFIG:MinSizeRel>>:-D_FORTIFY_SOURCE=2>"
    )
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
      target_link_options(${target} PRIVATE
        "LINKER:-z,relro"
        "LINKER:-z,now"
      )
    endif()
  endif()

  # Sanitizer builds (PLUNG_SANITIZE / PLUNG_TSAN) — validated in
  # PlungOptions.cmake: mutually exclusive, and MSVC has only ASan.
  if(MSVC AND PLUNG_SANITIZE)
    target_compile_options(${target} PRIVATE /fsanitize=address /Zi)
    target_link_options(${target} PRIVATE /INCREMENTAL:NO /DEBUG)
  elseif(PLUNG_TSAN)
    target_compile_options(${target} PRIVATE
      -fsanitize=thread -fno-omit-frame-pointer -g)
    target_link_options(${target} PRIVATE -fsanitize=thread)
  elseif(PLUNG_SANITIZE)
    target_compile_options(${target} PRIVATE
      "-fsanitize=${PLUNG_SANITIZE}" -fno-omit-frame-pointer -g
      # UBSan only prints by default; make every finding fail the test.
      -fno-sanitize-recover=all)
    target_link_options(${target} PRIVATE "-fsanitize=${PLUNG_SANITIZE}")
  endif()

  # The runtime of a sanitizer reports mlock as successful without locking the
  # pages (Linux, gcc and clang, ASan and TSan), so a test that reads /proc to
  # confirm the lock has to know that a runtime is on: PLUNG_SANITIZED skips
  # those assertions and keeps the rest. tests/CMakeLists.txt passes the same
  # fact to the Python tests as PLUNG_TEST_SANITIZER.
  if(PLUNG_SANITIZE OR PLUNG_TSAN)
    target_compile_definitions(${target} PRIVATE PLUNG_SANITIZED=1)
  endif()

  # Coverage instrumentation for the libFuzzer targets in tests/fuzz.
  if(PLUNG_BUILD_FUZZERS AND MSVC)
    target_compile_options(${target} PRIVATE
      /fsanitize-coverage=edge /fsanitize-coverage=inline-8bit-counters
      /fsanitize-coverage=trace-cmp /fsanitize-coverage=trace-div)
  elseif(PLUNG_BUILD_FUZZERS)
    target_compile_options(${target} PRIVATE -fsanitize=fuzzer-no-link)
  endif()
endfunction()

# plung_add_stub_library(<target>)
#   Create a placeholder static library so every module directory has a
#   buildable target skeleton in Phase 0 (roadmap/phase-0-foundation.md),
#   replaced by real sources when the owning phase lands. The placeholder
#   source is generated into the build tree on purpose: it stays out of the
#   clang-format / clang-tidy source sweeps and out of the audit surface.
function(plung_add_stub_library target)
  set(_stub_src "${CMAKE_CURRENT_BINARY_DIR}/${target}_placeholder.c")
  if(NOT EXISTS "${_stub_src}")
    file(WRITE "${_stub_src}"
      "/* Generated placeholder — see cmake/PlungCompilerFlags.cmake.\n"
      " * This target is a Phase 0 skeleton; the owning phase replaces it\n"
      " * with real sources. */\n"
      "void ${target}_placeholder(void);\n"
      "void ${target}_placeholder(void) { }\n")
  endif()
  add_library(${target} STATIC "${_stub_src}")
  plung_set_target_flags(${target})
  target_include_directories(${target} PUBLIC "${PROJECT_SOURCE_DIR}/include")
endfunction()

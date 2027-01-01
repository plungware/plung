# src/db/sqlite — the vendored SQLite amalgamation (third_party/sqlite/).
#
# Vendoring (not vcpkg, not a system package) keeps the daemon a single
# binary with exactly one copy of SQLite in the tree (decisions.md #5) and
# keeps SQLite out of the NOTICE obligations' build path (public domain).
#
# Vendored code is deliberately built WITHOUT the project warning/hardening
# flags: -Werror applies to code we audit to the safe-C standard, not to a
# third-party amalgamation.

set(_plung_sqlite_dir "${PROJECT_SOURCE_DIR}/third_party/sqlite")

if(EXISTS "${_plung_sqlite_dir}/sqlite3.c" AND EXISTS "${_plung_sqlite_dir}/sqlite3.h")
  add_library(plung_sqlite STATIC "${_plung_sqlite_dir}/sqlite3.c")
  target_include_directories(plung_sqlite PUBLIC "${_plung_sqlite_dir}")
  # No runtime extension loading and no shared cache (attack surface), and a
  # double-quoted name is never a string. plung needs two optional features:
  # the origin of result columns, to check column maps, and the pre-update
  # hook, to check every row written to a protected table.
  target_compile_definitions(plung_sqlite PUBLIC
    SQLITE_THREADSAFE=1
    SQLITE_TEMP_STORE=3
    SQLITE_OMIT_LOAD_EXTENSION=1
    SQLITE_OMIT_SHARED_CACHE=1
    SQLITE_DQS=0
    SQLITE_ENABLE_COLUMN_METADATA=1
    SQLITE_ENABLE_PREUPDATE_HOOK=1
  )
  if(NOT WIN32)
    target_link_libraries(plung_sqlite PUBLIC m)
  endif()
  if(NOT MSVC)
    # The executables that it is linked into are position independent.
    target_compile_options(plung_sqlite PRIVATE -fPIE)
  endif()
  if(PLUNG_TSAN OR PLUNG_SANITIZE)
    # Optimized, because SQLite marks the few functions that read shared memory
    # without a lock on purpose (no_sanitize_thread), but not the memcpy() calls
    # in them; only the optimizer turns those into plain instructions.
    target_compile_options(plung_sqlite PRIVATE -fno-omit-frame-pointer -g -O2)
  endif()
else()
  message(FATAL_ERROR
    "The SQLite amalgamation is missing from '${_plung_sqlite_dir}'. Fetch it "
    "exactly as described in third_party/sqlite/README.md (verify the "
    "SHA3-256 listed there) — vendoring is required for the single-binary "
    "story (decisions.md #5).")
endif()

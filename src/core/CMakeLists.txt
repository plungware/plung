# src/core — reactor, worker pool, config, error model, logging (Phase 1);
# Phase 0 ships the version symbol, the checked-allocation helpers, and the
# stub daemon entry point (docs/v1/architecture.md §2).
add_library(plung_core STATIC
  version.c
  alloc.c
)
plung_set_target_flags(plung_core)
target_include_directories(plung_core PUBLIC "${PROJECT_SOURCE_DIR}/include")

# `plung` server binary — placeholder entry point; the real main() lands with
# the Phase 1 reactor and accept loop.
add_executable(plung daemon_main.c)
plung_set_target_flags(plung)
target_link_libraries(plung PRIVATE plung_core)

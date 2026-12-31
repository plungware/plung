# src/core — reactor, worker pool, config, error model, logging
# (docs/v1/architecture.md §2).
#
# plung_core holds the leaf pieces every module links: version, checked
# allocation, error-code table. The reactor drives src/transport and so has to
# be its own target above it.
add_library(plung_core STATIC
  version.c
  alloc.c
  err.c
)
plung_set_target_flags(plung_core)
target_include_directories(plung_core PUBLIC "${PROJECT_SOURCE_DIR}/include")

add_library(plung_reactor STATIC reactor.c)
plung_set_target_flags(plung_reactor)
target_link_libraries(plung_reactor PUBLIC plung_transport)

# `plung` server binary — still the placeholder entry point; the real main()
# replaces it once the reactor has its tests (Phase 1).
add_executable(plung daemon_main.c)
plung_set_target_flags(plung)
target_link_libraries(plung PRIVATE plung_core)

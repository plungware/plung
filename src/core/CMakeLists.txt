# src/core — reactor, worker pool, config, error model, logging
# (docs/v1/architecture.md §2).
#
# plung_core holds the leaf pieces every module links: version, checked
# allocation, error-code table, UTF-8 check, threads. The reactor drives
# src/transport and so has to be its own target above it.
set(THREADS_PREFER_PTHREAD_FLAG ON)
find_package(Threads REQUIRED)

add_library(plung_core STATIC
  version.c
  alloc.c
  err.c
  utf8.c
  thread.c
)
plung_set_target_flags(plung_core)
target_include_directories(plung_core PUBLIC "${PROJECT_SOURCE_DIR}/include")
target_link_libraries(plung_core PUBLIC Threads::Threads)

add_library(plung_reactor STATIC reactor.c)
plung_set_target_flags(plung_reactor)
target_link_libraries(plung_reactor PUBLIC plung_transport)

add_library(plung_engine STATIC
  auditor.c
  engine.c
  engine_run.c
  reencrypt.c
  session.c
)
plung_set_target_flags(plung_engine)
target_link_libraries(plung_engine PUBLIC plung_transport plung_transform)

# `plung` server binary.
add_executable(plung daemon_listen.c daemon_main.c service_win.c stop_signal.c)
plung_set_target_flags(plung)
target_link_libraries(plung PRIVATE plung_reactor plung_engine plung_tls_files plung_crypto_openssl)

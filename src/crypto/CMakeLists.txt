# src/crypto - facade vtable over the backends (docs/v1/architecture.md §2).
# OpenSSL usage stays confined to backends/ (docs/v1/decisions.md #6).
add_library(plung_crypto STATIC
  facade.c
  ciphertext.c
  serialize.c
  mem.c
  secret_mem.c
)
plung_set_target_flags(plung_crypto)
target_include_directories(plung_crypto PUBLIC "${PROJECT_SOURCE_DIR}/include")
# alloc helpers (checked sizes) live in the Phase 0 core target.
target_link_libraries(plung_crypto PUBLIC plung_core)

add_subdirectory(backends)

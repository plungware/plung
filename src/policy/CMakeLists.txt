# src/policy — the signed policy with its keyring, its storage and upgrades,
# and the snapshots statements read it from.
add_library(plung_policy STATIC
  policy.c
  policy_store.c
  registry.c
  store.c
)
plung_set_target_flags(plung_policy)
target_include_directories(plung_policy PUBLIC "${PROJECT_SOURCE_DIR}/include")
target_link_libraries(plung_policy PUBLIC plung_db plung_keyring)

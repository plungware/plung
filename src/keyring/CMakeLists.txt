# src/keyring - master-key source, HKDF keyring, DEK cache, RCU snapshot
# swap (Phase 2). Rotation inventory (--check/--retire) arrives Phase 5.
add_library(plung_keyring STATIC
  key_source_file.c
  keyring.c
)
if(WIN32)
  target_sources(plung_keyring PRIVATE key_file_win.c)
else()
  target_sources(plung_keyring PRIVATE key_file_posix.c)
endif()
plung_set_target_flags(plung_keyring)
target_include_directories(plung_keyring PUBLIC "${PROJECT_SOURCE_DIR}/include")
# HKDF/AES-GCM go through the facade; a registered backend supplies them.
target_link_libraries(plung_keyring PUBLIC plung_crypto)

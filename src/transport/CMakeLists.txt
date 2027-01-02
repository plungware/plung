# src/transport — socket shim, frame codec, token auth, connection state
# (docs/v1/architecture.md §2). The reactor that drives it is in src/core.
if(WIN32)
  set(_plung_local local_win.c)
else()
  set(_plung_local local_posix.c)
endif()
add_library(plung_transport STATIC
  ${_plung_local}
  plung_address.c
  plung_auth.c
  plung_conn.c
  plung_control.c
  plung_error_frame.c
  plung_frame.c
  plung_io.c
  plung_ring.c
  plung_stream.c
  plung_wire.c
  stream_tls.c
)
plung_set_target_flags(plung_transport)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  # POLLRDHUP and struct ucred are only declared then.
  set_source_files_properties(plung_io.c local_posix.c PROPERTIES COMPILE_DEFINITIONS _GNU_SOURCE)
endif()
target_include_directories(plung_transport PUBLIC "${PROJECT_SOURCE_DIR}/include")
# plung_keyring supplies the strict secret-file loader, plung_crypto the value
# decoder and explicit zeroization.
target_link_libraries(plung_transport PUBLIC plung_crypto PRIVATE plung_keyring)
# Needs a crypto backend: programs name this library before the one of the backend.
add_library(plung_tls_files STATIC tls_files.c)
plung_set_target_flags(plung_tls_files)
target_include_directories(plung_tls_files PUBLIC "${PROJECT_SOURCE_DIR}/include")
target_link_libraries(plung_tls_files PUBLIC plung_keyring)
if(WIN32)
  target_link_libraries(plung_transport PUBLIC ws2_32 advapi32)
endif()

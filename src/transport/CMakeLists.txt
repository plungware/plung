# src/transport — socket shim, frame codec, token auth, connection state
# (docs/v1/architecture.md §2). The reactor that drives it is in src/core.
add_library(plung_transport STATIC
  plung_auth.c
  plung_conn.c
  plung_control.c
  plung_error_frame.c
  plung_frame.c
  plung_io.c
  plung_ring.c
  plung_wire.c
)
plung_set_target_flags(plung_transport)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
  # poll.h only declares POLLRDHUP then.
  set_source_files_properties(plung_io.c PROPERTIES COMPILE_DEFINITIONS _GNU_SOURCE)
endif()
target_include_directories(plung_transport PUBLIC "${PROJECT_SOURCE_DIR}/include")
# plung_keyring supplies the strict secret-file loader, plung_crypto the value
# decoder and explicit zeroization.
target_link_libraries(plung_transport PUBLIC plung_crypto PRIVATE plung_keyring)
if(WIN32)
  target_link_libraries(plung_transport PUBLIC ws2_32)
endif()

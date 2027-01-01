# src/db — SQLite embed, WAL, plung's own tables, upgrades
# (docs/v1/decisions.md #5). The vendored amalgamation target lives in
# sqlite/. The writer thread and its queue are part of src/core/engine.c.
add_subdirectory(sqlite)

add_library(plung_db STATIC
  audit_log.c
  db.c
  schema.c
)
if(WIN32)
  target_sources(plung_db PRIVATE db_file_win.c)
else()
  target_sources(plung_db PRIVATE db_file_posix.c)
endif()
plung_set_target_flags(plung_db)
target_include_directories(plung_db PUBLIC "${PROJECT_SOURCE_DIR}/include")
# The audit log is a hash chain.
target_link_libraries(plung_db PUBLIC plung_core plung_crypto plung_sqlite)

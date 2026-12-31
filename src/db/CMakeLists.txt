# src/db — SQLite embed, WAL, single-writer queue, schema migration
# (Phase 3; docs/v1/decisions.md #5). The vendored amalgamation target
# lives in sqlite/.
add_subdirectory(sqlite)

plung_add_stub_library(plung_db)
if(TARGET plung_sqlite)
  target_link_libraries(plung_db PUBLIC plung_sqlite)
endif()

# src/transform — reads SQL statements, decides what may run, encrypts
# parameters and decrypts results (docs/v1/architecture.md §2).
add_library(plung_transform STATIC
  analyse.c
  change.c
  dbconn.c
  guard.c
  request.c
  sql_lexer.c
  sql_parser.c
  values.c
)
plung_set_target_flags(plung_transform)
target_include_directories(plung_transform PUBLIC "${PROJECT_SOURCE_DIR}/include")
target_link_libraries(plung_transform PUBLIC plung_policy)

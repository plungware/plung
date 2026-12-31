# Statements: parser, analysis, values and policy changes.
plung_add_unit_test(test_sql)
target_link_libraries(test_sql PRIVATE plung_transform plung_test_support)
plung_add_unit_test(test_statement)
target_link_libraries(test_statement PRIVATE plung_test_db)
plung_add_unit_test(test_change)
target_link_libraries(test_change PRIVATE plung_test_db)

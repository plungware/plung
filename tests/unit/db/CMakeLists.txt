# Connections and database files.
plung_add_unit_test(test_database)
target_link_libraries(test_database PRIVATE plung_test_db)

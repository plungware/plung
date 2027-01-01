# Connections and database files.
plung_add_unit_test(test_database)
target_link_libraries(test_database PRIVATE plung_test_db)

# The hash chain of the audit log.
plung_add_unit_test(test_audit_log)
target_link_libraries(test_audit_log PRIVATE plung_test_db)

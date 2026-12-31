# The signed policy, its snapshots, and the life cycle of the database.
plung_add_unit_test(test_registry)
plung_add_unit_test(test_policy)
plung_add_unit_test(test_store)
foreach(_plung_test IN ITEMS test_registry test_policy test_store)
  target_link_libraries(${_plung_test} PRIVATE plung_test_db)
endforeach()

# Crypto tests. The first four need no backend and run in every build; the
# others need the real one.
foreach(_plung_test IN ITEMS test_header test_facade test_serialize test_mem)
  plung_add_unit_test(${_plung_test})
  target_link_libraries(${_plung_test} PRIVATE plung_crypto)
endforeach()
target_link_libraries(test_mem PRIVATE plung_test_support)

if(PLUNG_WITH_OPENSSL)
  foreach(_plung_test IN ITEMS test_kat test_seal_open test_det)
    plung_add_unit_test(${_plung_test})
    target_link_libraries(${_plung_test} PRIVATE plung_crypto_openssl)
  endforeach()
  target_link_libraries(test_det PRIVATE plung_test_support)
endif()

# The committed vectors must be what the independent implementation computes.
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND)
  add_test(NAME python.golden_vectors
    COMMAND "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/make_golden_vectors.py" --check)
endif()

# Keyring and key file tests; only test_keyring needs a real crypto backend.
plung_add_unit_test(test_key_file)
# For the Windows descriptor check, which is not public.
target_include_directories(test_key_file PRIVATE "${PROJECT_SOURCE_DIR}/src/keyring")
plung_add_unit_test(test_snapshot)
if(PLUNG_WITH_OPENSSL)
  plung_add_unit_test(test_keyring)
  target_link_libraries(test_keyring PRIVATE plung_crypto_openssl)
endif()
foreach(_plung_test IN ITEMS test_key_file test_snapshot test_keyring)
  if(TARGET ${_plung_test})
    target_link_libraries(${_plung_test} PRIVATE plung_keyring plung_test_support)
  endif()
endforeach()

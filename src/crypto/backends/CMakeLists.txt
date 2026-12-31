# src/crypto/backends - OpenSSL EVP backends (AES-256-GCM, ChaCha20-
# Poly1305, DET-GCM-256) behind the facade vtable (Phase 2).
# OpenSSL must come from static vcpkg only - PlungOptions.cmake rejects
# PLUNG_WITH_OPENSSL=ON outside the vcpkg toolchain (decisions.md #6).
if(PLUNG_WITH_OPENSSL)
  find_package(OpenSSL 3 REQUIRED)
  add_library(plung_crypto_openssl STATIC
    openssl_backend.c
    det_gcm_backend.c
  )
  plung_set_target_flags(plung_crypto_openssl)
  target_include_directories(plung_crypto_openssl
    PUBLIC "${PROJECT_SOURCE_DIR}/include"
    # Private so no consumer ever sees src/crypto/backends/ headers.
    PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
  # PRIVATE: OpenSSL::Crypto's include dirs stay inside this target (the
  # facade boundary has no OpenSSL types); the static archive still pulls
  # libcrypto onto consumer link lines via $<LINK_ONLY:>.
  target_link_libraries(plung_crypto_openssl
    PUBLIC plung_crypto
    PRIVATE OpenSSL::Crypto)
  message(STATUS "plung: OpenSSL backend ENABLED - OpenSSL ${OPENSSL_VERSION} (static vcpkg)")
else()
  # Fail-closed placeholder: register_default_backends() reports
  # PLUNG_ERR_UNSUPPORTED so a no-OpenSSL build refuses to do crypto.
  add_library(plung_crypto_openssl STATIC no_backend.c)
  plung_set_target_flags(plung_crypto_openssl)
  target_include_directories(plung_crypto_openssl PUBLIC "${PROJECT_SOURCE_DIR}/include")
  target_link_libraries(plung_crypto_openssl PUBLIC plung_crypto)
  message(STATUS "plung: OpenSSL backend OFF (PLUNG_WITH_OPENSSL=OFF) - crypto fails closed")
endif()

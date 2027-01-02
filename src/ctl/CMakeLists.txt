# src/ctl — `plungctl`: policy, rotate, audit, inspect, doctor
# (docs/v1/roadmap/phase-5-audit-and-ctl.md).
if(PLUNG_BUILD_CTL)
  add_library(plung_ctl STATIC
    audit_cmd.c
    ctl.c
    doctor_cmd.c
    inventory.c
    options.c
    policy_cmd.c
    probe.c
    reencrypt_cmd.c
  )
  plung_set_target_flags(plung_ctl)
  target_link_libraries(plung_ctl PUBLIC plung_transform plung_transport plung_keyring
    plung_tls_files)

  add_executable(plungctl main.c)
  plung_set_target_flags(plungctl)
  target_link_libraries(plungctl PRIVATE plung_ctl plung_tls_files plung_crypto_openssl)
endif()

# src/ctl — `plungctl` command implementations: rotate / audit / inspect /
# doctor (Phase 5). Until then the program only reports its version.
if(PLUNG_BUILD_CTL)
  add_executable(plungctl main.c)
  plung_set_target_flags(plungctl)
  target_link_libraries(plungctl PRIVATE plung_core)
endif()

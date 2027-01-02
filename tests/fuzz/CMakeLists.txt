# Fuzz targets. The presets `fuzz` and `fuzz-windows` build them with libFuzzer;
# all other builds compile the same target with a plain main() and replay the
# committed corpus. README.md says how to run them.

# plung_add_fuzz_target(<name> CORPUS <dir> LIBS <targets...>)
function(plung_add_fuzz_target name)
  cmake_parse_arguments(PARSE_ARGV 1 arg "" "CORPUS" "LIBS")
  file(GLOB _corpus CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/corpus/${arg_CORPUS}/*")
  if(NOT _corpus)
    message(FATAL_ERROR "plung: fuzz target ${name} has no corpus")
  endif()
  add_executable(${name} ${name}.c)
  plung_set_target_flags(${name})
  target_link_libraries(${name} PRIVATE ${arg_LIBS})
  if(PLUNG_BUILD_FUZZERS AND MSVC)
    target_compile_options(${name} PRIVATE /fsanitize=fuzzer)
    # The runtime of the sanitizer is a DLL of the compiler.
    cmake_path(GET CMAKE_C_COMPILER PARENT_PATH _bin)
    add_custom_command(TARGET ${name} POST_BUILD
      COMMAND "${CMAKE_COMMAND}" -E copy_if_different
        "${_bin}/clang_rt.asan_dynamic-x86_64.dll" "$<TARGET_FILE_DIR:${name}>"
      VERBATIM)
  elseif(PLUNG_BUILD_FUZZERS)
    target_link_options(${name} PRIVATE -fsanitize=fuzzer)
  else()
    target_sources(${name} PRIVATE fuzz_replay_main.c)
  endif()
  # Both variants take corpus files as arguments.
  add_test(NAME "fuzz.${name}.replay" COMMAND ${name} ${_corpus})
  set_tests_properties("fuzz.${name}.replay" PROPERTIES TIMEOUT 600)
endfunction()

plung_add_fuzz_target(fuzz_frame_parser CORPUS frame_parser LIBS plung_transport)
plung_add_fuzz_target(fuzz_sql_parser CORPUS sql_parser LIBS plung_test_db)
plung_add_fuzz_target(fuzz_policy_loader CORPUS policy_loader LIBS plung_test_db)
plung_add_fuzz_target(fuzz_audit_log CORPUS audit_log LIBS plung_test_db)
add_custom_target(plung_fuzzers)
add_dependencies(plung_fuzzers
  fuzz_frame_parser fuzz_sql_parser fuzz_policy_loader fuzz_audit_log)
if(PLUNG_WITH_OPENSSL)
  plung_add_fuzz_target(fuzz_tls CORPUS tls LIBS plung_test_pki plung_crypto_openssl)
  # Half of the inputs cost a complete handshake.
  target_compile_definitions(fuzz_tls PRIVATE RANDOM_INPUTS=500)
  add_dependencies(plung_fuzzers fuzz_tls)
endif()

plung_suppress_tsan_reports()

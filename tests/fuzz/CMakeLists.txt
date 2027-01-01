# Fuzz targets. The `fuzz` preset builds them with libFuzzer; all other builds
# compile the same target with a plain main() and replay the committed corpus.
#
#   cmake --preset fuzz && cmake --build --preset fuzz
#   mkdir -p build/fuzz/work
#   build/fuzz/tests/fuzz/fuzz_frame_parser -max_total_time=60 \
#     -dict=tests/fuzz/frame_parser.dict build/fuzz/work \
#     tests/fuzz/corpus/frame_parser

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
  if(PLUNG_BUILD_FUZZERS)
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

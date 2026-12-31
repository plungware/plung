# Unit tests — one executable per file, registered with CTest. Include only
# the harness wrapper (tests/harness/plung_test.h) so the framework behind it
# can be swapped without touching test bodies (roadmap risk mitigation).

function(plung_add_unit_test name)
  add_executable(${name} ${name}.c)
  plung_set_target_flags(${name})
  target_link_libraries(${name} PRIVATE plung_core)
  target_include_directories(${name} PRIVATE "${PROJECT_SOURCE_DIR}/tests/harness")
  add_test(NAME "unit.${name}" COMMAND ${name})
endfunction()

plung_add_unit_test(test_version)
plung_add_unit_test(test_alloc)

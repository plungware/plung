# The Python package as wheel and source archive, for PLUNG_BUILD_SDK_PYTHON.
# It contains Python files only, so the same wheel fits every platform. Nothing
# is downloaded: the two tools come from requirements/build.txt.
find_package(Python3 3.11 REQUIRED COMPONENTS Interpreter)
execute_process(
  COMMAND "${Python3_EXECUTABLE}" -c "import build, flit_core"
  RESULT_VARIABLE _plung_build_rc
  OUTPUT_QUIET ERROR_QUIET)
if(NOT _plung_build_rc EQUAL 0)
  message(FATAL_ERROR
    "PLUNG_BUILD_SDK_PYTHON=ON needs the packages in "
    "sdk/python/requirements/build.txt, installed for ${Python3_EXECUTABLE}.")
endif()

file(GLOB_RECURSE _plung_sdk_files CONFIGURE_DEPENDS
  "${CMAKE_CURRENT_SOURCE_DIR}/src/*.py" "${CMAKE_CURRENT_SOURCE_DIR}/src/*.typed")
set(PLUNG_SDK_PYTHON_DIST "${CMAKE_CURRENT_BINARY_DIR}/dist")
set(_plung_sdk_stamp "${CMAKE_CURRENT_BINARY_DIR}/dist.stamp")
add_custom_command(
  OUTPUT "${_plung_sdk_stamp}"
  COMMAND "${CMAKE_COMMAND}" -E rm -rf "${PLUNG_SDK_PYTHON_DIST}"
  COMMAND "${CMAKE_COMMAND}" -E env PYTHONDONTWRITEBYTECODE=1
          "${Python3_EXECUTABLE}" -m build --no-isolation
          --outdir "${PLUNG_SDK_PYTHON_DIST}" "${CMAKE_CURRENT_SOURCE_DIR}"
  COMMAND "${CMAKE_COMMAND}" -E touch "${_plung_sdk_stamp}"
  DEPENDS ${_plung_sdk_files} pyproject.toml README.md LICENSE
  COMMENT "Building the Python SDK"
  VERBATIM)
add_custom_target(plung_sdk_python ALL DEPENDS "${_plung_sdk_stamp}")
set(PLUNG_SDK_PYTHON_DIST "${PLUNG_SDK_PYTHON_DIST}" PARENT_SCOPE)

if(NOT DEFINED SOURCE_DIR OR NOT DEFINED BINARY_DIR OR NOT DEFINED LINKAGE_MODULE)
    message(FATAL_ERROR "SOURCE_DIR, BINARY_DIR, and LINKAGE_MODULE are required")
endif()
file(REMOVE_RECURSE "${BINARY_DIR}")
execute_process(COMMAND "${CMAKE_COMMAND}" -S "${SOURCE_DIR}" -B "${BINARY_DIR}"
    "-DLINKAGE_MODULE=${LINKAGE_MODULE}"
    RESULT_VARIABLE _configure_result OUTPUT_VARIABLE _configure_stdout ERROR_VARIABLE _configure_stderr)
if(NOT _configure_result EQUAL 0)
    message(FATAL_ERROR "Deep2 linkage fixture configure failed (${_configure_result})\n${_configure_stdout}\n${_configure_stderr}")
endif()
execute_process(COMMAND "${CMAKE_COMMAND}" --build "${BINARY_DIR}" --config Release
    RESULT_VARIABLE _build_result OUTPUT_VARIABLE _build_stdout ERROR_VARIABLE _build_stderr)
if(NOT _build_result EQUAL 0)
    message(FATAL_ERROR "Deep2 linkage fixture build failed (${_build_result})\n${_build_stdout}\n${_build_stderr}")
endif()

# Exact duplicate spelling and a lexical ./ alias must both be rejected.
foreach(_duplicate_mode IN ITEMS "exact" "alias")
    set(_negative_binary_dir "${BINARY_DIR}_duplicate_owner_${_duplicate_mode}")
    file(REMOVE_RECURSE "${_negative_binary_dir}")
    if(_duplicate_mode STREQUAL "exact")
        set(_duplicate_option -DDEEP2_FIXTURE_DUPLICATE_OWNER=ON)
    else()
        set(_duplicate_option -DDEEP2_FIXTURE_DUPLICATE_OWNER_ALIAS=ON)
    endif()
    execute_process(COMMAND "${CMAKE_COMMAND}" -S "${SOURCE_DIR}" -B "${_negative_binary_dir}"
        "-DLINKAGE_MODULE=${LINKAGE_MODULE}" "${_duplicate_option}"
        RESULT_VARIABLE _negative_result OUTPUT_VARIABLE _negative_stdout ERROR_VARIABLE _negative_stderr)
    if(_negative_result EQUAL 0)
        message(FATAL_ERROR "Deep2 linkage negative fixture unexpectedly configured with ${_duplicate_mode} duplicate owner")
    endif()
    set(_negative_output "${_negative_stdout}\n${_negative_stderr}")
    if(NOT _negative_output MATCHES "appears 2 times")
        message(FATAL_ERROR "Deep2 linkage ${_duplicate_mode} duplicate fixture failed for the wrong reason\n${_negative_output}")
    endif()
endforeach()

execute_process(COMMAND "${CMAKE_CTEST_COMMAND}" --test-dir "${BINARY_DIR}" -C Release --output-on-failure
    RESULT_VARIABLE _ctest_result OUTPUT_VARIABLE _ctest_stdout ERROR_VARIABLE _ctest_stderr)
if(NOT _ctest_result EQUAL 0)
    message(FATAL_ERROR "Deep2 linkage fixture runtime tests failed (${_ctest_result})\n${_ctest_stdout}\n${_ctest_stderr}")
endif()
message(STATUS "Deep2 linkage fixture PASS: configure, build, 4 executable tests, exact/aliased duplicate-owner rejection")

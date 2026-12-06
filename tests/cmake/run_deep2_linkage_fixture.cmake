if(NOT DEFINED SOURCE_DIR OR NOT DEFINED BINARY_DIR OR
   NOT DEFINED LINKAGE_MODULE)
    message(FATAL_ERROR "SOURCE_DIR, BINARY_DIR, and LINKAGE_MODULE are required")
endif()

file(REMOVE_RECURSE "${BINARY_DIR}")
execute_process(
    COMMAND "${CMAKE_COMMAND}"
        -S "${SOURCE_DIR}"
        -B "${BINARY_DIR}"
        "-DLINKAGE_MODULE=${LINKAGE_MODULE}"
    RESULT_VARIABLE _configure_result
    OUTPUT_VARIABLE _configure_stdout
    ERROR_VARIABLE _configure_stderr)
if(NOT _configure_result EQUAL 0)
    message(FATAL_ERROR
        "Deep2 linkage fixture configure failed (${_configure_result})\n"
        "${_configure_stdout}\n${_configure_stderr}")
endif()

execute_process(
    COMMAND "${CMAKE_COMMAND}" --build "${BINARY_DIR}" --config Release
    RESULT_VARIABLE _build_result
    OUTPUT_VARIABLE _build_stdout
    ERROR_VARIABLE _build_stderr)
if(NOT _build_result EQUAL 0)
    message(FATAL_ERROR
        "Deep2 linkage fixture build failed (${_build_result})\n"
        "${_build_stdout}\n${_build_stderr}")
endif()

message(STATUS "Deep2 linkage fixture PASS: auto-added and pre-existing owner targets linked")

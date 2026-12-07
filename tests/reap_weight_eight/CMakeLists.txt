cmake_minimum_required(VERSION 3.20)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    project(RawrXDWeightEight LANGUAGES CXX)
    enable_testing()
endif()

if(NOT WIN32 OR NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "W+EIGHT MASM regression requires Windows x64 MSVC")
endif()

enable_language(ASM_MASM)
get_filename_component(_weight_root "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
add_library(rawr_weight_eight STATIC
    "${_weight_root}/src/asm/reap_weight_eight_batch5.asm"
    "${_weight_root}/src/asm/reap_weight_eight_batch6.asm"
    "${_weight_root}/src/asm/reap_weight_eight_batch7.asm")
set_target_properties(rawr_weight_eight PROPERTIES LINKER_LANGUAGE CXX)

add_executable(reap_weight_eight_regression
    "${_weight_root}/tests/reap_weight_eight_regression.cpp")
target_compile_features(reap_weight_eight_regression PRIVATE cxx_std_17)
target_compile_options(reap_weight_eight_regression PRIVATE /fp:strict)
target_link_libraries(reap_weight_eight_regression PRIVATE rawr_weight_eight)
add_test(NAME reap_weight_eight_regression COMMAND reap_weight_eight_regression)
set_tests_properties(reap_weight_eight_regression PROPERTIES LABELS "REAP;W+EIGHT" TIMEOUT 30)

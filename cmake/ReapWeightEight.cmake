# REAP W+EIGHT Batch 01: Eight-element packed-weight computation
# Add to CMakeLists.txt

set(REAP_WEIGHT_EIGHT_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/src/asm/reap_weight_eight.asm
)

add_library(reap_weight_eight STATIC ${REAP_WEIGHT_EIGHT_SOURCES})
target_include_directories(reap_weight_eight PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_features(reap_weight_eight PRIVATE cxx_std_20)

if(MSVC)
    target_compile_options(reap_weight_eight PRIVATE /W4 /EHsc)
else()
    target_compile_options(reap_weight_eight PRIVATE -Wall -Wextra)
endif()

if(RAWRXD_BUILD_TESTS)
    add_executable(test_reap_weight_eight ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_reap_weight_eight.cpp)
    target_link_libraries(test_reap_weight_eight PRIVATE reap_weight_eight)
    add_test(NAME test_reap_weight_eight COMMAND test_reap_weight_eight)
endif()
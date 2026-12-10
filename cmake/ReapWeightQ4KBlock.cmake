# REAP W+EIGHT Batch 03: Q4_K Block Computation
# Add to CMakeLists.txt

# Q4_K block computation sources
set(REAP_WEIGHT_Q4K_BLOCK_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/src/asm/reap_weight_eight_batch3.asm
)

# Test source
set(REAP_WEIGHT_Q4K_BLOCK_TEST_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_reap_weight_q4k_block.cpp
)

# Add object library for Q4_K block
add_library(reap_weight_q4k_block STATIC ${REAP_WEIGHT_Q4K_BLOCK_SOURCES})
target_include_directories(reap_weight_q4k_block PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_features(reap_weight_q4k_block PRIVATE cxx_std_20)

if(MSVC)
    target_compile_options(reap_weight_q4k_block PRIVATE /W4 /EHsc)
else()
    target_compile_options(reap_weight_q4k_block PRIVATE -Wall -Wextra)
endif()

# Link with existing reap_weight_eight and reap_weight_scale_min
target_link_libraries(reap_weight_q4k_block PRIVATE reap_weight_eight reap_weight_scale_min)

# Test executable
if(RAWRXD_BUILD_TESTS)
    add_executable(test_reap_weight_q4k_block ${REAP_WEIGHT_Q4K_BLOCK_TEST_SOURCES})
    target_link_libraries(test_reap_weight_q4k_block PRIVATE reap_weight_q4k_block)
    add_test(NAME test_reap_weight_q4k_block COMMAND test_reap_weight_q4k_block)
endif()
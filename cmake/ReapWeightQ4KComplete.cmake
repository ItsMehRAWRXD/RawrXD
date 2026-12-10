# REAP W+EIGHT Batch 08: Complete Q4_K reconstruction
# Add to CMakeLists.txt

set(REAP_WEIGHT_Q4K_COMPLETE_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/src/asm/reap_weight_eight_batch8.asm
)

add_library(reap_weight_q4k_complete STATIC ${REAP_WEIGHT_Q4K_COMPLETE_SOURCES})
target_include_directories(reap_weight_q4k_complete PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_features(reap_weight_q4k_complete PRIVATE cxx_std_20)

if(MSVC)
    target_compile_options(reap_weight_q4k_complete PRIVATE /W4 /EHsc)
else()
    target_compile_options(reap_weight_q4k_complete PRIVATE -Wall -Wextra)
endif()

# Link with all previous W+EIGHT components
target_link_libraries(reap_weight_q4k_complete PRIVATE 
    reap_weight_q4k_block 
    reap_weight_eight 
    reap_weight_scale_min 
    reap_weight_fp16
)

if(RAWRXD_BUILD_TESTS)
    add_executable(test_reap_weight_q4k_complete ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_reap_weight_q4k_complete.cpp)
    target_link_libraries(test_reap_weight_q4k_complete PRIVATE reap_weight_q4k_complete)
    add_test(NAME test_reap_weight_q4k_complete COMMAND test_reap_weight_q4k_complete)
endif()
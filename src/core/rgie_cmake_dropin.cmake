# ==============================================================================
# File: src/core/rgie_cmake_dropin.cmake
# Drop-in CMake module registering ResidencyManager + all 10 x64 MASM64 kernels
# Usage in root CMakeLists.txt: include(src/core/rgie_cmake_dropin.cmake)
# ==============================================================================

enable_language(ASM_MASM)

set(RGIE_ASM_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/rgie/rgie_gpu_dual_cert.asm"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/rgie/rgie_universal_deep2_host.asm"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/rgie/rgie_beacon_bridge.asm"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/rgie/rgie_model_quant.asm"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/rgie/rgie_vulkan_streamer.asm"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/rgie/rgie_layer_slice_slicer.asm"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/rgie/rgie_monitor_driven_scheduler.asm"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/rgie/rgie_hid_zero_storage_seed.asm"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/rgie/rgie_instruction_synth.asm"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/rgie/rgie_abi_trampoline.asm"
)

set(RGIE_CPP_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/src/core/ResidencyManager.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/core/ResidencyManager.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/core/rgie_engine.hpp"
)

add_library(rgie_engine STATIC
    ${RGIE_CPP_SOURCES}
    ${RGIE_ASM_SOURCES}
)

target_include_directories(rgie_engine PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/core"
)

target_compile_features(rgie_engine PUBLIC cxx_std_20)
target_compile_definitions(rgie_engine PUBLIC WIN32_LEAN_AND_MEAN NOMINMAX UNICODE _UNICODE)
target_link_libraries(rgie_engine PUBLIC kernel32)

add_executable(rgie_full_stack_cert
    "${CMAKE_CURRENT_SOURCE_DIR}/tests/rgie_full_stack_cert.cpp"
)
target_link_libraries(rgie_full_stack_cert PRIVATE rgie_engine kernel32)

enable_testing()
add_test(NAME RGIEFullStackCert COMMAND rgie_full_stack_cert)
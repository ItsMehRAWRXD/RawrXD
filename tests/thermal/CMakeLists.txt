# Sovereign Thermal test project (B285).
#
# Standalone project consumed by scripts/thermal-ci.ps1
# (cmake -S tests/thermal). Sources are the recovered Sovereign Thermal
# implementation (src/thermal) and its historical tests; see
# docs/IMPLEMENTATION_LEDGER.md, B285.
#
# Registered and executed everywhere:
#   thermal_system_unit  - predictive throttling, load balancer and the
#                          256-byte shared-memory control block (14 cases).
# Built on Windows, registered but DISABLED with an explicit reason (they need
# a running NVMe telemetry service, physical NVMe drives or a GPU, which hosted
# CI runners do not provide). They are not silently dropped: ctest lists them
# as "Not Run (Disabled)".
cmake_minimum_required(VERSION 3.16)
project(RawrXDSovereignThermalTests LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

get_filename_component(RAWRXD_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(THERMAL_SRC "${RAWRXD_ROOT}/src/thermal")
foreach(_hdr predictive_throttling.hpp dynamic_load_balancer.hpp)
    if(NOT EXISTS "${THERMAL_SRC}/${_hdr}")
        message(FATAL_ERROR "THERMAL_NOT_CERTIFIED: missing ${THERMAL_SRC}/${_hdr}")
    endif()
endforeach()

if(WIN32)
    # src/thermal headers use std::min/std::max after <Windows.h>.
    add_compile_definitions(NOMINMAX)
endif()

enable_testing()

add_executable(thermal_system_unit test_thermal_system.cpp)
target_include_directories(thermal_system_unit PRIVATE "${THERMAL_SRC}")
if(MSVC)
    target_compile_options(thermal_system_unit PRIVATE /W3 /utf-8 /EHsc)
else()
    target_compile_options(thermal_system_unit PRIVATE -Wall)
    find_library(RT_LIBRARY rt)
    if(RT_LIBRARY)
        target_link_libraries(thermal_system_unit PRIVATE ${RT_LIBRARY})
    endif()
endif()
add_test(NAME thermal_system_unit COMMAND thermal_system_unit)
set_tests_properties(thermal_system_unit PROPERTIES TIMEOUT 60)

if(WIN32)
    set(_hw_reason "requires the SovereignNVMeOracle service / physical NVMe IOCTL access")
    foreach(_t test_thermal_tools nvme_thermal_reader nvme_thermal_sidecar_clean nvme_thermal_sidecar_cpp)
        add_executable(${_t} ${_t}.cpp)
        if(MSVC)
            target_compile_options(${_t} PRIVATE /W3 /utf-8 /EHsc)
        endif()
        add_test(NAME ${_t} COMMAND ${_t})
        set_tests_properties(${_t} PROPERTIES DISABLED TRUE LABELS "thermal-hardware")
        message(STATUS "thermal: ${_t} built; test DISABLED (${_hw_reason})")
    endforeach()

    find_package(Vulkan QUIET)
    if(Vulkan_FOUND)
        add_executable(harness_sovereign_thermal harness_sovereign_thermal.cpp)
        target_link_libraries(harness_sovereign_thermal PRIVATE Vulkan::Vulkan)
        if(MSVC)
            target_compile_options(harness_sovereign_thermal PRIVATE /W3 /utf-8 /EHsc)
        endif()
        add_test(NAME harness_sovereign_thermal COMMAND harness_sovereign_thermal)
        set_tests_properties(harness_sovereign_thermal PROPERTIES DISABLED TRUE LABELS "thermal-gpu")
        message(STATUS "thermal: harness_sovereign_thermal built; test DISABLED (requires a Vulkan GPU)")
    else()
        message(STATUS "thermal: harness_sovereign_thermal NOT BUILT (Vulkan SDK not found)")
    endif()
else()
    message(STATUS "thermal: Windows-only hardware tests NOT BUILT on ${CMAKE_SYSTEM_NAME} "
                   "(test_thermal_tools, nvme_thermal_*, harness_sovereign_thermal use windows.h)")
endif()

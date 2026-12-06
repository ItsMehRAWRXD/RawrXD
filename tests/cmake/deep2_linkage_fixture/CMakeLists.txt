cmake_minimum_required(VERSION 3.20)
project(deep2_linkage_fixture LANGUAGES CXX)

if(NOT DEFINED LINKAGE_MODULE OR NOT EXISTS "${LINKAGE_MODULE}")
    message(FATAL_ERROR "LINKAGE_MODULE must name Deep2DirectVulkanLinkage.cmake")
endif()

include("${LINKAGE_MODULE}")

# The first target deliberately omits the owner TU; the shared helper must add it.
add_executable(deep2_linkage_missing_owner
    main.cpp
    src/deep2/vulkan_compute.cpp)

# The second target already owns the TU; the helper must not add it twice.
add_executable(deep2_linkage_existing_owner
    main.cpp
    src/deep2/vulkan_compute.cpp
    src/deep2/MoEPlaceLiveCounters.cpp)

rawrxd_close_deep2_direct_vulkan_linkage("${CMAKE_CURRENT_SOURCE_DIR}")

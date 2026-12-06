cmake_minimum_required(VERSION 3.20)
project(deep2_linkage_fixture LANGUAGES CXX)

enable_testing()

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

# A target with no direct Deep2 Vulkan source must remain untouched.
add_executable(deep2_linkage_unrelated plain.cpp)

# Negative fixture: the production helper must reject duplicate owner entries.
if(DEEP2_FIXTURE_DUPLICATE_OWNER)
    add_executable(deep2_linkage_duplicate_owner
        main.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/MoEPlaceLiveCounters.cpp
        src/deep2/MoEPlaceLiveCounters.cpp)
endif()

add_test(NAME direct_target_missing_owner COMMAND deep2_linkage_missing_owner)
add_test(NAME direct_target_existing_owner COMMAND deep2_linkage_existing_owner)
add_test(NAME unrelated_target_unchanged COMMAND deep2_linkage_unrelated)

add_subdirectory(nested)

rawrxd_close_deep2_direct_vulkan_linkage("${CMAKE_CURRENT_SOURCE_DIR}")
# Calling the closure twice# Calling the closure twice must be idempotent: no duplicate source is appended.
rawrxd_close_deep2_direct_vulkan_linkage("${CMAKE_CURRENT_SOURCE_DIR}")

function(assert_counter_source_once target_name)
    get_target_property(_sources ${target_name} SOURCES)
    set(_count 0)
    foreach(_source IN LISTS _sources)
        if(NOT _source MATCHES "^\\$<")
            get_filename_component(_absolute "${_source}" ABSOLUTE
                BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
            if(_absolute STREQUAL
               "${CMAKE_CURRENT_SOURCE_DIR}/src/deep2/MoEPlaceLiveCounters.cpp")
                math(EXPR _count "${_count} + 1")
            endif()
        endif()
    endforeach()
    if(NOT _count EQUAL 1)
        message(FATAL_ERROR
            "${target_name}: expected exactly one MoEPlaceLiveCounters.cpp, found ${_count}")
    endif()
endfunction()

assert_counter_source_once(deep2_linkage_missing_owner)
assert_counter_source_once(deep2_linkage_existing_owner)
get_target_property(_plain_sources deep2_linkage_unrelated SOURCES)
foreach(_source IN LISTS _plain_sources)
    if(_source MATCHES "MoEPlaceLiveCounters\\.cpp$")
        message(FATAL_ERROR "Unrelated target was modified by Deep2 linkage closure")
    endif()
endforeach()

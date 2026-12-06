cmake_minimum_required(VERSION 3.20)

if(NOT DEFINED RAWRXD_SOURCE_DIR)
    message(FATAL_ERROR "RAWRXD_SOURCE_DIR is required")
endif()

set(_root_cmake "${RAWRXD_SOURCE_DIR}/CMakeLists.txt")
set(_linkage_module "${RAWRXD_SOURCE_DIR}/cmake/Deep2DirectVulkanLinkage.cmake")
if(NOT EXISTS "${_root_cmake}" OR NOT EXISTS "${_linkage_module}")
    message(FATAL_ERROR "Root CMakeLists.txt or Deep2 linkage module is missing")
endif()

file(READ "${_root_cmake}" _cmake_text)
string(FIND "${_cmake_text}"
    [=[include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/Deep2DirectVulkanLinkage.cmake")]=]
    _include_pos)
string(FIND "${_cmake_text}"
    [=[rawrxd_close_deep2_direct_vulkan_linkage("${CMAKE_CURRENT_SOURCE_DIR}")]=]
    _call_pos)
if(_include_pos LESS 0 OR _call_pos LESS 0)
    message(FATAL_ERROR "Root CMakeLists.txt does not include and invoke the linkage helper")
endif()

# Locate the final direct-source declaration. The helper must execute after
# all root-directory target declarations, not midway through target creation.
set(_search_offset 0)
set(_needle "src/deep2/vulkan_compute.cpp")
set(_last_source_pos -1)
string(LENGTH "${_needle}" _needle_length)
while(1)
    string(SUBSTRING "${_cmake_text}" ${_search_offset} -1 _remaining)
    string(FIND "${_remaining}" "${_needle}" _relative_pos)
    if(_relative_pos LESS 0)
        break()
    endif()
    math(EXPR _last_source_pos "${_search_offset} + ${_relative_pos}")
    math(EXPR _search_offset "${_last_source_pos} + ${_needle_length}")
endwhile()

if(_last_source_pos LESS 0)
    message(FATAL_ERROR "No direct Deep2 Vulkan source declaration was found")
endif()
if(NOT _call_pos GREATER _last_source_pos)
    message(FATAL_ERROR
        "Deep2 linkage helper call must occur after the final direct Vulkan target declaration")
endif()
if(NOT _include_pos LESS _call_pos)
    message(FATAL_ERROR "Linkage helper must be included before it is invoked")
endif()

file(READ "${_linkage_module}" _helper_text)
if(NOT _helper_text MATCHES "MoEPlaceLiveCounters\\.cpp")
    message(FATAL_ERROR "Linkage helper does not reference the owner translation unit")
endif()
message(STATUS "Deep2 linkage registration audit PASS")

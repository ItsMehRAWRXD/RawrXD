# Exercise the helper in a nested directory, where BUILDSYSTEM_TARGETS
# must be evaluated in the nested directory scope and relative target sources
# must be resolved from this directory rather than the repository root.
include("${LINKAGE_MODULE}")
get_filename_component(_fixture_root "${CMAKE_CURRENT_SOURCE_DIR}/.." ABSOLUTE)
add_executable(deep2_linkage_nested
    "../main.cpp"
    "../src/deep2/./vulkan_compute.cpp")
rawrxd_close_deep2_direct_vulkan_linkage("${_fixture_root}" "${CMAKE_CURRENT_SOURCE_DIR}")

get_target_property(_nested_sources deep2_linkage_nested SOURCES)
set(_nested_counter_count 0)
foreach(_source IN LISTS _nested_sources)
    if(NOT _source MATCHES "^\\$<")
        get_filename_component(_absolute "${_source}" ABSOLUTE BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
        if(_absolute STREQUAL "${_fixture_root}/src/deep2/MoEPlaceLiveCounters.cpp")
            math(EXPR _nested_counter_count "${_nested_counter_count} + 1")
        endif()
    endif()
endforeach()
if(NOT _nested_counter_count EQUAL 1)
    message(FATAL_ERROR "Nested relative-source target expected one owner TU, found ${_nested_counter_count}")
endif()

# Re-running the closure must remain idempotent for the nested directory too.
rawrxd_close_deep2_direct_vulkan_linkage("${_fixture_root}" "${CMAKE_CURRENT_SOURCE_DIR}")
get_target_property(_nested_sources_after_repeat deep2_linkage_nested SOURCES)
set(_nested_counter_count_after_repeat 0)
foreach(_source IN LISTS _nested_sources_after_repeat)
    if(NOT _source MATCHES "^\\$<")
        get_filename_component(_absolute "${_source}" ABSOLUTE BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
        if(_absolute STREQUAL "${_fixture_root}/src/deep2/MoEPlaceLiveCounters.cpp")
            math(EXPR _nested_counter_count_after_repeat "${_nested_counter_count_after_repeat} + 1")
        endif()
    endif()
endforeach()
if(NOT _nested_counter_count_after_repeat EQUAL 1)
    message(FATAL_ERROR "Nested repeated closure expected one owner TU, found ${_nested_counter_count_after_repeat}")
endif()
add_test(NAME nested_direct_target COMMAND deep2_linkage_nested)

# Deep2 direct-source linkage closure.
#
# Targets that compile src/deep2/vulkan_compute.cpp without deep2_engine_lib
# must also compile the sole owner of Deep2::MoEPlaceLive().
#
# Call this function after declaring all targets in the current directory.
function(rawrxd_close_deep2_direct_vulkan_linkage root_dir)
    if(ARGC GREATER 1)
        set(_rawrxd_target_directory "${ARGV1}")
    else()
        set(_rawrxd_target_directory "${CMAKE_CURRENT_SOURCE_DIR}")
    endif()
    get_filename_component(_rawrxd_root "${root_dir}" ABSOLUTE)
    set(_rawrxd_counter "${_rawrxd_root}/src/deep2/MoEPlaceLiveCounters.cpp")
    set(_rawrxd_vulkan "${_rawrxd_root}/src/deep2/vulkan_compute.cpp")
    # Bind enumeration explicitly to the caller's directory. This matters
    # when the helper is invoked from a nested CMakeLists.txt.
    get_property(_rawrxd_targets DIRECTORY "${_rawrxd_target_directory}"
        PROPERTY BUILDSYSTEM_TARGETS)
    set(_rawrxd_direct_targets)

    foreach(_rawrxd_target IN LISTS _rawrxd_targets)
        get_target_property(_rawrxd_sources ${_rawrxd_target} SOURCES)
        # Relative SOURCES are interpreted relative to the directory in which
        # the target was created, not necessarily the repository root or the
        # directory from which this helper is called.
        get_target_property(_rawrxd_target_source_dir ${_rawrxd_target} SOURCE_DIR)
        if(NOT _rawrxd_target_source_dir)
            set(_rawrxd_target_source_dir "${_rawrxd_target_directory}")
        endif()
        set(_rawrxd_uses_vulkan FALSE)
        set(_rawrxd_counter_count 0)

        foreach(_rawrxd_source IN LISTS _rawrxd_sources)
            if(_rawrxd_source MATCHES "^\\$<")
                continue()
            endif()
            get_filename_component(_rawrxd_abs "${_rawrxd_source}"
                ABSOLUTE BASE_DIR "${_rawrxd_target_source_dir}")
            if(_rawrxd_abs STREQUAL _rawrxd_vulkan)
                set(_rawrxd_uses_vulkan TRUE)
            elseif(_rawrxd_abs STREQUAL _rawrxd_counter)
                math(EXPR _rawrxd_counter_count "${_rawrxd_counter_count} + 1")
            endif()
        endforeach()

        if(_rawrxd_uses_vulkan)
            if(NOT EXISTS "${_rawrxd_vulkan}")
                message(FATAL_ERROR "Deep2 linkage audit: missing ${_rawrxd_vulkan}")
            endif()
            if(NOT EXISTS "${_rawrxd_counter}")
                message(FATAL_ERROR
                    "Deep2 linkage audit: missing defining source ${_rawrxd_counter}")
            endif()

            list(APPEND _rawrxd_direct_targets "${_rawrxd_target}")
            if(_rawrxd_counter_count GREATER 1)
                message(FATAL_ERROR
                    "Deep2 linkage closure failed for ${_rawrxd_target}: "
                    "MoEPlaceLiveCounters.cpp appears ${_rawrxd_counter_count} times")
            elseif(_rawrxd_counter_count EQUAL 0)
                target_sources(${_rawrxd_target} PRIVATE "${_rawrxd_counter}")
            endif()

            # Verify the final source property contains exactly one owner TU.
            get_target_property(_rawrxd_final_sources ${_rawrxd_target} SOURCES)
            set(_rawrxd_final_counter_count 0)
            foreach(_rawrxd_source IN LISTS _rawrxd_final_sources)
                if(_rawrxd_source MATCHES "^\\$<")
                    continue()
                endif()
                get_filename_component(_rawrxd_abs "${_rawrxd_source}"
                    ABSOLUTE BASE_DIR "${_rawrxd_target_source_dir}")
                if(_rawrxd_abs STREQUAL _rawrxd_counter)
                    math(EXPR _rawrxd_final_counter_count
                        "${_rawrxd_final_counter_count} + 1")
                endif()
            endforeach()
            if(NOT _rawrxd_final_counter_count EQUAL 1)
                message(FATAL_ERROR
                    "Deep2 linkage closure failed for ${_rawrxd_target}: "
                    "expected exactly one MoEPlaceLiveCounters.cpp, found "
                    "${_rawrxd_final_counter_count}")
            endif()
            message(STATUS
                "Deep2 linkage closure verified: ${_rawrxd_target}")
        endif()
    endforeach()

    if(_rawrxd_direct_targets)
        list(REMOVE_DUPLICATES _rawrxd_direct_targets)
        list(JOIN _rawrxd_direct_targets ", " _rawrxd_summary)
        message(STATUS "Deep2 direct-Vulkan targets audited: ${_rawrxd_summary}")
    else()
        message(STATUS
            "Deep2 direct-Vulkan linkage audit: no direct-source targets in this directory")
    endif()
endfunction()

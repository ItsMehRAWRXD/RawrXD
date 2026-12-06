# Deep2 direct-source linkage closure.
#
# Targets that compile src/deep2/vulkan_compute.cpp without deep2_engine_lib
# must also compile the sole owner of Deep2::MoEPlaceLive().
#
# Call this function after declaring all targets in the current directory.
function(rawrxd_close_deep2_direct_vulkan_linkage root_dir)
    get_filename_component(_rawrxd_root "${root_dir}" ABSOLUTE)
    set(_rawrxd_counter "${_rawrxd_root}/src/deep2/MoEPlaceLiveCounters.cpp")
    set(_rawrxd_vulkan "${_rawrxd_root}/src/deep2/vulkan_compute.cpp")
    get_property(_rawrxd_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
    set(_rawrxd_direct_targets)
    foreach(_rawrxd_target IN LISTS _rawrxd_targets)
        get_target_property(_rawrxd_sources ${_rawrxd_target} SOURCES)
        set(_rawrxd_uses_vulkan FALSE)
        set(_rawrxd_has_counter FALSE)
        foreach(_rawrxd_source IN LISTS _rawrxd_sources)
            if(_rawrxd_source MATCHES "^\\$<")
                continue()
            endif()
            get_filename_component(_rawrxd_abs "${_rawrxd_source}"
                ABSOLUTE BASE_DIR "${_rawrxd_root}")
            if(_rawrxd_abs STREQUAL _rawrxd_vulkan)
                set(_rawrxd_uses_vulkan TRUE)
            elseif(_rawrxd_abs STREQUAL _rawrxd_counter)
                set(_rawrxd_has_counter TRUE)
            endif()
        endforeach()

        if(_rawrxd_uses_vulkan)
            # Do not impose a Deep2 source requirement on Vulkan-disabled or
            # unrelated configurations that declare no direct-source target.
            if(NOT EXISTS "${_rawrxd_vulkan}")
                message(FATAL_ERROR "Deep2 linkage audit: missing ${_rawrxd_vulkan}")
            endif()
            if(NOT EXISTS "${_rawrxd_counter}")
                message(FATAL_ERROR
                    "Deep2 linkage audit: missing defining source ${_rawrxd_counter}")
            endif()
            list(APPEND _rawrxd_direct_targets "${_rawrxd_target}")
            if(NOT _rawrxd_has_counter)
                target_sources(${_rawrxd_target} PRIVATE "${_rawrxd_counter}")
            endif()

            # Verify the target property after mutation. A configure-time
            # failure is preferable to a later unresolved external at link.
            get_target_property(_rawrxd_final_sources ${_rawrxd_target} SOURCES)
            set(_rawrxd_final_has_counter FALSE)
            foreach(_rawrxd_source IN LISTS _rawrxd_final_sources)
                if(_rawrxd_source MATCHES "^\\$<")
                    continue()
                endif()
                get_filename_component(_rawrxd_abs "${_rawrxd_source}"
                    ABSOLUTE BASE_DIR "${_rawrxd_root}")
                if(_rawrxd_abs STREQUAL _rawrxd_counter)
                    set(_rawrxd_final_has_counter TRUE)
                endif()
            endforeach()
            if(NOT _rawrxd_final_has_counter)
                message(FATAL_ERROR
                    "Deep2 linkage closure failed for ${_rawrxd_target}: "
                    "MoEPlaceLiveCounters.cpp is absent")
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

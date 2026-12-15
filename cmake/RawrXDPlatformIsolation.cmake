# RawrXDPlatformIsolation.cmake  (B282-M05/M06/M07)
#
# Explicit, logged isolation of targets that cannot build on the current
# platform/configuration. Nothing is silently dropped: every exclusion is
# printed at configure time and written to
#   ${CMAKE_BINARY_DIR}/rawrxd_platform_isolation.tsv
# so CI evidence shows exactly what was NOT built (NOT_BUILT != PASS).
#
# Exclusion = EXCLUDE_FROM_ALL on the target, plus DISABLED on a ctest of the
# same name, plus transitive exclusion of every target that links an excluded
# target. Excluded targets can still be built explicitly by name.
#
# Classes:
#   WINDOWS_ONLY    sources include <windows.h>/<winsock2.h>/SAPI/etc.
#   MSVC_FLAGS      target hard-codes MSVC-only flags (/EHsc, /std:c++20, ...)
#                   without an if(MSVC) guard; on GCC/Clang they are treated as
#                   input files and the link fails.
#   NEEDS_DEEP2     links deep2_engine_lib, which is not configured here
#                   (Windows + ml64 + Vulkan only).
#   NEEDS_VULKAN    links Vulkan::Vulkan while ENABLE_VULKAN=OFF.
#   DEPENDS_ON      links another excluded target.

# Targets whose sources are inherently Win32 (verified by compiling on Linux,
# see docs/IMPLEMENTATION_LEDGER.md B282 evidence). Porting them is B283+ work.
set(RAWRXD_WINDOWS_ONLY_TARGETS
    rawrxd_tts                      # src/win32app/tts/tts_sapi.cpp (SAPI)
    aggregate_decode_lib            # AggregateDecodeOllamaBackend.cpp <windows.h>
    snap_process_guard              # snap_process_guard.hpp <windows.h>
    snap_process_guard_cli
    deep2_enterprise_manifest       # tools/deep2_enterprise_manifest.cpp <windows.h>
    deep2_agentic_loop              # <direct.h>, deep2_execution_trace.hpp <windows.h>
    test_api_server                 # <winsock2.h>
    RawrXD-CLI-V2                   # rawr_core.hpp <windows.h>, ComputerUseBridge.h
    rawr-reap-corpus                # reap_corpus_cli.cpp <windows.h>
    rawr-reap-mask                  # reap_mask_cli.cpp <windows.h>
    reap-reference-receipt          # reap_reference_receipt.cpp <windows.h>
    agent_acceptance_smoke          # native_process.hpp: #error requires Windows
    DapService_test                 # DapService.hpp <windows.h>
    CallStackIntegration_test       # CallStackIntegration.hpp <windows.h>
    strata_chat_smoke               # deep2_execution_trace.hpp <windows.h>
    flight_recorder_smoke           # deep2_flight_recorder.hpp <windows.h>
    rawr-reap                       # src/reap_cli.cpp <windows.h>, <psapi.h>, <process.h>
    rawrxd_agentic_backend          # WorkspaceToolHost::RunProcess -> NativeProcess (cmd.exe, Win32 only)
)

# Tests whose name differs from the executable they run: "test=target".
# When the target is excluded, the test is DISABLED (ctest reports it as
# "Not Run (Disabled)", never as Passed).
set(RAWRXD_TEST_TARGET_MAP
    "q8k_byte_parity=q8k_parity_tool"
    "ltt_q4k_gemv_proof=kquant_dot_parity"
    "gate2_manifest_consistency=RawrXD-CLI-V2"
    "agent_acceptance_smoke_negative=agent_acceptance_smoke"
    "agent_acceptance_smoke_positive=agent_acceptance_smoke"
    "snap_process_guard_test=snap_process_guard_cli"
    "flight_recorder_smoke_test=flight_recorder_smoke"
)

function(_rawrxd_collect_dirs dir out)
    set(_d "${dir}")
    get_property(_subs DIRECTORY "${dir}" PROPERTY SUBDIRECTORIES)
    foreach(_s IN LISTS _subs)
        _rawrxd_collect_dirs("${_s}" _sd)
        list(APPEND _d ${_sd})
    endforeach()
    set(${out} ${_d} PARENT_SCOPE)
endfunction()

function(_rawrxd_collect_targets dir out)
    get_property(_t DIRECTORY "${dir}" PROPERTY BUILDSYSTEM_TARGETS)
    get_property(_subs DIRECTORY "${dir}" PROPERTY SUBDIRECTORIES)
    foreach(_s IN LISTS _subs)
        _rawrxd_collect_targets("${_s}" _st)
        list(APPEND _t ${_st})
    endforeach()
    set(${out} ${_t} PARENT_SCOPE)
endfunction()

function(rawrxd_apply_platform_isolation root)
    _rawrxd_collect_targets("${root}" _all)
    set(_excluded "")
    set(_rows "target\tclass\treason")

    macro(_rawrxd_exclude tgt cls why)
        if(NOT "${tgt}" IN_LIST _excluded)
            list(APPEND _excluded "${tgt}")
            set_target_properties(${tgt} PROPERTIES EXCLUDE_FROM_ALL TRUE)
            list(APPEND _rows "${tgt}\t${cls}\t${why}")
            message(STATUS "[platform-isolation] NOT BUILT on ${CMAKE_SYSTEM_NAME}: ${tgt} (${cls}: ${why})")
        endif()
    endmacro()

    if(NOT WIN32)
        foreach(_t IN LISTS RAWRXD_WINDOWS_ONLY_TARGETS)
            if(TARGET ${_t})
                _rawrxd_exclude(${_t} WINDOWS_ONLY "Win32-only sources")
            endif()
        endforeach()
    endif()

    foreach(_t IN LISTS _all)
        get_target_property(_type ${_t} TYPE)
        if(_type STREQUAL "INTERFACE_LIBRARY" OR _type STREQUAL "UTILITY")
            continue()
        endif()
        if(NOT MSVC)
            get_target_property(_opts ${_t} COMPILE_OPTIONS)
            if(_opts)
                foreach(_o IN LISTS _opts)
                    if(_o MATCHES "^/(EHs|EHa|std:|Zi|MD|MT|permissive-|utf-8|bigobj|arch:)" OR _o MATCHES "^/(O[12dx]|W[0-4]|WX)$" OR _o MATCHES "^-std:")
                        _rawrxd_exclude(${_t} MSVC_FLAGS "unguarded MSVC option ${_o}")
                        break()
                    endif()
                endforeach()
            endif()
        endif()
        get_target_property(_libs ${_t} LINK_LIBRARIES)
        if(_libs)
            if(NOT TARGET deep2_engine_lib AND "deep2_engine_lib" IN_LIST _libs)
                _rawrxd_exclude(${_t} NEEDS_DEEP2 "deep2_engine_lib not configured")
            endif()
            if(NOT ENABLE_VULKAN AND "Vulkan::Vulkan" IN_LIST _libs)
                _rawrxd_exclude(${_t} NEEDS_VULKAN "ENABLE_VULKAN=OFF")
            endif()
        endif()
    endforeach()

    # Transitive closure: anything linking an excluded target is excluded too.
    set(_changed TRUE)
    while(_changed)
        set(_changed FALSE)
        foreach(_t IN LISTS _all)
            if("${_t}" IN_LIST _excluded)
                continue()
            endif()
            get_target_property(_type ${_t} TYPE)
            if(_type STREQUAL "INTERFACE_LIBRARY" OR _type STREQUAL "UTILITY")
                continue()
            endif()
            get_target_property(_libs ${_t} LINK_LIBRARIES)
            foreach(_l IN LISTS _libs)
                if("${_l}" IN_LIST _excluded)
                    _rawrxd_exclude(${_t} DEPENDS_ON "${_l}")
                    set(_changed TRUE)
                    break()
                endif()
            endforeach()
        endforeach()
    endwhile()

    # Disable same-named ctest entries so an unbuilt test reports as
    # "Disabled" rather than a spurious "Could not find executable".
    foreach(_t IN LISTS _excluded)
        get_target_property(_dir ${_t} SOURCE_DIR)
        if(CMAKE_VERSION VERSION_GREATER_EQUAL 3.28)
            get_property(_tests DIRECTORY "${_dir}" PROPERTY TESTS)
            if("${_t}" IN_LIST _tests)
                set_tests_properties(${_t} DIRECTORY "${_dir}" PROPERTIES DISABLED TRUE)
            endif()
        endif()
    endforeach()

    if(CMAKE_VERSION VERSION_GREATER_EQUAL 3.28)
        _rawrxd_collect_dirs("${root}" _dirs)
        foreach(_pair IN LISTS RAWRXD_TEST_TARGET_MAP)
            string(REPLACE "=" ";" _kv "${_pair}")
            list(GET _kv 0 _test)
            list(GET _kv 1 _tgt)
            if("${_tgt}" IN_LIST _excluded OR NOT TARGET ${_tgt})
                foreach(_d IN LISTS _dirs)
                    get_property(_tests DIRECTORY "${_d}" PROPERTY TESTS)
                    if("${_test}" IN_LIST _tests)
                        set_tests_properties(${_test} DIRECTORY "${_d}" PROPERTIES DISABLED TRUE)
                        list(APPEND _rows "${_test}\tTEST_DISABLED\trequires ${_tgt}")
                        message(STATUS "[platform-isolation] test DISABLED: ${_test} (requires ${_tgt})")
                    endif()
                endforeach()
            endif()
        endforeach()
    endif()

    list(LENGTH _excluded _n)
    string(REPLACE ";" "\n" _content "${_rows}")
    file(WRITE "${CMAKE_BINARY_DIR}/rawrxd_platform_isolation.tsv" "${_content}\n")
    message(STATUS "[platform-isolation] ${_n} target(s) not built on ${CMAKE_SYSTEM_NAME}; list: ${CMAKE_BINARY_DIR}/rawrxd_platform_isolation.tsv")
    set(RAWRXD_PLATFORM_EXCLUDED_TARGETS "${_excluded}" PARENT_SCOPE)
endfunction()

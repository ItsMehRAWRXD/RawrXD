# ===========================================================================
# RAWRXD_GUARD_AWARE_EMPTY_TU_CENSUS_001 -- PHASE 1 (CONFIGURE): PRODUCER ONLY
#
# This module writes a MANIFEST and nothing else. It does not classify, does not
# decide, and cannot report PASS or FAIL.
#
# WHY IT MAY NOT CLASSIFY. A false green requires knowing which targets were
# really CREATED. That fact is not available during configure on this generator:
#
#     get_property(GLOBAL PROPERTY TARGETS)             -> 0   (measured)
#     get_property(GLOBAL PROPERTY BUILDSYSTEM_TARGETS) -> 0   (measured)
#
# With an empty target list every declaration looks like NO_TARGET_CREATED,
# UNGUARDED_LIVE_FALSE_GREENS computes 0, and the census prints PASS. That
# happened. It is the "0 observed targets, 0 observed defects, therefore PASS"
# failure, and no amount of care in this file prevents it -- the input is absent.
#
# So this phase emits only what it can know for certain:
#     - which targets a guard actually caught, and at what severity
#     - how many hollow sources each guard found
#     - the textual leak declarations, which are a property of the CMake text
#
# Target existence is resolved in PHASE 2, post-generation, from the generated
# build system. See tools/guard_aware_empty_tu_certify.ps1.
#
# CONFIGURE_PHASE_RESULT = MANIFEST_ONLY
# ===========================================================================

set(_GA_DIR "${CMAKE_SOURCE_DIR}/audit/RAWRXD_GUARD_AWARE_EMPTY_TU_CENSUS_001")
file(MAKE_DIRECTORY "${_GA_DIR}")

# --- guard records -----------------------------------------------------------
# Written by rawrxd_require_implemented_sources and by the two hand-written
# DAP/SERVE guards, as they fire. The census does not re-read the CMake text to
# decide whether a guard ran; the guards report on themselves.
get_property(_GA_GUARDED GLOBAL PROPERTY RAWRXD_GUARDED_EMPTY_TU)

set(_GA_MAN "GUARD_SITE\tGUARD_MODE\tHOLLOW_SOURCE_COUNT\tHOLLOW_SOURCE_LIST\n")
set(_ga_guard_total 0)
set(_ga_strict 0)
set(_ga_report 0)
foreach(_g IN LISTS _GA_GUARDED)
    # record format: target|mode|count|newline-joined list
    string(REPLACE "|" ";" _parts "${_g}")
    list(GET _parts 0 _site)
    list(GET _parts 1 _mode)
    list(LENGTH _parts _np)
    if(_np GREATER 2)
        list(GET _parts 2 _cnt)
    else()
        set(_cnt 0)
    endif()
    math(EXPR _ga_guard_total "${_ga_guard_total} + 1")
    if(_mode STREQUAL "STRICT")
        math(EXPR _ga_strict "${_ga_strict} + 1")
    else()
        math(EXPR _ga_report "${_ga_report} + 1")
    endif()
    # the 4th field may itself contain '|' from the path list; rejoin the tail
    set(_tail "")
    set(_i 3)
    while(_i LESS _np)
        list(GET _parts ${_i} _p)
        if(_tail STREQUAL "")
            set(_tail "${_p}")
        else()
            set(_tail "${_tail}|${_p}")
        endif()
        math(EXPR _i "${_i} + 1")
    endwhile()
    string(REPLACE "\n" ";" _tail_list "${_tail}")
    string(REPLACE ";" ";" _tail_list "${_tail_list}")
    set(_GA_MAN "${_GA_MAN}${_site}\t${_mode}\t${_cnt}\t${_tail_list}\n")
endforeach()
file(WRITE "${_GA_DIR}/guard_manifest.tsv" "${_GA_MAN}")

# --- textual leak declarations ----------------------------------------------
# A property of the CMake text, produced by the source-integrity authority. It is
# copied forward so phase 2 has both halves of the join in one place.
set(_GA_LEAK_ROWS "")
set(_ga_leak_n 0)
set(_GA_LEAK_TSV "${CMAKE_SOURCE_DIR}/audit/RAWRXD_SOURCE_INTEGRITY_AUTHORITY_001/targets_naming_leak.tsv")
if(EXISTS "${_GA_LEAK_TSV}")
    file(STRINGS "${_GA_LEAK_TSV}" _ga_tgt)
    foreach(_r IN LISTS _ga_tgt)
        if(_r MATCHES "^TARGET\t")
            continue()
        endif()
        if(_r MATCHES "^([^\t]+)\t")
            math(EXPR _ga_leak_n "${_ga_leak_n} + 1")
            set(_GA_LEAK_ROWS "${_GA_LEAK_ROWS}${_r}\n")
        endif()
    endforeach()
endif()
file(WRITE "${_GA_DIR}/textual_leak_declarations.tsv"
     "TARGET\tINLINE_SOURCES\tHOLLOW_INLINE\tLEAK_INLINE\tLEAK_PATHS\tHOLLOW_PATHS\n${_GA_LEAK_ROWS}")

# --- class hole counts (population, for the record) -------------------------
set(_SIA_GUARDED "${_GA_GUARDED}")
set(RAWRXD_GUARDED_EMPTY_TU_MANIFEST_DIR "${_GA_DIR}")

message(STATUS "")
message(STATUS "=== RAWRXD_GUARD_AWARE_EMPTY_TU_CENSUS_001 (PHASE 1 / CONFIGURE) ===")
message(STATUS "CONFIGURE_PHASE_RESULT = MANIFEST_ONLY")
message(STATUS "TEXTUAL_LEAK_DECLARATIONS = ${_ga_leak_n}")
message(STATUS "GUARD_SITES_TOTAL       = ${_ga_guard_total}")
message(STATUS "STRICT_GUARDS            = ${_ga_strict}")
message(STATUS "REPORT_GUARDS            = ${_ga_report}")
message(STATUS "GUARD_IMPLEMENTATIONS    = 1  (rawrxd_require_implemented_sources + 2 hand-written)")
message(STATUS "TARGET_RESOLUTION       = DEFERRED_TO_PHASE_2")
message(STATUS "  Generated-target state is NOT readable during configure on this")
message(STATUS "  generator, so no live/unguarded verdict is computed here. Phase 1")
message(STATUS "  reporting PASS would be a PASS for want of input.")
message(STATUS "RAWRXD_GUARD_AWARE_MANIFEST_DIR=${_GA_DIR}")
message(STATUS "=== /PHASE1 ===")
message(STATUS "")

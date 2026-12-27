cmake_minimum_required(VERSION 3.20)
project(RawrXDReapIsolated LANGUAGES CXX)

include(CTest)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(RAWRXD_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)

set(REAP_COMPACT_SOURCE "${RAWRXD_ROOT}/src/reap/CompactPosting.cpp")
set(REAP_COMPACT_HEADER_DIR "${RAWRXD_ROOT}/src/reap")
set(REAP_SMOKE_SOURCE "${RAWRXD_ROOT}/tests/reap/compact_posting_smoke.cpp")

foreach(required_file IN ITEMS
    "${REAP_COMPACT_SOURCE}"
    "${REAP_COMPACT_HEADER_DIR}/CompactPosting.h"
    "${REAP_SMOKE_SOURCE}")
    if(NOT EXISTS "${required_file}")
        message(FATAL_ERROR "Required isolated REAP file is missing: ${required_file}")
    endif()
endforeach()

add_library(reap_compact_posting STATIC "${REAP_COMPACT_SOURCE}")
target_include_directories(reap_compact_posting PUBLIC "${REAP_COMPACT_HEADER_DIR}")
target_compile_features(reap_compact_posting PUBLIC cxx_std_17)

add_executable(reap_compact_posting_smoke "${REAP_SMOKE_SOURCE}")
target_link_libraries(reap_compact_posting_smoke PRIVATE reap_compact_posting)
target_compile_features(reap_compact_posting_smoke PRIVATE cxx_std_17)

if(MSVC)
    target_compile_options(reap_compact_posting PRIVATE /W4 /WX)
    target_compile_options(reap_compact_posting_smoke PRIVATE /W4 /WX)
else()
    target_compile_options(reap_compact_posting PRIVATE -Wall -Wextra -Wpedantic -Werror)
    target_compile_options(reap_compact_posting_smoke PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()

if(BUILD_TESTING)
    add_test(NAME reap_compact_posting_smoke COMMAND reap_compact_posting_smoke)
endif()

message(STATUS "REAP isolated target: CompactPosting only")
message(STATUS "REAP RIDX persistence: NOT BUILT (requires tracked FabricPhysical implementation)")
message(STATUS "REAP production contracts: NOT BUILT (source/target not present in this checkout)")

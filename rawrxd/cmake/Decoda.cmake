# RAWRXD_DECODA_OWNER_TREE_TARGET_001
#
# Owner-tree integration fragment for the Decoda / QuantumQuantization encoder.
# Source provenance: decoda_deep2_complete_drop_v3.zip, verified 16/16 against
# that drop's SOURCE_SHA256.txt before landing. The landed sources are at
#   include/decoda/{decoda.hpp,decoda_c_api.h,deep2_bridge.hpp}
#   src/decoda/{decoda.cpp,decoda_c_api.cpp,deep2_bridge.cpp}
#   src/decoda/SwarmV25_NonLinear_Quant.asm
#   tests/decoda/{decoda_selftest.cpp,decoda_deep2_bridge_test.cpp}
#
# PATH ADAPTATION (measured, not cosmetic):
#   The drop shipped cmake/Decoda.cmake referencing ../src/decoda.cpp,
#   ../include, ../tests -- i.e. the drop's OWN flat layout. Those paths do not
#   exist in this repository. The drop's fragment is therefore NOT landable as
#   written; it would configure a target whose sources do not exist. The
#   fragment below is the same target, same options, same guard, expressed in
#   owner-tree paths. Every semantic line of the drop's fragment is preserved;
#   only the path roots changed.
#
# NOT YET WIRED (measured status, do not read this as integrated):
#   Nothing in rawrxd/CMakeLists.txt includes this file yet, and no Deep2
#   translation unit calls decoda::executeMatvec or PrecisionSession. Building
#   RawrXD_Decoda proves the encoder compiles under this tree's strict warning
#   level; it does NOT prove the live token path uses it. That gate is
#   RAWRXD_DECODA_LIVE_TOKEN_PATH_001 and is separately OPEN.
#
# Usage:
#   include(cmake/Decoda.cmake)
#   target_link_libraries(<Deep2 target> PRIVATE RawrXD_Decoda)

if(TARGET RawrXD_Decoda)
    return()
endif()

set(RAWRXD_DECODA_ROOT "${CMAKE_CURRENT_SOURCE_DIR}")

add_library(RawrXD_Decoda STATIC
    ${RAWRXD_DECODA_ROOT}/src/decoda/decoda.cpp
    ${RAWRXD_DECODA_ROOT}/src/decoda/decoda_c_api.cpp
    ${RAWRXD_DECODA_ROOT}/src/decoda/deep2_bridge.cpp)

target_include_directories(RawrXD_Decoda PUBLIC
    ${RAWRXD_DECODA_ROOT}/include)

target_compile_features(RawrXD_Decoda PUBLIC cxx_std_17)

if(MSVC)
    target_compile_options(RawrXD_Decoda PRIVATE /W4 /WX)
else()
    target_compile_options(RawrXD_Decoda PRIVATE -Wall -Wextra -Werror)
endif()

# Optional compatibility object for the historical missing MASM export.
# The shim only tail-jumps to the documented C ABI (decoda_c_api.h); it does
# not guess the old routine's undocumented ABI. Kept as a separate OBJECT
# library exactly as in the drop, so nothing links it implicitly.
if(MSVC AND CMAKE_ASM_MASM_COMPILER)
    add_library(RawrXD_Decoda_Legacy_MASM OBJECT
        ${RAWRXD_DECODA_ROOT}/src/decoda/SwarmV25_NonLinear_Quant.asm
    )
    set_source_files_properties(
        ${RAWRXD_DECODA_ROOT}/src/decoda/SwarmV25_NonLinear_Quant.asm
        PROPERTIES LANGUAGE ASM_MASM
    )
endif()

option(RAWRXD_DECODA_BUILD_TESTS "Build Decoda strict self-tests" OFF)
if(RAWRXD_DECODA_BUILD_TESTS)
    add_executable(decoda_selftest
        ${RAWRXD_DECODA_ROOT}/tests/decoda/decoda_selftest.cpp
    )
    target_link_libraries(decoda_selftest PRIVATE RawrXD_Decoda)

    add_executable(decoda_deep2_bridge_test
        ${RAWRXD_DECODA_ROOT}/tests/decoda/decoda_deep2_bridge_test.cpp
    )
    target_link_libraries(decoda_deep2_bridge_test PRIVATE RawrXD_Decoda)
endif()

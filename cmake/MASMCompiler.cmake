# ============================================================================
# MASM Self-Compiling Compiler Suite - CMake Integration
# Pure ML64 (Microsoft Macro Assembler) - Zero Third-Party Dependencies
# Add this to the main CMakeLists.txt via include(cmake/MASMCompiler.cmake)
# ============================================================================

include_guard(GLOBAL)

if(NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(WARNING "MASMCompiler: Pure MASM x64 toolchain requires 64-bit MSVC (ml64.exe).")
    return()
endif()

message(STATUS "Configuring Pure MASM x64 Native Compiler Suite (ml64.exe)...")

# ============================================================================
# Strict ASM_MASM flag isolation: C++ flags must NEVER leak into ml64.exe
# ============================================================================
set(CMAKE_ASM_MASM_FLAGS "/nologo /W3 /Zi /errorReport:prompt" CACHE STRING "MASM64 flags" FORCE)
set(CMAKE_ASM_MASM_FLAGS_DEBUG "/Zd" CACHE STRING "MASM64 Debug flags" FORCE)
set(CMAKE_ASM_MASM_FLAGS_RELEASE "" CACHE STRING "MASM64 Release flags" FORCE)

# ============================================================================
# Helper: Register a standalone pure-MASM64 executable with zero CRT deps
# ============================================================================
function(rawr_add_masm_tool TARGET_NAME ASM_SOURCE)
    if(NOT EXISTS "${ASM_SOURCE}")
        message(STATUS "MASMCompiler: Skipping ${TARGET_NAME} (source not yet placed at ${ASM_SOURCE})")
        return()
    endif()

    set_source_files_properties("${ASM_SOURCE}" PROPERTIES
        LANGUAGE ASM_MASM
        COMPILE_OPTIONS "/c;/nologo"
    )

    add_executable(${TARGET_NAME} "${ASM_SOURCE}")
    target_link_libraries(${TARGET_NAME} PRIVATE kernel32.lib user32.lib)
    set_target_properties(${TARGET_NAME} PROPERTIES
        LINKER_LANGUAGE C
        LINK_FLAGS "/SUBSYSTEM:CONSOLE /ENTRY:main /NODEFAULTLIB"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-msvc"
    )
endfunction()

# ============================================================================
# Register the 10-module Pure MASM x64 Native Toolchain targets
# ============================================================================
set(RAWR_MASM_TOOLCHAIN_DIR "${CMAKE_CURRENT_SOURCE_DIR}/src/asm/toolchain" CACHE PATH "MASM toolchain source dir")

rawr_add_masm_tool(rawr_native_toolchain   "${RAWR_MASM_TOOLCHAIN_DIR}/rawr_native_toolchain.asm")
rawr_add_masm_tool(rawr_assembler_x64      "${RAWR_MASM_TOOLCHAIN_DIR}/rawr_assembler_x64.asm")
rawr_add_masm_tool(rawr_elf_arm64          "${RAWR_MASM_TOOLCHAIN_DIR}/rawr_elf_arm64.asm")
rawr_add_masm_tool(rawr_macho              "${RAWR_MASM_TOOLCHAIN_DIR}/rawr_macho.asm")
rawr_add_masm_tool(rawr_coff_librarian     "${RAWR_MASM_TOOLCHAIN_DIR}/rawr_coff_librarian.asm")
rawr_add_masm_tool(rawr_linker_core        "${RAWR_MASM_TOOLCHAIN_DIR}/rawr_linker_core.asm")
rawr_add_masm_tool(rawr_resources_packages "${RAWR_MASM_TOOLCHAIN_DIR}/rawr_resources_packages.asm")
rawr_add_masm_tool(rawr_build              "${RAWR_MASM_TOOLCHAIN_DIR}/rawr_build_orchestrator.asm")
rawr_add_masm_tool(rawr_ide_bridge         "${RAWR_MASM_TOOLCHAIN_DIR}/rawr_ide_bridge.asm")
rawr_add_masm_tool(rawr_beacon_bus         "${RAWR_MASM_TOOLCHAIN_DIR}/rawr_beacon_bus.asm")

set(RAWR_MASM_COMPILER_SUITE_ENABLED TRUE CACHE BOOL "MASM Compiler Suite active" FORCE)
message(STATUS "MASM Compiler Suite: ENABLED (ml64.exe, zero NASM dependency)")
message(STATUS "  Toolchain dir: ${RAWR_MASM_TOOLCHAIN_DIR}")

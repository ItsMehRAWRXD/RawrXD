cmake_minimum_required(VERSION 3.20)
project(RawrXD-ModelLoader VERSION 1.0.13)

# Batch 311 - dependency-free compiler normalization. Validate inherited flag
# strings (stale checkout paths, cross-compiler include flags) and expose a
# single native-target configuration helper. Fail closed at configure time.
include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/RawrCompilerContract.cmake")

# REAP W+EIGHT native MASM modules
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ReapWeightEight.cmake")
    include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/ReapWeightEight.cmake")
endif()
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ReapWeightScaleMin.cmake")
    include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/ReapWeightScaleMin.cmake")
endif()
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ReapWeightQ4KBlock.cmake")
    include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/ReapWeightQ4KBlock.cmake")
endif()
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ReapWeightQ4KComplete.cmake")
    include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/ReapWeightQ4KComplete.cmake")
endif()

# DEEP2_GPU_CODE31_RESET_001 - inject VK lost / Win32 code 31; assert reset seq.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_gpu_code31_reset_smoke.cpp" AND
   EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/lavapath/GpuDeviceLostReset.cpp")
    add_executable(deep2_gpu_code31_reset_smoke
        tools/deep2_gpu_code31_reset_smoke.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp)
    target_include_directories(deep2_gpu_code31_reset_smoke PRIVATE
        ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(deep2_gpu_code31_reset_smoke PRIVATE cxx_std_20)
endif()

# PnP Code 31 recognition/reset-permission witness.  Keep this separate from
# the Vulkan device-lost smoke: it exercises the real DeviceManager path and
# must remain able to report an unelevated/opt-in hold without claiming that a
# privileged device-node reset occurred.
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/gpu_code31_reset_probe.cpp" AND
   EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/Deep2DeviceManager.cpp")
    add_executable(deep2_gpu_code31_pnp_probe
        tests/gpu_code31_reset_probe.cpp
        src/deep2/Deep2DeviceManager.cpp)
    target_include_directories(deep2_gpu_code31_pnp_probe PRIVATE
        ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(deep2_gpu_code31_pnp_probe PRIVATE cxx_std_20)
    if(WIN32)
        target_link_libraries(deep2_gpu_code31_pnp_probe PRIVATE
            dxgi setupapi cfgmgr32 advapi32)
    endif()
    enable_testing()
    add_test(NAME deep2_gpu_code31_pnp_probe
             COMMAND deep2_gpu_code31_pnp_probe)
endif()

# AGGREGATE_DECODE_E2E_001 â?" single/multi aggregate decode smokes (Ollama live;
# Deep2Engine optional via AGGREGATE_DECODE_USE_DEEP2). CERTIFIED=0 PROMOTE=0.
# Deep2 link applied after deep2_engine_lib (see AGGREGATE_DECODE_DEEP2 block).
option(AGGREGATE_DECODE_USE_DEEP2
    "Link aggregate_decode smokes to deep2_engine_lib" ON)
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/aggregate_decode/CMakeLists.txt")
    add_subdirectory(tools/aggregate_decode)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_rom_roundtrip.cpp")
    add_executable(deep2_rom_roundtrip tools/deep2_rom_roundtrip.cpp)
    target_include_directories(deep2_rom_roundtrip PRIVATE "${CMAKE_SOURCE_DIR}/src/deep2")
    target_compile_features(deep2_rom_roundtrip PRIVATE cxx_std_20)
endif()
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_rom_pack.cpp")
    add_executable(deep2_rom_pack
        tools/deep2_rom_pack.cpp)
    target_include_directories(deep2_rom_pack PRIVATE
        "${CMAKE_SOURCE_DIR}/include"
        "${CMAKE_SOURCE_DIR}/src"
        "${CMAKE_SOURCE_DIR}/src/deep2")
    target_compile_features(deep2_rom_pack PRIVATE cxx_std_20)
endif()
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_shard_probe.cpp")
    add_executable(deep2_shard_probe tools/deep2_shard_probe.cpp)
    target_include_directories(deep2_shard_probe PRIVATE "${CMAKE_SOURCE_DIR}/src/deep2")
    target_compile_features(deep2_shard_probe PRIVATE cxx_std_20)
endif()
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/rawrxd_msvc_runner.cpp")
    add_executable(rawrxd_msvc_runner tools/rawrxd_msvc_runner.cpp)
    target_compile_features(rawrxd_msvc_runner PRIVATE cxx_std_20)
endif()
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/rawrxd_astro_index.cpp")
    add_executable(rawrxd_astro_index tools/rawrxd_astro_index.cpp)
    target_compile_features(rawrxd_astro_index PRIVATE cxx_std_20)
endif()
add_definitions(-DNOMINMAX -D_WIN32_WINNT=0x0A00)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ============================================================
# ENABLE MASM FOR CUSTOM ZLIB IMPLEMENTATION
# ============================================================
enable_language(ASM_MASM)
set(CMAKE_ASM_MASM_FLAGS "/nologo /W3 /Cx /Zi")
message(STATUS "ÃZâ?oÃ,Â£ÃfÂ´ MASM assembler enabled for custom ZLIB compression")

# ============================================================
# RawrXD Fabric - 3,200 GiB logical tensor memory (MASM)
# ============================================================
# Dependency-free native x64 MASM implementation. Provides logical address
# validation, file-backed shard access, manifest validation, and page-granular
# read operations without allocating the logical capacity physically.
add_library(rawrxd_fabric STATIC
    src/fabric/fabric_core.asm
    src/fabric/fabric_manifest.asm
    src/fabric/fabric_shard_table.asm
    src/fabric/fabric_paging.asm
    src/fabric/fabric_residency.asm
    src/fabric/fabric_integrity.asm
    src/fabric/fabric_gpu.asm
    src/fabric/fabric_physical.asm
    src/fabric/fabric_quant.asm
    src/fabric/fabric_ops.asm
    src/fabric/fabric_model.asm
    src/fabric/fabric_tokenizer.asm
    src/fabric/fabric_runtime.asm
    src/fabric/fabric_forward.asm
    src/fabric/fabric_pool.asm
)
target_include_directories(rawrxd_fabric PUBLIC
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/src/fabric
)
target_compile_features(rawrxd_fabric PUBLIC cxx_std_20)
set_source_files_properties(${CMAKE_SOURCE_DIR}/src/fabric/fabric_core.asm
    ${CMAKE_SOURCE_DIR}/src/fabric/fabric_manifest.asm
    ${CMAKE_SOURCE_DIR}/src/fabric/fabric_shard_table.asm
    ${CMAKE_SOURCE_DIR}/src/fabric/fabric_paging.asm
    ${CMAKE_SOURCE_DIR}/src/fabric/fabric_residency.asm
    ${CMAKE_SOURCE_DIR}/src/fabric/fabric_integrity.asm
    ${CMAKE_SOURCE_DIR}/src/fabric/fabric_gpu.asm
    ${CMAKE_SOURCE_DIR}/src/fabric/fabric_physical.asm
    ${CMAKE_SOURCE_DIR}/src/fabric/fabric_quant.asm
    ${CMAKE_SOURCE_DIR}/src/fabric/fabric_ops.asm
    ${CMAKE_SOURCE_DIR}/src/fabric/fabric_model.asm
    ${CMAKE_SOURCE_DIR}/src/fabric/fabric_tokenizer.asm
    ${CMAKE_SOURCE_DIR}/src/fabric/fabric_runtime.asm
    ${CMAKE_SOURCE_DIR}/src/fabric/fabric_forward.asm
    ${CMAKE_SOURCE_DIR}/src/fabric/fabric_pool.asm
    PROPERTIES LANGUAGE ASM_MASM)
target_link_libraries(rawrxd_fabric PUBLIC bcrypt.lib kernel32.lib)
message(STATUS "rawrxd_fabric: 3,200 GiB logical tensor fabric (MASM x64) enabled")
add_library(fabric_abi_probe OBJECT ${CMAKE_SOURCE_DIR}/tests/fabric_abi_probe.asm)
set_source_files_properties(${CMAKE_SOURCE_DIR}/tests/fabric_abi_probe.asm PROPERTIES LANGUAGE ASM_MASM)

# Fabric runtime verification test
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/fabric_core_test.cpp")
    add_executable(fabric_core_test
        tests/fabric_core_test.cpp
    )
    target_link_libraries(fabric_core_test PRIVATE rawrxd_fabric)
    target_include_directories(fabric_core_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src/fabric
    )
    target_compile_features(fabric_core_test PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(fabric_core_test PRIVATE /EHsc)
    endif()
    add_test(NAME fabric_core_test COMMAND fabric_core_test)
    message(STATUS "fabric_core_test: runtime verification test enabled")
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/fabric_f1_lifecycle_test.cpp")
    add_executable(fabric_f1_lifecycle_test tests/fabric_f1_lifecycle_test.cpp)
    target_link_libraries(fabric_f1_lifecycle_test PRIVATE rawrxd_fabric)
    target_include_directories(fabric_f1_lifecycle_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src/fabric)
    target_compile_features(fabric_f1_lifecycle_test PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(fabric_f1_lifecycle_test PRIVATE /EHsc)
    endif()
    add_test(NAME fabric_f1_lifecycle_test COMMAND fabric_f1_lifecycle_test)
endif()

# Fabric physical storage (create/open/close + page lifecycle) acceptance test
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/fabric_phys_accept.cpp")
    add_executable(fabric_phys_accept_test tests/fabric_phys_accept.cpp)
    target_link_libraries(fabric_phys_accept_test PRIVATE rawrxd_fabric)
    target_include_directories(fabric_phys_accept_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src/fabric)
    target_compile_features(fabric_phys_accept_test PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(fabric_phys_accept_test PRIVATE /EHsc)
    endif()
    add_test(NAME fabric_phys_accept_test COMMAND fabric_phys_accept_test)
    message(STATUS "fabric_phys_accept_test: physical storage acceptance test enabled")
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/fabric_residency_test.cpp")
    add_executable(fabric_residency_test tests/fabric_residency_test.cpp)
    target_link_libraries(fabric_residency_test PRIVATE rawrxd_fabric)
    target_include_directories(fabric_residency_test PRIVATE ${CMAKE_SOURCE_DIR}/src/fabric)
    target_compile_features(fabric_residency_test PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(fabric_residency_test PRIVATE /EHsc)
    endif()
    add_test(NAME fabric_residency_test COMMAND fabric_residency_test)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/fabric_e2e_demo.cpp")
    add_executable(fabric_e2e_demo tests/fabric_e2e_demo.cpp)
    target_link_libraries(fabric_e2e_demo PRIVATE rawrxd_fabric)
    target_include_directories(fabric_e2e_demo PRIVATE ${CMAKE_SOURCE_DIR}/src/fabric)
    target_compile_features(fabric_e2e_demo PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(fabric_e2e_demo PRIVATE /EHsc)
    endif()
    add_test(NAME fabric_e2e_demo COMMAND fabric_e2e_demo)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tools/nu3200/gguf_3200g_header_dump.cpp")
    add_executable(gguf_3200g_header_dump tools/nu3200/gguf_3200g_header_dump.cpp)
    target_link_libraries(gguf_3200g_header_dump PRIVATE rawrxd_fabric psapi)
    target_include_directories(gguf_3200g_header_dump PRIVATE ${CMAKE_SOURCE_DIR}/src/fabric)
    target_compile_features(gguf_3200g_header_dump PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(gguf_3200g_header_dump PRIVATE /EHsc /W4 /utf-8)
    endif()
    find_program(RAWRXD_NU3200_PYTHON NAMES python py)
    if(RAWRXD_NU3200_PYTHON AND EXISTS "${CMAKE_SOURCE_DIR}/tools/nu3200/test_nu3200_layout.py")
        add_test(NAME fabric_nu3200_layout COMMAND ${RAWRXD_NU3200_PYTHON}
            ${CMAKE_SOURCE_DIR}/tools/nu3200/test_nu3200_layout.py $<TARGET_FILE:gguf_3200g_header_dump>)
    endif()
endif()

set(_nu_combiner_sources
    ${CMAKE_SOURCE_DIR}/src/nu/nu_combiner_resolver.asm
    ${CMAKE_SOURCE_DIR}/src/nu/nu_combiner_router.asm
    ${CMAKE_SOURCE_DIR}/src/nu/nu_combiner_dispatch.asm
    ${CMAKE_SOURCE_DIR}/src/nu/nu_combiner_aggregate.asm)
set_source_files_properties(${_nu_combiner_sources} PROPERTIES LANGUAGE ASM_MASM)
add_library(rawrxd_combiner STATIC ${_nu_combiner_sources})
target_include_directories(rawrxd_combiner PUBLIC ${CMAKE_SOURCE_DIR}/src/nu)
target_link_libraries(rawrxd_combiner PUBLIC rawrxd_fabric)
add_executable(nu_combiner_run tools/nu3200/nu_combiner_run.cpp)
target_link_libraries(nu_combiner_run PRIVATE rawrxd_combiner)
target_compile_features(nu_combiner_run PRIVATE cxx_std_20)
if(MSVC)
    target_compile_options(nu_combiner_run PRIVATE /EHsc /W4 /utf-8)
endif()
find_program(RAWRXD_NU3200_PYTHON NAMES python py)
if(RAWRXD_NU3200_PYTHON)
    add_test(NAME fabric_nu_combiner COMMAND ${RAWRXD_NU3200_PYTHON}
        ${CMAKE_SOURCE_DIR}/tools/nu3200/test_nu_combiner.py $<TARGET_FILE:nu_combiner_run>)
endif()

# X1111 reversible weight transforms and the hotpatch registry built on them.
if(MSVC AND CMAKE_SIZEOF_VOID_P EQUAL 8)
    enable_testing()
    set(_x1111_dir ${CMAKE_SOURCE_DIR}/src/asm/x1111)
    set_source_files_properties(${_x1111_dir}/x1111_re02.asm ${CMAKE_SOURCE_DIR}/tests/x1111_abi_probe.asm
        PROPERTIES LANGUAGE ASM_MASM COMPILE_OPTIONS "/W3;/WX")
    add_library(rawrxd_x1111 STATIC ${_x1111_dir}/x1111_re02.asm)
    target_include_directories(rawrxd_x1111 PUBLIC ${_x1111_dir})
    add_library(rawrxd_x1111_hotpatch STATIC ${CMAKE_SOURCE_DIR}/src/core/x1111_hotpatch.cpp)
    target_include_directories(rawrxd_x1111_hotpatch PUBLIC ${CMAKE_SOURCE_DIR}/src)
    target_compile_options(rawrxd_x1111_hotpatch PRIVATE /EHsc /W4)
    target_link_libraries(rawrxd_x1111_hotpatch PUBLIC rawrxd_x1111 bcrypt)

    add_executable(x1111_kernel_test tests/x1111_kernel_test.cpp tests/x1111_abi_probe.asm)
    target_link_libraries(x1111_kernel_test PRIVATE rawrxd_x1111)
    add_executable(x1111_hotpatch_test tests/x1111_hotpatch_test.cpp)
    target_link_libraries(x1111_hotpatch_test PRIVATE rawrxd_x1111_hotpatch)
    add_executable(x1111_gguf_reconstruct tools/x1111_gguf_reconstruct.cpp)
    add_executable(x1115_direct_tensor_probe tools/x1115_direct_tensor_probe.cpp)
    target_link_libraries(x1111_gguf_reconstruct PRIVATE rawrxd_x1111)
    target_link_libraries(x1115_direct_tensor_probe PRIVATE rawrxd_x1111)
    foreach(_t x1111_kernel_test x1111_hotpatch_test x1111_gguf_reconstruct x1115_direct_tensor_probe)
        target_compile_options(${_t} PRIVATE $<$<COMPILE_LANGUAGE:CXX>:/EHsc /W4>)
        target_link_options(${_t} PRIVATE /INCREMENTAL:NO)
        set_target_properties(${_t} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    endforeach()
    add_test(NAME x1111_kernel_test COMMAND x1111_kernel_test)
    add_test(NAME x1111_hotpatch_test COMMAND x1111_hotpatch_test)
    add_test(NAME x1111_real_model_test COMMAND x1111_hotpatch_test ${CMAKE_SOURCE_DIR}/models/tinyllama.gguf 201)
    set_tests_properties(x1111_kernel_test x1111_hotpatch_test x1111_real_model_test
        PROPERTIES LABELS x1111 TIMEOUT 300 SKIP_RETURN_CODE 77)
endif()

# Genesis native x64 MASM runtime. Every module under src/asm/genesis is wired
# explicitly; configuration fails if a module is missing or left unwired.
if(MSVC AND CMAKE_SIZEOF_VOID_P EQUAL 8)
    enable_testing()
    set(_genesis_dir ${CMAKE_SOURCE_DIR}/src/asm/genesis)
    set(_genesis_run ${CMAKE_BINARY_DIR}/genesis_run)
    set(_genesis_out ${CMAKE_BINARY_DIR}/genesis)

    set(_genesis_core_mods
        genesis_core genesis_runtime genesis_learn genesis_csr_ramf genesis_persist
        genesis_query_certify genesis_query_response genesis_unified_bridge genesis_generation
        genesis_projection genesis_unified_sync genesis_print_bridge genesis_conv
        genesis_creative genesis_creative_property genesis_exec_graph genesis_sparse_indexer
        genesis_ramf_v4 genesis_b009_adapter genesis_curriculum genesis_batch01_context
        ds001_veh adapter registry
        genesis_creative_dispatch genesis_scene genesis_creative_memory genesis_geometry
        genesis_spatial genesis_svg genesis_html genesis_animation genesis_visual_verify)
    set(_gcf_mods
        gcf_state gcf_ramf gcf_stream gcf_novelty gcf_curiosity gcf_gap gcf_associate
        gcf_abstract gcf_contradiction gcf_reliability gcf_belief gcf_consolidate
        gcf_hypothesis gcf_skill gcf_budget gcf_evaluate gcf_dispatch gcf_acceptance)
    set(_genesis_exe_mods genesis_main genesis_cert_harness test_creative_codec rawr gcf_state_accept)
    set(_genesis_cand_mods
        B001_validate B002_crc B003_publish B004_rollback B005_recovery
        B006_version B007_equivalence B008_snapshot B010_modes B011_abi
        B012_registry B013_discovery B014_invoke B016_identity B017_change
        B018_generation B019_concept B020_degree B021_symbol B022_lines
        B023_diagnostic B024_edit B025_counterexample B026_skill B027_transfer
        B028_regression B029_checkpoint B030_acceptance B034_candidate_score B062_hash
        B063_equal)

    set(_genesis_all_mods ${_genesis_core_mods} ${_gcf_mods} ${_genesis_exe_mods} genesis_beaconism_bridge)
    file(GLOB _genesis_present RELATIVE ${_genesis_dir} ${_genesis_dir}/*.asm)
    foreach(_g IN LISTS _genesis_present)
        string(REGEX REPLACE "\\.asm$" "" _g "${_g}")
        if(NOT _g IN_LIST _genesis_all_mods)
            message(FATAL_ERROR "Genesis module ${_g}.asm is not wired into the root build")
        endif()
    endforeach()
    file(GLOB _genesis_present RELATIVE ${_genesis_dir}/candidates ${_genesis_dir}/candidates/*.asm)
    foreach(_g IN LISTS _genesis_present)
        string(REGEX REPLACE "\\.asm$" "" _g "${_g}")
        if(NOT _g IN_LIST _genesis_cand_mods)
            message(FATAL_ERROR "Genesis candidate ${_g}.asm is not wired into the root build")
        endif()
    endforeach()

    set(_genesis_sources)
    foreach(_g IN LISTS _genesis_core_mods)
        list(APPEND _genesis_sources ${_genesis_dir}/${_g}.asm)
    endforeach()
    foreach(_g IN LISTS _genesis_cand_mods)
        list(APPEND _genesis_sources ${_genesis_dir}/candidates/${_g}.asm)
    endforeach()
    set(_gcf_sources)
    foreach(_g IN LISTS _gcf_mods)
        list(APPEND _gcf_sources ${_genesis_dir}/${_g}.asm)
    endforeach()
    foreach(_src IN LISTS _genesis_sources _gcf_sources)
        if(NOT EXISTS "${_src}")
            message(FATAL_ERROR "Missing Genesis source ${_src}")
        endif()
    endforeach()

    function(_genesis_asm target)
        set_source_files_properties(${ARGN} PROPERTIES LANGUAGE ASM_MASM)
        target_include_directories(${target} PRIVATE ${_genesis_dir})
        target_compile_options(${target} PRIVATE /W3 /WX)
        set_target_properties(${target} PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${_genesis_out}"
            ARCHIVE_OUTPUT_DIRECTORY "${_genesis_out}")
    endfunction()

    function(_genesis_exe target src)
        add_executable(${target} ${src})
        _genesis_asm(${target} ${src})
        target_link_libraries(${target} PRIVATE ${ARGN} rawrxd_genesis kernel32.lib)
        set_target_properties(${target} PROPERTIES
            LINKER_LANGUAGE CXX
            LINK_FLAGS "/MACHINE:X64 /SUBSYSTEM:CONSOLE /ENTRY:mainCRTStartup /NODEFAULTLIB /INCREMENTAL:NO /STACK:8388608,1048576")
        set_property(GLOBAL APPEND PROPERTY GENESIS_TARGETS ${target})
    endfunction()

    function(_genesis_test name target)
        add_test(NAME ${name} COMMAND ${target} ${ARGN} WORKING_DIRECTORY ${_genesis_run})
        set_tests_properties(${name} PROPERTIES LABELS genesis TIMEOUT 120 RESOURCE_LOCK genesis_run)
    endfunction()

    add_library(rawrxd_genesis STATIC ${_genesis_sources})
    _genesis_asm(rawrxd_genesis ${_genesis_sources})
    add_library(rawrxd_gcf STATIC ${_gcf_sources})
    _genesis_asm(rawrxd_gcf ${_gcf_sources})

    # Recovered Genesis V3 engines plus their freestanding command-line layer.
    set(_gv3_dir ${_genesis_dir}/v3)
    set(_gv3_mods
        genesis_abstraction genesis_adaptive genesis_causal genesis_cognitive_dispatch
        genesis_compose genesis_depth genesis_dev_codegen genesis_epistemic_persist
        genesis_executive genesis_expression genesis_finish genesis_frontier_b01
        genesis_frontier_b02 genesis_frontier_b03 genesis_frontier_b04 genesis_inquiry
        genesis_intelligence genesis_language genesis_ngram genesis_semantics
        genesis_side_tables genesis_skill_dispatch genesis_skill_ramf genesis_skill_registry
        genesis_state genesis_truth genesis_unified gv3_rt gv3_native)
    set(_gv3_hosts
        genesis_closure_test genesis_frontier_b01_test genesis_frontier_b02_test genesis_frontier_b03_test
        genesis_frontier_b04_test genesis_epistemic_persist_harness genesis_side_tables_harness test_revision)
    # test_generated is assembled by tests/genesis_v3_test.py against freshly emitted code.
    set(_gv3_all ${_gv3_mods} ${_gv3_hosts} test_generated)
    file(GLOB _gv3_present RELATIVE ${_gv3_dir} ${_gv3_dir}/*.asm)
    foreach(_g IN LISTS _gv3_present)
        string(REGEX REPLACE "\\.asm$" "" _g "${_g}")
        if(NOT _g IN_LIST _gv3_all)
            message(FATAL_ERROR "Genesis V3 module ${_g}.asm is not wired into the root build")
        endif()
    endforeach()
    set(_gv3_sources)
    foreach(_g IN LISTS _gv3_mods)
        if(NOT EXISTS "${_gv3_dir}/${_g}.asm")
            message(FATAL_ERROR "Missing Genesis V3 source ${_g}.asm")
        endif()
        list(APPEND _gv3_sources ${_gv3_dir}/${_g}.asm)
    endforeach()
    set(_gv3_c ${_gv3_dir}/gv3_util.c ${_gv3_dir}/gv3_eval.c ${_gv3_dir}/gv3_ingest.c ${_gv3_dir}/gv3_cli.c ${_gv3_dir}/gv3_sha.c ${_gv3_dir}/gv3_ramf.c ${_gv3_dir}/gv3_engine.c ${_gv3_dir}/gv3_gen.c ${_gv3_dir}/gv3_decide.c ${_gv3_dir}/gv3_lang.c ${_gv3_dir}/gv3_mind.c ${_gv3_dir}/gv3_mindx.c ${_gv3_dir}/gv3_media.c ${_gv3_dir}/gv3_structure.c ${_gv3_dir}/gv3_structure_ext.c ${_gv3_dir}/gv3_structure_storage.c ${_gv3_dir}/gv3_task.c ${_gv3_dir}/gv3_semantic_ir.c ${_gv3_dir}/gv3_grammar.c ${_gv3_dir}/gv3_bind.c ${_gv3_dir}/gv3_compose.c ${_gv3_dir}/gv3_constraints.c ${_gv3_dir}/gv3_induction.c ${_gv3_dir}/gv3_transfer.c ${_gv3_dir}/gv3_knowledge.c ${_gv3_dir}/gv3_generate.c ${_gv3_dir}/gv3_ast.c ${_gv3_dir}/gv3_program_ir.c ${_gv3_dir}/gv3_repository.c ${_gv3_dir}/gv3_synthesis.c ${_gv3_dir}/gv3_vision_ir.c ${_gv3_dir}/gv3_texture.c ${_gv3_dir}/gv3_uvtex.c ${_gv3_dir}/gv3_verify.c ${_gv3_dir}/gv3_eval_adapter.c ${_gv3_dir}/gv3_acquire.c ${_gv3_dir}/gv3_telem.c ${_gv3_dir}/gv3_domain.c ${_gv3_dir}/gv3_error_model.c ${_gv3_dir}/gv3_trace_compare.c ${_gv3_dir}/gv3_credit.c ${_gv3_dir}/gv3_rule_revision.c ${_gv3_dir}/gv3_transfer_verify.c ${_gv3_dir}/gv3_skill_memory.c ${_gv3_dir}/gv3_regression.c ${_gv3_dir}/gv3_gap_report.c ${_gv3_dir}/gv3_correct.c ${_gv3_dir}/gv3_context.c ${_gv3_dir}/gv3_context_cfg.c ${_gv3_dir}/gv3_py_synth.c ${_gv3_dir}/gv3_unified_ask.c ${_gv3_dir}/gv3_tensor_semantics.c ${_gv3_dir}/gv3_behavior_extract.c ${_gv3_dir}/gv3_concept_extract.c ${_gv3_dir}/gv3_rule_extract.c ${_gv3_dir}/gv3_algorithm_extract.c ${_gv3_dir}/gv3_capability_diff.c ${_gv3_dir}/gv3_knowledge_merge.c ${_gv3_dir}/gv3_digest_compress.c ${_gv3_dir}/gv3_digest_verify.c ${_gv3_dir}/gv3_digest_receipt.c ${_gv3_dir}/gv3_digest.c ${_gv3_dir}/gv3_compress.c ${_gv3_dir}/gv3_undigest.c ${_gv3_dir}/gv3_retrieve.c ${_gv3_dir}/gv3_run.c ${_gv3_dir}/gv3_learn.c ${_gv3_dir}/gv3_formula_induction.c ${_gv3_dir}/gv3_formula_induction_dynamic.c ${_gv3_dir}/gv3_parallel.c ${_gv3_dir}/gv3_session_state.c ${_gv3_dir}/gv3_shared_intelligence.c ${_gv3_dir}/gv3_parallel_mind.c ${_gv3_dir}/gv3_media_ask.c ${_gv3_dir}/gv3_program_ask.c ${_gv3_dir}/gv3_collective.c ${_gv3_dir}/gv3_conflict.c ${_gv3_dir}/gv3_synth_oo.c ${_gv3_dir}/gv3_art_spec.c ${_gv3_dir}/gv3_art_compose.c ${_gv3_dir}/gv3_diag.c ${_gv3_dir}/gv3_synth_flow.c ${_gv3_dir}/gv3_synth_ds.c ${_gv3_dir}/gv3_synth_mod.c ${_gv3_dir}/gv3_emit_lang.c ${_gv3_dir}/gv3_scene.c ${_gv3_dir}/gv3_shape.c ${_gv3_dir}/gv3_noise.c ${_gv3_dir}/gv3_sem_understand.c ${_gv3_dir}/gv3_recur_reason.c ${_gv3_dir}/gv3_science.c ${_gv3_dir}/gv3_repo_sem.c ${_gv3_dir}/gv3_algo_induce.c ${_gv3_dir}/gv3_app_synth.c ${_gv3_dir}/gv3_xlate.c ${_gv3_dir}/gv3_light.c ${_gv3_dir}/gv3_material.c ${_gv3_dir}/gv3_relate.c ${_gv3_dir}/gv3_causal.c ${_gv3_dir}/gv3_cx_solve.c ${_gv3_dir}/gv3_xfer_apply.c ${_gv3_dir}/gv3_hex_prog.c ${_gv3_dir}/gv3_aixd_ir.c ${_gv3_dir}/gv3_lang_hlsl.c ${_gv3_dir}/gv3_lang_masm.c ${_gv3_dir}/gv3_lang_c.c ${_gv3_dir}/gv3_lang_cpp.c ${_gv3_dir}/gv3_lang_rust.c ${_gv3_dir}/gv3_lang_py.c ${_gv3_dir}/gv3_lang_js.c ${_gv3_dir}/gv3_lang_ts.c ${_gv3_dir}/gv3_lang_cs.c ${_gv3_dir}/gv3_lang_java.c)
    # GMG links existing foundation interfaces. Skip any source a foundation owner already appended.
    foreach(_gmg_leaf gv3_gmg.c gv3_sem_primitives.c gv3_sem_compose.c gv3_sem_canonical.c gv3_sem_dimensions.c gv3_sem_retention.c gv3_sem_reconstruct.c gv3_sem_expand.c gv3_sem_constraints.c gv3_sem_index.c gv3_sem_verify.c gv3_1111x.c gv3_anag_recon.c gv3_self_eval.c gv3_visual_eval.c)
        set(_gmg_path ${_gv3_dir}/${_gmg_leaf})
        if(EXISTS "${_gmg_path}" AND NOT _gmg_path IN_LIST _gv3_c)
            list(APPEND _gv3_c ${_gmg_path})
        endif()
    endforeach()
    # Product quantity/equals conversion records used by --learn/--ask and --mind.
    foreach(_beh_leaf gv3_model_behavior.c gv3_prog_intel.c gv3_discover.c gv3_objective.c gv3_mechanism_ir.c gv3_ide_parity.c)
        set(_beh_path ${_gv3_dir}/${_beh_leaf})
        if(EXISTS "${_beh_path}" AND NOT _beh_path IN_LIST _gv3_c)
            list(APPEND _gv3_c ${_beh_path})
        endif()
    endforeach()
    # RAG over Ollama model stores + independent transformation synthesis & multi-file reasoning.
    foreach(_rag_xform_leaf gv3_ollama_rag.c gv3_xform.c gv3_rcad.c gv3_retention_ledger.c gv3_bridge.c gv3_sem_facts.c)
        set(_rag_xform_path ${_gv3_dir}/${_rag_xform_leaf})
        if(EXISTS "${_rag_xform_path}" AND NOT _rag_xform_path IN_LIST _gv3_c)
            list(APPEND _gv3_c ${_rag_xform_path})
        endif()
    endforeach()
    foreach(_qty_leaf gv3_qty.c gv3_know.c gv3_reverse.c gv3_gurre.c gv3_compat.c gv3_guuru.c gv3_plan.c gv3_logic.c gv3_ctrl.c gv3_ctrl_cli.c gv3_mm_image.c gv3_mm_audio.c gv3_mm_video.c gv3_mm_xfer.c)
        set(_qty_path ${_gv3_dir}/${_qty_leaf})
        if(EXISTS "${_qty_path}" AND NOT _qty_path IN_LIST _gv3_c)
            list(APPEND _gv3_c ${_qty_path})
        endif()
    endforeach()
    # GNUT is additive. Existing gv3_lang_* frontends stay in _gv3_c.
    foreach(_gnut_leaf gv3_lang_synth.c gv3_native_bundle.c gv3_gnut.c gv3_gnut_rust.c gv3_gnut_ts.c)
        set(_gnut_path ${_gv3_dir}/${_gnut_leaf})
        if(EXISTS "${_gnut_path}" AND NOT _gnut_path IN_LIST _gv3_c)
            list(APPEND _gv3_c ${_gnut_path})
        endif()
    endforeach()
    # Wave 1 scoring, live conversation, SVG, Dungeon Master and GPWR stay additive.
    foreach(_w1_leaf gv3_qscore.c gv3_qscore_hist.c gv3_live.c gv3_live_asr.c gv3_live_vad.c gv3_live_synth.c gv3_svg_gen.c gv3_svg_eval.c gv3_dm.c gv3_gpwr.c gv3_hex_session.c gv3_mind_w1.c)
        set(_w1_path ${_gv3_dir}/${_w1_leaf})
        if(EXISTS "${_w1_path}" AND NOT _w1_path IN_LIST _gv3_c)
            list(APPEND _gv3_c ${_w1_path})
        endif()
    endforeach()
    # GPPR geometry, materials, and CPU renderer stay additive to GPWR.
    foreach(_gppr_leaf gv3_gppr_geom.c gv3_gppr_geom_call.c gv3_gppr_mat.c gv3_gppr_render.c gv3_gppr.c)
        set(_gppr_path ${_gv3_dir}/${_gppr_leaf})
        if(EXISTS "${_gppr_path}" AND NOT _gppr_path IN_LIST _gv3_c)
            list(APPEND _gv3_c ${_gppr_path})
        endif()
    endforeach()
    # BigDaddyG2, HexMag 300, CORE6 and GMCE stay additive. Harnesses are excluded.
    foreach(_bd_leaf
            gv3_bd_inventory.c gv3_bd_dedup.c gv3_bd_docs.c gv3_bd_source.c
            gv3_bd_model.c gv3_bd_mm.c gv3_bd_retrieve.c gv3_bd_abstract.c
            gv3_bd_ramf.c gv3_bd_fabric.c gv3_bd_mind.c gv3_bd_eval.c
            gv3_gmce.c gv3_gmce_r.c gv3_bdg_core.c gv3_hexmag300.c gv3_mind_int.c)
        set(_bd_path ${_gv3_dir}/${_bd_leaf})
        if(EXISTS "${_bd_path}" AND NOT _bd_path IN_LIST _gv3_c)
            list(APPEND _gv3_c ${_bd_path})
        endif()
    endforeach()
    foreach(_hm3_leaf hexmag300_core.asm hexmag300_registry.asm hexmag300_beacon.asm
                     hexmag300_relay.asm hexmag300_verify.asm hexmag300_retain.asm
                     hexmag300_pool.asm)
        set(_hm3_path ${CMAKE_SOURCE_DIR}/src/asm/hexmag300/${_hm3_leaf})
        if(EXISTS "${_hm3_path}" AND NOT _hm3_path IN_LIST _gv3_sources)
            list(APPEND _gv3_sources ${_hm3_path})
        endif()
    endforeach()
    # Kernel32 Fabric subset for BD10. fabric_integrity.asm stays out so genesis
    # does not pull bcrypt.
    foreach(_fab_leaf fabric_physical.asm fabric_paging.asm fabric_residency.asm
                     fabric_shard_table.asm fabric_core.asm fabric_runtime.asm
                     fabric_model.asm fabric_forward.asm fabric_ops.asm
                     fabric_quant.asm fabric_pool.asm)
        set(_fab_path ${CMAKE_SOURCE_DIR}/src/fabric/${_fab_leaf})
        if(EXISTS "${_fab_path}" AND NOT _fab_path IN_LIST _gv3_sources)
            list(APPEND _gv3_sources ${_fab_path})
        endif()
    endforeach()
    add_library(rawrxd_genesis_v3 STATIC ${_gv3_sources} ${_gv3_c})
    set_source_files_properties(${_gv3_sources} PROPERTIES LANGUAGE ASM_MASM)
    target_include_directories(rawrxd_genesis_v3 PRIVATE ${_gv3_dir} ${_genesis_dir}
        ${CMAKE_SOURCE_DIR}/src/asm/hexmag300 ${CMAKE_SOURCE_DIR}/src/fabric)
    target_compile_options(rawrxd_genesis_v3 PRIVATE /W3 /WX
        $<$<COMPILE_LANGUAGE:C>:/O2 /GS- /Gs1000000 /Zl>)
    target_compile_definitions(rawrxd_genesis_v3 PRIVATE GV3_RT_HAS_MEM=1)
    set_target_properties(rawrxd_genesis_v3 PROPERTIES
        ARCHIVE_OUTPUT_DIRECTORY "${_genesis_out}")

    # Link every library module into one image so no unresolved symbol hides.
    add_library(rawrxd_genesis_ext SHARED ${_genesis_sources} ${_gcf_sources})
    _genesis_asm(rawrxd_genesis_ext ${_genesis_sources} ${_gcf_sources})
    target_link_libraries(rawrxd_genesis_ext PRIVATE kernel32.lib)
    set_target_properties(rawrxd_genesis_ext PROPERTIES
        LINKER_LANGUAGE CXX
        LINK_FLAGS "/MACHINE:X64 /NOENTRY /NODEFAULTLIB /INCREMENTAL:NO")

    file(MAKE_DIRECTORY ${_genesis_run}/build/genesis)
    foreach(_fx gcd_corpus.txt veltrin_corpus.txt genesis_concepts.txt sg002_witness.txt sg002_heldout.txt)
        configure_file(${_genesis_dir}/fixtures/${_fx} ${_genesis_run}/acceptance/runtime/${_fx} COPYONLY)
    endforeach()
    configure_file(${_genesis_dir}/fixtures/gcf_positive_fixture.txt ${_genesis_run}/acceptance/gcf_positive_fixture.txt COPYONLY)
    configure_file(${_genesis_dir}/fixtures/gc01_learn.txt ${_genesis_run}/gc01_learn.txt COPYONLY)

    _genesis_exe(genesis ${_genesis_dir}/genesis_main.asm rawrxd_genesis_v3)

    foreach(_t IN LISTS _gv3_hosts)
        _genesis_exe(${_t} ${_gv3_dir}/${_t}.asm rawrxd_genesis_v3)
        target_include_directories(${_t} BEFORE PRIVATE ${_gv3_dir})
        _genesis_test(${_t} ${_t})
    endforeach()
    add_library(rawrxd_genesis_v3_api SHARED ${_gv3_dir}/gv3_api.def ${_gv3_dir}/gv3_rt.asm)
    _genesis_asm(rawrxd_genesis_v3_api ${_gv3_dir}/gv3_rt.asm)
    target_link_libraries(rawrxd_genesis_v3_api PRIVATE rawrxd_genesis_v3 kernel32.lib)
    set_target_properties(rawrxd_genesis_v3_api PROPERTIES
        LINKER_LANGUAGE CXX
        LINK_FLAGS "/MACHINE:X64 /NOENTRY /NODEFAULTLIB /INCREMENTAL:NO")
    _genesis_test(genesis_cli genesis --learn acceptance/runtime/sg002_witness.txt --prove "is-a sparrow animal" --verify --inspect --certify)
    set_tests_properties(genesis_cli PROPERTIES PASS_REGULAR_EXPRESSION "RESULT_CLASS=2.*Genesis pipeline completed cleanly")

    _genesis_exe(genesis_conversation_accept ${CMAKE_SOURCE_DIR}/genesis_conversation_accept.asm rawrxd_genesis_v3)
    _genesis_test(genesis_conversation_accept genesis_conversation_accept)
    _genesis_exe(genesis_cert_harness ${_genesis_dir}/genesis_cert_harness.asm)
    _genesis_test(genesis_cert_harness genesis_cert_harness)
    _genesis_exe(genesis_creative_codec_test ${_genesis_dir}/test_creative_codec.asm)
    _genesis_test(genesis_creative_codec_test genesis_creative_codec_test)
    _genesis_exe(genesis_rawr ${_genesis_dir}/rawr.asm)
    _genesis_test(genesis_rawr genesis_rawr run genesis "list your skills")
    set_tests_properties(genesis_rawr PROPERTIES PASS_REGULAR_EXPRESSION "GwsCountFailures.*RAWR_DONE" FAIL_REGULAR_EXPRESSION "FAIL")
    _genesis_exe(genesis_gcf_accept ${_genesis_dir}/gcf_state_accept.asm rawrxd_gcf)
    _genesis_test(genesis_gcf_accept genesis_gcf_accept)

    foreach(_t genesis_sg002_acceptance genesis_curriculum_acceptance genesis_query_response_acceptance
               genesis_projection_acceptance genesis_projection_transaction_acceptance
               genesis_unified_sync_acceptance genesis_generation_persistence_acceptance
               genesis_restart_writer genesis_restart_reader)
        _genesis_exe(${_t} ${CMAKE_SOURCE_DIR}/tests/${_t}.asm)
        _genesis_test(${_t} ${_t})
    endforeach()
    set_tests_properties(genesis_restart_writer PROPERTIES FIXTURES_SETUP genesis_restart)
    set_tests_properties(genesis_restart_reader PROPERTIES FIXTURES_REQUIRED genesis_restart)

    find_program(RAWRXD_GENESIS_POWERSHELL NAMES pwsh powershell)
    if(NOT RAWRXD_GENESIS_POWERSHELL)
        message(FATAL_ERROR "PowerShell is required for the Genesis dependency check")
    endif()
    add_test(NAME genesis_dependency_check COMMAND ${RAWRXD_GENESIS_POWERSHELL} -NoProfile -ExecutionPolicy Bypass
        -File ${CMAKE_SOURCE_DIR}/tests/genesis_dependency_check.ps1 -Directory $<TARGET_FILE_DIR:genesis>)
    set_tests_properties(genesis_dependency_check PROPERTIES LABELS genesis TIMEOUT 120)
    find_package(Python3 COMPONENTS Interpreter REQUIRED)
    add_test(NAME genesis_abi_check COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/masm_abi_check.py
        "src/asm/genesis/*.asm" "src/asm/genesis/candidates/*.asm" "src/asm/genesis/v3/*.asm" "tests/genesis_*.asm"
        genesis_conversation_accept.asm "src/fabric/*.asm")
    set_tests_properties(genesis_abi_check PROPERTIES LABELS genesis TIMEOUT 120 WORKING_DIRECTORY ${CMAKE_SOURCE_DIR})
    add_test(NAME genesis_sg002_oracle COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/genesis_sg002_oracle.py
        $<TARGET_FILE:genesis> ${_genesis_run}/sg002_oracle)
    add_test(NAME genesis_v3_engines COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/genesis_v3_engines.py
        $<TARGET_FILE:rawrxd_genesis_v3_api> ${_genesis_run}/v3_engines)
    set_tests_properties(genesis_sg002_oracle genesis_v3_engines PROPERTIES LABELS genesis TIMEOUT 300)
    add_test(NAME genesis_language_gates COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/agentic/genesis_language_gates.py
        $<TARGET_FILE:genesis> $<TARGET_FILE:rawrxd_genesis_v3_api> ${_genesis_run}/language_gates)
    set_tests_properties(genesis_language_gates PROPERTIES LABELS genesis TIMEOUT 300)
    get_filename_component(_gv3_tools "${CMAKE_ASM_MASM_COMPILER}" DIRECTORY)
    find_library(RAWRXD_GENESIS_KERNEL32 kernel32)
    if(NOT RAWRXD_GENESIS_KERNEL32)
        message(FATAL_ERROR "kernel32.lib is required for the Genesis synthesis tests")
    endif()
    foreach(_s expr synth snapshot ingest repo e2e ramf engine durable session)
        add_test(NAME genesis_v3_${_s} COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/genesis_v3_test.py
            ${_s} $<TARGET_FILE:genesis> ${_genesis_run} ${CMAKE_SOURCE_DIR}
            ${_gv3_tools}/ml64.exe ${_gv3_tools}/link.exe ${RAWRXD_GENESIS_KERNEL32})
        set_tests_properties(genesis_v3_${_s} PROPERTIES LABELS genesis TIMEOUT 300)
    endforeach()
    set_tests_properties(genesis_v3_repo PROPERTIES TIMEOUT 3600)

    # The beaconism bridge adapts the C++ Deep2 residency scheduler, so this one
    # target links the C++ runtime and is kept out of the zero-CRT output directory.
    add_executable(genesis_beaconism_bridge_test
        ${CMAKE_SOURCE_DIR}/tests/genesis_beaconism_bridge_test.cpp
        ${CMAKE_SOURCE_DIR}/src/deep2/beaconism_residency.cpp
        ${_genesis_dir}/genesis_beaconism_bridge.asm)
    set_source_files_properties(${_genesis_dir}/genesis_beaconism_bridge.asm PROPERTIES LANGUAGE ASM_MASM COMPILE_OPTIONS "/W3;/WX")
    target_include_directories(genesis_beaconism_bridge_test PRIVATE ${CMAKE_SOURCE_DIR}/src ${_genesis_dir})
    target_link_libraries(genesis_beaconism_bridge_test PRIVATE rawrxd_genesis kernel32.lib)
    _genesis_test(genesis_beaconism_bridge_test genesis_beaconism_bridge_test)

    get_property(_genesis_targets GLOBAL PROPERTY GENESIS_TARGETS)
    add_custom_target(genesis_tests DEPENDS rawrxd_genesis_ext rawrxd_genesis_v3_api genesis_beaconism_bridge_test ${_genesis_targets})
endif()

# ============================================================
# 64-BIT ARCHITECTURE ENFORCEMENT
# ============================================================
# RawrXD Agentic IDE is x64-ONLY. All dependencies (Qt, GGML, Vulkan)
# are compiled as 64-bit. No 32-bit (x86) support or fallback.
# See: 64BIT_DEPENDENCY_AUDIT.md and DLL_DISTRIBUTION_PACKAGE.md

# Validate 64-bit configuration (generator/platform must be set externally, e.g. -A x64 for VS)
if(MSVC)
    if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
        message(FATAL_ERROR "CRITICAL: This project requires 64-bit (x64) configuration. CMAKE_SIZEOF_VOID_P = ${CMAKE_SIZEOF_VOID_P}. Configure with -A x64 for Visual Studio generators.")
    endif()
    message(STATUS "64-bit configuration validated: pointer size = ${CMAKE_SIZEOF_VOID_P}")
endif()

# Pin MSVC runtime for deterministic builds - ALWAYS use /MD (dynamic CRT)
# This ensures all DLLs link against the same MSVC runtime DLL
if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>DLL")
    # Force /MD for all targets to prevent CRT mismatch
    add_compile_options(
        $<$<CONFIG:Debug>:/MDd>
        $<$<CONFIG:Release>:/MD>
        $<$<CONFIG:RelWithDebInfo>:/MD>
        $<$<CONFIG:MinSizeRel>:/MD>
    )
endif()

# ============================================================
# SECURITY HARDENING - Compiler & Linker Flags
# ============================================================
# Enable production hardening by default. Can be disabled with -DRAWRXD_ENABLE_HARDENING=OFF
option(RAWRXD_ENABLE_HARDENING "Enable production security hardening (compiler/linker flags)" ON)

if(RAWRXD_ENABLE_HARDENING)
    message(STATUS "Security hardening ENABLED")

    # Detect whether the active linker is Microsoft link.exe.  link.exe does not
    # understand GNU ld-style flags such as -z/--no-copy-dt-needed-entries and
    # fails with "unsupported linker flags".  A tree can be configured with a
    # MINGW/UNIX compiler (so the GNU branch below is selected) while still
    # resolving CMAKE_LINKER to link.exe; in that case the GNU *link* options
    # must be suppressed so the acceptance executables can link.
    set(_rawrxd_linker_is_msvc FALSE)
    if(CMAKE_LINKER MATCHES "link\\.exe$" OR CMAKE_LINKER MATCHES "link\\.exe\\b")
        set(_rawrxd_linker_is_msvc TRUE)
    endif()

    if(MSVC)
        # MSVC Security Hardening Flags
        # COMPILE-TIME options below. /DYNAMICBASE, /NXCOMPAT and /HIGHENTROPYVA
        # are LINKER-only: MSVC rejects them as compile arguments with D8021
        # ("invalid numeric argument"), so they live in add_link_options() only.
        # /GS - Buffer Security Check (stack cookie)
        # /guard:cf - Control Flow Guard (CFG)
        # /guard:ehcont - EH Continuation metadata
        # /VOLATILE:ISO - ISO C++ volatile semantics (stronger than MSVC default)
        # /W4 - Warning Level 4 (per-target /WX is opt-in, see rawrxd_security)
        # /Zc:strictStrings - Strict string literal typing (read-only literals)
        # /Zc:throwingNew - Standard-conforming operator new
        # /permissive- - Standards conformance mode
        # NOTE: no /SDL. On this toolchain (VS2022 19.44 + Ninja/Makefiles
        # generators) /SDL is rejected per-file with D9002 "ignoring unknown
        # option", which is noise plus a false sense of hardening. The concrete
        # guarantees we need - /GS, /guard:cf, /guard:ehcont, conformance - are
        # applied explicitly above instead of the SDL bundle.
        add_compile_options(
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:/GS>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:/guard:cf>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:/guard:ehcont>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:/VOLATILE:ISO>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:/W4>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:/Zc:strictStrings>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:/Zc:throwingNew>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:/permissive->
        )

        add_link_options(
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:/DYNAMICBASE>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:/NXCOMPAT>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:/HIGHENTROPYVA>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:/guard:cf>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:/guard:ehcont>
        )
        
        # Define security hardening macros
        add_compile_definitions(
            RAWRXD_HARDENING=1
            _FORTIFY_SOURCE=2
            FORTIFY_SOURCE=2
        )
        
    elseif(MINGW OR UNIX)
        # GCC/Clang Security Hardening Flags
        # -fstack-protector-strong - Stack smashing protector (strong)
        # -fstack-clash-protection - Stack clash protection
        # -fcf-protection=full - Control Flow Integrity (CET)
        # -D_FORTIFY_SOURCE=2 - Fortify source (buffer overflow detection)
        # -fPIE - Position Independent Executable
        # -pie - Link as PIE
        # -Wl,-z,relro - Read-only relocations (RELRO)
        # -Wl,-z,now - Immediate binding (BIND_NOW)
        # -Wl,-z,noexecstack - Non-executable stack
        # -fno-plt - Disable PLT for performance/security
        # -Wformat -Wformat-security - Format string warnings
        # -Werror=format-security - Treat format security as error
        # -Wall -Wextra -Wpedantic - Comprehensive warnings
        # -Wconversion -Wsign-conversion - Implicit conversion warnings
        # -Wnull-dereference - Null pointer dereference warnings
        # -Warray-bounds - Array bounds warnings
        # -Wstringop-overflow - String operation overflow warnings
        # -Walloc-zero - Zero-size allocation warnings
        
        add_compile_options(
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-fstack-protector-strong>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-fstack-clash-protection>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-fcf-protection=full>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-D_FORTIFY_SOURCE=2>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-fPIE>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wformat>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wformat-security>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Werror=format-security>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wall>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wextra>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wpedantic>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wconversion>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wsign-conversion>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wnull-dereference>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Warray-bounds>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wstringop-overflow>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Walloc-zero>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wimplicit-fallthrough>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wshadow>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wduplicated-cond>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wduplicated-branches>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wlogical-op>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wrestrict>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wnull-dereference>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wdouble-promotion>
            $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wformat=2>
        )
        
        # GNU ld-style link hardening.  Suppressed when the active linker is
        # MSVC link.exe, which rejects -z / --no-copy-dt-needed-entries.
        # Also suppressed on Windows PE builds (any compiler), since PE format
        # does not support GNU ld -z relro/now/noexecstack or
        # --no-copy-dt-needed-entries; lld-link rejects them as unknown.
        if(NOT _rawrxd_linker_is_msvc AND NOT WIN32)
            add_link_options(
                $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-fPIE>
                $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-pie>
                $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wl,-z,relro>
                $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wl,-z,now>
                $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wl,-z,noexecstack>
                $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-Wl,--no-copy-dt-needed-entries>
                $<$<CONFIG:Release,RelWithDebInfo,MinSizeRel>:-fno-plt>
            )
        endif()
        
        add_compile_definitions(
            RAWRXD_HARDENING=1
            _FORTIFY_SOURCE=2
            FORTIFY_SOURCE=2
        )
    endif()
    
    # Enable sanitizers in Debug builds (optional, requires -DRAWRXD_ENABLE_SANITIZERS=ON)
    option(RAWRXD_ENABLE_SANITIZERS "Enable Address/Thread/Undefined sanitizers in Debug builds" OFF)
    if(RAWRXD_ENABLE_SANITIZERS AND NOT MSVC)
        if(CMAKE_CXX_COMPILER_ID STREQUAL "Clang" OR CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
            add_compile_options(
                $<$<CONFIG:Debug>:-fsanitize=address>
                $<$<CONFIG:Debug>:-fsanitize=undefined>
                $<$<CONFIG:Debug>:-fno-omit-frame-pointer>
            )
            add_link_options(
                $<$<CONFIG:Debug>:-fsanitize=address>
                $<$<CONFIG:Debug>:-fsanitize=undefined>
            )
            message(STATUS "Sanitizers ENABLED for Debug builds (ASan + UBSan)")
        endif()
    elseif(RAWRXD_ENABLE_SANITIZERS AND MSVC)
        # MSVC AddressSanitizer (available in VS 2019 16.9+)
        add_compile_options($<$<CONFIG:Debug>:/fsanitize=address>)
        add_link_options($<$<CONFIG:Debug>:/fsanitize=address>)
        message(STATUS "MSVC AddressSanitizer ENABLED for Debug builds")
    endif()
    
else()
    message(STATUS "Security hardening DISABLED (RAWRXD_ENABLE_HARDENING=OFF)")
    add_compile_definitions(RAWRXD_HARDENING=0)
endif()

# Fabric-backed DeepSeek R1 / Kimi K2 reference runtime.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/fabric_infer_cli.cpp")
    add_library(fabric_infer STATIC
        src/fabric_infer/QuantKernels.cpp
        src/fabric_infer/GgufModel.cpp
        src/fabric_infer/Tokenizer.cpp
        src/fabric_infer/DeepseekRuntime.cpp)
    target_include_directories(fabric_infer PRIVATE ${CMAKE_SOURCE_DIR}/src/fabric_infer)
    target_link_libraries(fabric_infer PUBLIC rawrxd_fabric)
    add_executable(fabric_infer_cli tools/fabric_infer_cli.cpp)
    target_include_directories(fabric_infer_cli PRIVATE ${CMAKE_SOURCE_DIR}/src/fabric_infer)
    target_link_libraries(fabric_infer_cli PRIVATE fabric_infer)
    if(MSVC)
        foreach(_fi fabric_infer fabric_infer_cli)
            target_compile_options(${_fi} PRIVATE /EHsc /arch:AVX2 /utf-8)
            target_compile_definitions(${_fi} PRIVATE _CRT_SECURE_NO_WARNINGS)
        endforeach()
        add_executable(fabric_quant_test tests/fabric_quant_test.cpp)
        target_include_directories(fabric_quant_test PRIVATE ${CMAKE_SOURCE_DIR}/src/fabric_infer)
        target_link_libraries(fabric_quant_test PRIVATE fabric_infer)
        target_compile_options(fabric_quant_test PRIVATE /EHsc /arch:AVX2)
        add_test(NAME fabric_quant_test COMMAND fabric_quant_test)
        add_executable(fabric_ops_test tests/fabric_ops_test.cpp $<TARGET_OBJECTS:fabric_abi_probe>)
        target_include_directories(fabric_ops_test PRIVATE ${CMAKE_SOURCE_DIR}/src/fabric_infer)
        target_link_libraries(fabric_ops_test PRIVATE fabric_infer)
        target_compile_options(fabric_ops_test PRIVATE /EHsc /arch:AVX2)
        add_test(NAME fabric_ops_test COMMAND fabric_ops_test)
        add_executable(fabric_model_test tests/fabric_model_test.cpp)
        target_include_directories(fabric_model_test PRIVATE ${CMAKE_SOURCE_DIR}/src/fabric_infer)
        target_link_libraries(fabric_model_test PRIVATE fabric_infer)
        target_compile_options(fabric_model_test PRIVATE /EHsc /arch:AVX2 /utf-8)
        add_test(NAME fabric_model_test COMMAND fabric_model_test)
        add_executable(fabric_runtime_test tests/fabric_runtime_test.cpp)
        target_include_directories(fabric_runtime_test PRIVATE ${CMAKE_SOURCE_DIR}/src/fabric_infer)
        target_link_libraries(fabric_runtime_test PRIVATE fabric_infer)
        target_compile_options(fabric_runtime_test PRIVATE /EHsc /arch:AVX2 /utf-8)
        add_test(NAME fabric_runtime_test COMMAND fabric_runtime_test)
        add_executable(fabric_pool_test tests/fabric_pool_test.cpp)
        target_link_libraries(fabric_pool_test PRIVATE rawrxd_fabric)
        target_compile_options(fabric_pool_test PRIVATE /EHsc /utf-8)
        add_test(NAME fabric_pool_test COMMAND fabric_pool_test)
    endif()
endif()

# ============================================================
# PRODUCTION RELEASE OPTIMIZATION FLAGS
# ============================================================
# Enable LTO, whole program optimization, and aggressive inlining for Release builds
# These are set globally so all targets benefit without per-target duplication
option(RAWRXD_ENABLE_LTO "Enable Link Time Optimization (LTO) for Release builds" ON)

if(MSVC AND RAWRXD_ENABLE_LTO)
    # MSVC LTO: /GL (whole program optimization) + /LTCG (link-time code generation)
    # /Ob2 - Inline any suitable function
    # /Ot - Favor fast code
    # /Oy - Frame pointer omission (x86 only, implicit for x64)
    # /GF - String pooling
    # /Gy - Function-level linking
    set(CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE} /GL /Ob2 /Ot /GF /Gy /EHa")
    set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} /GL /Ob2 /Ot /GF /Gy")
    set(CMAKE_EXE_LINKER_FLAGS_RELEASE "${CMAKE_EXE_LINKER_FLAGS_RELEASE} /LTCG /OPT:REF /OPT:ICF")
    set(CMAKE_SHARED_LINKER_FLAGS_RELEASE "${CMAKE_SHARED_LINKER_FLAGS_RELEASE} /LTCG /OPT:REF /OPT:ICF")
    set(CMAKE_MODULE_LINKER_FLAGS_RELEASE "${CMAKE_MODULE_LINKER_FLAGS_RELEASE} /LTCG /OPT:REF /OPT:ICF")
    message(STATUS "MSVC LTO enabled: /GL /LTCG /OPT:REF /OPT:ICF")
elseif(MINGW OR UNIX)
    if(RAWRXD_ENABLE_LTO)
        # GCC/Clang LTO: -flto
        set(CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE} -flto -fwhole-program-vtables")
        set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} -flto -fwhole-program-vtables")
        set(CMAKE_EXE_LINKER_FLAGS_RELEASE "${CMAKE_EXE_LINKER_FLAGS_RELEASE} -flto -Wl,-O2")
        set(CMAKE_SHARED_LINKER_FLAGS_RELEASE "${CMAKE_SHARED_LINKER_FLAGS_RELEASE} -flto -Wl,-O2")
        set(CMAKE_MODULE_LINKER_FLAGS_RELEASE "${CMAKE_MODULE_LINKER_FLAGS_RELEASE} -flto -Wl,-O2")
        message(STATUS "GCC/Clang LTO enabled: -flto -Wl,-O2")
    endif()
endif()

# Disable C++ extensions for strict standard conformance
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_EXTENSIONS OFF)

# ============================================================
# STATIC ANALYSIS - Clang-Tidy Integration
# ============================================================
option(RAWRXD_ENABLE_CLANG_TIDY "Enable Clang-Tidy static analysis during build" OFF)

if(RAWRXD_ENABLE_CLANG_TIDY)
    find_program(CLANG_TIDY_EXE clang-tidy)
    if(CLANG_TIDY_EXE)
        message(STATUS "Clang-Tidy found: ${CLANG_TIDY_EXE}")
        set(CMAKE_CXX_CLANG_TIDY "${CLANG_TIDY_EXE};-config-file=${CMAKE_SOURCE_DIR}/.clang-tidy")
        set(CMAKE_C_CLANG_TIDY "${CLANG_TIDY_EXE};-config-file=${CMAKE_SOURCE_DIR}/.clang-tidy")
    else()
        message(WARNING "Clang-Tidy not found in PATH - static analysis disabled")
    endif()
endif()

# ============================================================
# CODE COVERAGE - gcov/llvm-cov Integration
# ============================================================
option(RAWRXD_ENABLE_COVERAGE "Enable code coverage instrumentation (GCC/Clang only)" OFF)

if(RAWRXD_ENABLE_COVERAGE AND NOT MSVC)
    set(CMAKE_CXX_FLAGS_DEBUG "${CMAKE_CXX_FLAGS_DEBUG} -fprofile-instr-generate -fcoverage-mapping")
    set(CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG} -fprofile-instr-generate -fcoverage-mapping")
    set(CMAKE_EXE_LINKER_FLAGS_DEBUG "${CMAKE_EXE_LINKER_FLAGS_DEBUG} -fprofile-instr-generate -fcoverage-mapping")
    set(CMAKE_SHARED_LINKER_FLAGS_DEBUG "${CMAKE_SHARED_LINKER_FLAGS_DEBUG} -fprofile-instr-generate -fcoverage-mapping")
    message(STATUS "Code coverage instrumentation enabled (Clang/LLVM)")
elseif(RAWRXD_ENABLE_COVERAGE AND MSVC)
    message(WARNING "Code coverage not yet supported for MSVC in this configuration")
endif()

# Detect compiler and set output directory suffix
if(MINGW)
    set(COMPILER_SUFFIX "mingw")
elseif(MSVC)
    set(COMPILER_SUFFIX "msvc")
else()
    set(COMPILER_SUFFIX "other")
endif()

# Build options
option(RAWRXD_BUILD_WIN32IDE "Build the native (Qt-free) Win32 IDE target" ON)
option(RAWRXD_NATIVE_IDE_EXT "Build separate tip_ext full-feature ExtensionHost Native target (does not alter slim Native)" OFF)
option(RAWRXD_BUILD_BENCHMARKS "Build benchmark executables" OFF)
option(RAWRXD_BUILD_TESTS "Build unit-test harnesses" OFF)
option(ENABLE_COPILOT "Enable Copilot streaming integration for Win32 IDE" OFF)
option(ENABLE_VULKAN "Enable Vulkan GPU acceleration" ON)
option(RAWRXD_BUILD_SECURITY_LIB "Build the rawrxd_security hardening library" ON)

# Force Windows SDK version that ships all required headers
set(CMAKE_SYSTEM_VERSION "10.0.22621.0")

# This project is 100% dependency-free, native MASM x64. No Qt6, no external
# dependencies beyond the Windows SDK and vendored nlohmann/json. Qt6 is not
# referenced anywhere in this build configuration. All Qt-dependent surfaces
# have been removed; only the native Win32 IDE target is built.
set(RAWRXD_QT_TARGETS "")

# ============================================================
# TEST INFRASTRUCTURE CONFIGURATION
# ============================================================
if(RAWRXD_BUILD_TESTS)
    enable_testing()
    include(CTest)
    message(STATUS "ÃZâ?oÃ,Â£ÃfÂ´ CTest infrastructure enabled - tests will be discoverable")
endif()

# ZLIB Configuration - optional compression library
option(USE_ZLIB_FETCHCONTENT "Auto-download and build zlib if not found" OFF)

# ZLIB is optional - only needed for CheckpointManager compression
# Try to find ZLIB in common installation paths first
find_package(ZLIB QUIET HINTS C:/zlib C:/Program\ Files/zlib "C:/Program Files (x86)/zlib" /usr/local /usr)

if(ZLIB_FOUND)
    message(STATUS "OK ZLIB found at ${ZLIB_INCLUDE_DIR} - Native compression enabled")
    set(HAVE_ZLIB 1)
    set(HAVE_COMPRESSION 1)
elseif(USE_ZLIB_FETCHCONTENT)
    # Auto-fetch zlib if not found on system
    include(FetchContent)
    message(STATUS "ÃZâ?oÃfÂ¤Ã¢â?¢Â£ ZLIB not found - attempting to auto-download from GitHub...")
    
    FetchContent_Declare(zlib
        URL https://github.com/madler/zlib/archive/refs/tags/v1.3.tar.gz
        URL_HASH SHA256=b5b06d60ce49c8ba700e0ba517fa07de80b5d4628a037f4be8ad16955be7a7c0
    )
    
    FetchContent_MakeAvailable(zlib)
    set(ZLIB_FOUND TRUE)
    set(HAVE_ZLIB 1)
    set(HAVE_COMPRESSION 1)
    message(STATUS "ÃZâ?oÃ,Â£ÃfÂ´ ZLIB auto-downloaded and built successfully")
else()
    # Auto-fetch zlib if not found on system (optional - can be enabled with FETCHCONTENT_ZLIB=ON)
    option(FETCHCONTENT_ZLIB "Auto-download and build zlib if not found" OFF)
    
    if(FETCHCONTENT_ZLIB)
        include(FetchContent)
        message(STATUS "ÃZâ?oÃfÂ¤Ã¢â?¢Â£ ZLIB not found - attempting to auto-download from GitHub...")
        
        FetchContent_Declare(zlib
            URL https://github.com/madler/zlib/archive/refs/tags/v1.3.tar.gz
        )
        
        FetchContent_MakeAvailable(zlib)
        set(ZLIB_FOUND TRUE)
        set(HAVE_ZLIB 1)
        set(HAVE_COMPRESSION 1)
        message(STATUS "ÃZâ?oÃ,Â£ÃfÂ´ ZLIB auto-downloaded and built successfully")
    else()
        message(STATUS "ÃZâ?oÃfÂ¤Ã¢â?¢Â£ ZLIB not installed - Using built-in MASM-based compression (BrutalGzip/Deflate)")
        message(STATUS "  MASM Compression Engines: BrutalGzip (MASM optimized), Deflate (fallback)")
        message(STATUS "  To use native zlib compression:")
        message(STATUS "    Option 1: vcpkg install zlib:x64-windows")
        message(STATUS "    Option 2: Enable auto-download with -DFETCHCONTENT_ZLIB=ON")
        set(HAVE_ZLIB 0)
        # No zlib provider at all. RAWRXD_HAVE_ZLIB stays undefined so
        # compression_core.cpp compiles to an explicit Unsupported backend.
        # Advertising HAVE_COMPRESSION here would claim a capability the build
        # cannot provide.
        set(HAVE_COMPRESSION 0)
    endif()
endif()

# ============================================================================

if(WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/src/agent/native_action_executor.hpp")
    add_executable(rawrxd_native_action_executor_test
        tests/native_action_executor_test.cpp)
    target_include_directories(rawrxd_native_action_executor_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(rawrxd_native_action_executor_test PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(rawrxd_native_action_executor_test PRIVATE /EHsc)
    endif()
    add_test(NAME rawrxd_native_action_executor_test
        COMMAND rawrxd_native_action_executor_test)
endif()
# Native compression core (Qt-independent)
# ============================================================================
# Provides rawrxd::compression::compress / decompress over zlib. This target is
# declared unconditionally at top level, OUTSIDE any Qt6 gate, so headless
# consumers (deep2_agentic_loop, CLI) can link it in a Qt6-absent build.
#
# It replaces the old QByteArray-only codec bridge for native callers. The Qt
# adapter (src/codec/compression_qt.cpp) keeps the historical
# codec::deflate/inflate signatures for Qt consumers and forwards to this core.
add_library(rawrxd_compression_core STATIC
    src/codec/compression_core.cpp
)
target_include_directories(rawrxd_compression_core PUBLIC
    "${CMAKE_SOURCE_DIR}/include"
)
target_compile_features(rawrxd_compression_core PUBLIC cxx_std_17)

if(ZLIB_FOUND AND TARGET ZLIB::ZLIB)
    target_link_libraries(rawrxd_compression_core PUBLIC ZLIB::ZLIB)
    target_compile_definitions(rawrxd_compression_core PUBLIC RAWRXD_HAVE_ZLIB=1)
elseif(TARGET zlib)
    # FetchContent fallback (FETCHCONTENT_ZLIB=ON) defines a plain `zlib` target
    # that does not export include directories, so add them explicitly. Both the
    # source tree (zlib.h, zconf.h) and the build dir (zconf.h is generated
    # there) must be visible.
    target_link_libraries(rawrxd_compression_core PUBLIC zlib)
    target_include_directories(rawrxd_compression_core PUBLIC
        "${CMAKE_BINARY_DIR}/_deps/zlib-src"
        "${CMAKE_BINARY_DIR}/_deps/zlib-build")
    target_compile_definitions(rawrxd_compression_core PUBLIC RAWRXD_HAVE_ZLIB=1)
    elseif(EXISTS "${CMAKE_BINARY_DIR}/_deps/zlib-src/zconf.h" OR
           EXISTS "${CMAKE_SOURCE_DIR}/_deps/zlib-src/zconf.h")
        # Local zlib-src fallback. zconf.h is generated beside zlib.h, so a tree
        # holding zlib.h without zconf.h cannot compile; requiring BOTH stops the
        # branch from claiming a zlib provider it cannot build. One resolved
        # directory then feeds the include path, the sources and the headers.
        if(EXISTS "${CMAKE_BINARY_DIR}/_deps/zlib-src/zconf.h")
            set(_rawrxd_zlib_src "${CMAKE_BINARY_DIR}/_deps/zlib-src")
        else()
            set(_rawrxd_zlib_src "${CMAKE_SOURCE_DIR}/_deps/zlib-src")
        endif()
        target_include_directories(rawrxd_compression_core PUBLIC "${_rawrxd_zlib_src}")
        file(GLOB ZLIB_SOURCES "${_rawrxd_zlib_src}/*.c")
        target_sources(rawrxd_compression_core PUBLIC ${ZLIB_SOURCES})
        file(GLOB ZLIB_HDRS "${_rawrxd_zlib_src}/*.h")
        target_sources(rawrxd_compression_core PUBLIC ${ZLIB_HDRS})
        target_compile_definitions(rawrxd_compression_core PUBLIC RAWRXD_HAVE_ZLIB=1)
else()
    # No zlib provider. compression_core.cpp compiles to an explicit Unsupported
    # backend: compression/decompression calls fail with Status::Unsupported at
    # runtime instead of the build or the link failing. Uncompressed GGUF
    # loading is unaffected; compressed tensors report unsupported.
    message(STATUS
        "rawrxd_compression_core: no zlib provider - compression disabled "
        "(Status::Unsupported at runtime). Install zlib or configure with "
        "-DFETCHCONTENT_ZLIB=ON to enable compressed GGUF support.")
endif()

# Public-API codec contract test. Linked against the SAME core the product uses,
# so it proves the provider actually round-trips (or reports Unsupported when no
# provider was linked). Registered with CTest so both configurations gate on it.
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/compression_roundtrip_test.cpp")
    add_executable(compression_roundtrip_test
        tests/compression_roundtrip_test.cpp)
    target_link_libraries(compression_roundtrip_test PRIVATE rawrxd_compression_core)
    target_include_directories(compression_roundtrip_test PRIVATE
        "${CMAKE_SOURCE_DIR}/include")
    target_compile_features(compression_roundtrip_test PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(compression_roundtrip_test PRIVATE /EHsc)
    endif()
    add_test(NAME compression_roundtrip_test COMMAND compression_roundtrip_test)

    # A shared zlib provider must sit beside the test executable, or the process
    # dies with 0xC0000135 (STATUS_DLL_NOT_FOUND) before it can report anything.
    # Static providers need no deployment, so only SHARED_LIBRARY targets are
    # copied; doing this at build time keeps a fresh CTest run self-sufficient.
    foreach(_zlib_target zlib ZLIB::ZLIB)
        if(TARGET ${_zlib_target})
            get_target_property(_zlib_kind ${_zlib_target} TYPE)
            if(_zlib_kind STREQUAL "SHARED_LIBRARY")
                add_custom_command(TARGET compression_roundtrip_test POST_BUILD
                    COMMAND ${CMAKE_COMMAND} -E copy_if_different
                        "$<TARGET_FILE:${_zlib_target}>"
                        "$<TARGET_FILE_DIR:compression_roundtrip_test>"
                    VERBATIM)
            endif()
        endif()
    endforeach()
endif()

find_package(CURL QUIET)
if(CURL_FOUND)
    message(STATUS "CURL found: ${CURL_VERSION_STRING}")
    set(HAVE_CURL 1)
else()
    message(WARNING "CURL not found - HTTP client will use fallback. Set CURL_DIR or install libcurl for full functionality.")
    set(HAVE_CURL 0)
endif()

find_package(ZSTD QUIET)
if(ZSTD_FOUND)
    message(STATUS "ZSTD found: ${ZSTD_VERSION_STRING}")
    set(HAVE_ZSTD 1)
else()
    message(WARNING "ZSTD not found - compression will use passthrough. Set ZSTD_ROOT or install zstd for full functionality.")
    set(HAVE_ZSTD 0)
endif()

# Native dependency-free build - no Qt6, no external dependencies beyond
# the Windows SDK and vendored nlohmann/json.
message(STATUS "Native dependency-free build: Qt6 not used (Qt-dependent targets excluded)")

# ============================================================
# AUTOMATIC DLL DEPLOYMENT HELPER (defined unconditionally)
# ============================================================
# Deploy MSVC runtime DLLs for native Win32 targets. No Qt dependencies.
function(deploy_runtime_dependencies target_name)
    if(WIN32)
        if(EXISTS "C:/Program Files (x86)/Microsoft Visual Studio/2022/BuildTools/VC/Redist/MSVC/14.44.35207/x64/Microsoft.VC144.OpenMP/vcomp140.dll")
            add_custom_command(TARGET ${target_name} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    "C:/Program Files (x86)/Microsoft Visual Studio/2022/BuildTools/VC/Redist/MSVC/14.44.35207/x64/Microsoft.VC144.OpenMP/vcomp140.dll"
                    "$<TARGET_FILE_DIR:${target_name}>/"
                COMMENT "Deploying vcomp140.dll for ${target_name}"
            )
        endif()
        message(STATUS "Automatic DLL deployment enabled for ${target_name}")
    else()
        message(WARNING "Non-Windows platform - manual DLL deployment required for ${target_name}")
    endif()
endfunction()

# ============================================================
# GGML Submodule Integration (Quantized Transformer Kernels)
# ============================================================
if(EXISTS "${CMAKE_SOURCE_DIR}/3rdparty/ggml/CMakeLists.txt")
    message(STATUS "Adding ggml submodule for quantized inference")
    
    # ggml build options - disable unnecessary components
    set(GGML_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(GGML_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(GGML_AVX2 ON CACHE BOOL "" FORCE)  # Enable AVX2 for speed
    set(GGML_STATIC ON CACHE BOOL "" FORCE)
    set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
    
    # Enable GPU backends (Vulkan follows ENABLE_VULKAN so dependency-free
    # builds without the Vulkan SDK stay possible)
    if(ENABLE_VULKAN)
        set(GGML_VULKAN ON CACHE BOOL "" FORCE)  # Vulkan for AMD/NVIDIA/Intel
    else()
        set(GGML_VULKAN OFF CACHE BOOL "" FORCE) # Keep CPU-only configurations free of Vulkan
    endif()
    set(GGML_CUDA OFF CACHE BOOL "" FORCE)   # CUDA for NVIDIA only
    set(GGML_METAL OFF CACHE BOOL "" FORCE)  # Metal for macOS only
    
    # Add our include directory first to provide missing Windows SDK headers
    include_directories(BEFORE SYSTEM ${CMAKE_SOURCE_DIR}/include)
    
    # Export include path for nested ExternalProject builds (Vulkan shader gen)
    set(CMAKE_INCLUDE_PATH "${CMAKE_SOURCE_DIR}/include" CACHE STRING "" FORCE)
    set(ENV{INCLUDE} "${CMAKE_SOURCE_DIR}/include;$ENV{INCLUDE}")
    
add_subdirectory(3rdparty/ggml EXCLUDE_FROM_ALL)

    # Deep2 SNAP: dependency-free event-driven tool protocol + stop controller.
    # Provides the deep2_snap INTERFACE target and deep2_snap_test executable.
    add_subdirectory(tools/deep2_snap/deep2_snap EXCLUDE_FROM_ALL)

    # SNAP Process Guard: dependency-free process enumeration, verification, job object,
    # and termination. Provides the snap_process_guard library and CLI.
    add_subdirectory(tools/snap_process_guard EXCLUDE_FROM_ALL)

    # SNAP Supervisor: production-grade process supervisor with Job Object lifecycle,
    # ownership receipts, orphan scanning, and JSONL lifecycle events.
    add_subdirectory(tools/snap_supervisor EXCLUDE_FROM_ALL)

    # Deep2 Flight Recorder: self-logging inference debugger for performance diagnosis.
    add_subdirectory(tools/deep2_debugger EXCLUDE_FROM_ALL)
    add_subdirectory(tools/adaptive_throughput_lock_smoke EXCLUDE_FROM_ALL)

    # These subprojects are intentionally EXCLUDE_FROM_ALL so they do not add
    # optional utilities to every product build.  They are also registered in
    # the top-level CTest suite, however, so the certification build must make
    # their exact test executables available before CTest is invoked.
    add_custom_target(rawrxd_certification_harnesses ALL)
    foreach(_cert_target
            deep2_snap_test
            snap_process_guard_cli
            flight_recorder_smoke)
        if(TARGET ${_cert_target})
            add_dependencies(rawrxd_certification_harnesses ${_cert_target})
        endif()
    endforeach()

    # RawrXD parity finalization runner: dependency-free C++20 autonomous
    # execution loop (rawr run <model> <task>) with guarded file editing,
    # bounded retries, process timeouts, tool-name integrity (rejects gash/
    # bash etc.) and a JSONL evidence ledger. Its --self-test is registered
    # with CTest so the guarded-edit/JSON/frame/path-guard contracts are
    # enforced on every build, not just on manual invocation.
    if(EXISTS "${CMAKE_SOURCE_DIR}/tools/rawrxd_parity_final/CMakeLists.txt")
        add_subdirectory(tools/rawrxd_parity_final)
    else()
        message(STATUS "rawrxd_parity_final EXCLUDED: tools/rawrxd_parity_final/CMakeLists.txt not present")
    endif()

    # Create ggml interface library for clean linking
    add_library(ggml_interface INTERFACE)
    target_link_libraries(ggml_interface INTERFACE ggml)
    target_include_directories(ggml_interface INTERFACE 
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/src
    )
    
    # Suppress ggml warnings and add our stubs
    if(TARGET ggml)
        target_include_directories(ggml BEFORE PRIVATE ${CMAKE_SOURCE_DIR}/include)
        if(MSVC)
            target_compile_options(ggml PRIVATE /W0)
        else()
            target_compile_options(ggml PRIVATE -w)
        endif()
    endif()
else()
    message(WARNING "ggml submodule not found - quantized inference will use fallback")
endif()

# ============================================================
# GPU Backend Detection (CUDA, ROCm/HIP, Vulkan)
# ============================================================
option(ENABLE_CUDA "Enable NVIDIA CUDA support" ON)
option(ENABLE_HIP "Enable AMD ROCm/HIP support" ON)
option(ENABLE_VULKAN "Enable Vulkan Compute support" ON)

# Try to find CUDA (NVIDIA)
if(ENABLE_CUDA)
    find_package(CUDAToolkit QUIET)
    if(CUDAToolkit_FOUND)
        message(STATUS "CUDA Toolkit found: ${CUDAToolkit_VERSION}")
        add_compile_definitions(HAVE_CUDA=1)
        set(GPU_BACKEND_LIBS ${GPU_BACKEND_LIBS} CUDA::cudart CUDA::cuda_driver)
    else()
        message(STATUS "CUDA Toolkit not found - NVIDIA GPU support disabled")
    endif()
endif()

# Try to find ROCm/HIP (AMD)
if(ENABLE_HIP)
    find_package(hip QUIET)
    if(hip_FOUND)
        message(STATUS "ROCm/HIP found: ${hip_VERSION}")
        add_compile_definitions(HAVE_HIP=1)
        set(GPU_BACKEND_LIBS ${GPU_BACKEND_LIBS} hip::host)
    else()
        # Try alternative: check if hipcc compiler exists
        find_program(HIPCC_EXECUTABLE hipcc)
        if(HIPCC_EXECUTABLE)
            message(STATUS "HIP compiler found at ${HIPCC_EXECUTABLE}")
            add_compile_definitions(HAVE_HIP=1)
            # Manual HIP setup for Windows
            if(DEFINED ENV{HIP_PATH})
                set(HIP_INCLUDE_DIRS "$ENV{HIP_PATH}/include")
                set(HIP_LIBRARIES "$ENV{HIP_PATH}/lib/amdhip64.lib")
                include_directories(${HIP_INCLUDE_DIRS})
                link_libraries(${HIP_LIBRARIES})
                message(STATUS "Using HIP from HIP_PATH: $ENV{HIP_PATH}")
            endif()
        else()
            message(STATUS "ROCm/HIP not found - AMD GPU support disabled")
            message(STATUS "To enable AMD GPU: Install ROCm for Windows and set HIP_PATH")
        endif()
    endif()
endif()

# Try to find Vulkan (Cross-platform)
if(ENABLE_VULKAN)
    find_package(Vulkan QUIET)
    if(Vulkan_FOUND)
        # Verify we have the real Vulkan SDK header, not the local stub.
        # The repo's include/ ships a vulkan/vulkan.h STUB (no vk* entry points),
        # which FindVulkan may incorrectly resolve. We must locate the real SDK header.
        set(_rawrxd_vk_inc "${Vulkan_INCLUDE_DIRS}")
        if(NOT _rawrxd_vk_inc)
            set(_rawrxd_vk_inc "${Vulkan_INCLUDE_DIR}")
        endif()
        set(_rawrxd_vk_hdr "")
        if(_rawrxd_vk_inc)
            file(TO_CMAKE_PATH "${_rawrxd_vk_inc}" _rawrxd_vk_inc)
            set(_rawrxd_vk_hdr "${_rawrxd_vk_inc}/vulkan/vulkan.h")
        endif()
        if(NOT EXISTS "${_rawrxd_vk_hdr}")
            # Also check VULKAN_SDK environment variable as fallback
            if(DEFINED ENV{VULKAN_SDK})
                set(_rawrxd_vk_sdk_inc "$ENV{VULKAN_SDK}/Include")
                if(EXISTS "${_rawrxd_vk_sdk_inc}/vulkan/vulkan.h")
                    set(_rawrxd_vk_hdr "${_rawrxd_vk_sdk_inc}/vulkan/vulkan.h")
                    set(_rawrxd_vk_inc "${_rawrxd_vk_sdk_inc}")
                endif()
            endif()
        endif()
        
        if(EXISTS "${_rawrxd_vk_hdr}")
            message(STATUS "Vulkan found: ${Vulkan_VERSION}")
            message(STATUS "Vulkan header: ${_rawrxd_vk_hdr}")
            add_compile_definitions(HAVE_VULKAN=1)
            add_compile_definitions(RAWRXD_VULKAN_SDK_HEADER="${_rawrxd_vk_hdr}")
            # BEFORE so the real SDK header is selected rather than the local stub.
            # It also puts vk_video/ on the search path, which vulkan_core.h needs.
            include_directories(BEFORE SYSTEM "${_rawrxd_vk_inc}")
            set(GPU_BACKEND_LIBS ${GPU_BACKEND_LIBS} Vulkan::Vulkan)
        else()
            message(WARNING "Vulkan package found but real SDK header (vulkan/vulkan.h) not located.")
            message(WARNING "  Found include path: ${_rawrxd_vk_inc}")
            message(WARNING "  The local stub header in include/vulkan/vulkan.h will NOT be used.")
            message(WARNING "  Vulkan Compute support DISABLED. Install Vulkan SDK and set VULKAN_SDK env var.")
            # Do NOT set HAVE_VULKAN or add Vulkan::Vulkan - treat as not found
        endif()
    else()
        message(STATUS "Vulkan not found - Vulkan Compute support disabled")
    endif()
endif()

if(NOT CUDAToolkit_FOUND AND NOT hip_FOUND AND NOT HIPCC_EXECUTABLE AND NOT Vulkan_FOUND)
    message(WARNING "========================================")
    message(WARNING "NO GPU BACKEND DETECTED")
    message(WARNING "Application will run in CPU-only mode")
    message(WARNING "========================================")
    message(WARNING "Detected GPU: Run 'Get-WmiObject Win32_VideoController | Select Name'")
    message(WARNING "For NVIDIA: Install CUDA Toolkit from developer.nvidia.com")
    message(WARNING "For AMD: Install ROCm for Windows from rocm.docs.amd.com")
    message(WARNING "========================================")
endif()

# ============================================================
# Dependency-free Workflow Modules (Browser Testing & GitHub Cloud Agents)
# ============================================================
# rawrxd_workflow builds the Cursor-like workflow tools (browser
# automation via WebView2, GitHub REST/cloud-agent via WinHTTP) as
# a static library. It depends only on the vendored nlohmann/json
# and the Windows SDK - no Qt - so it is built in native
# dependency-free builds. It is a WINDOWS-ONLY library (WebView2,
# WinHTTP, windows.h), so it is gated on WIN32 to keep non-Windows
# builds working.

# nlohmann/json is vendored header-only at include/nlohmann/json.hpp, but the
# targets at CMakeLists.txt:3095 and :3182 link nlohmann_json::nlohmann_json,
# which was never defined -- so `cmake -G "Visual Studio 17 2022"` aborted with
# "Target ... links to nlohmann_json::nlohmann_json but the target was not
# found". Define the imported/interface target from the vendored header instead
# of adding a network dependency or removing the call sites.
if(NOT TARGET nlohmann_json)
    add_library(nlohmann_json INTERFACE)
    target_include_directories(nlohmann_json SYSTEM INTERFACE
        ${CMAKE_SOURCE_DIR}/include)
    if(NOT TARGET nlohmann_json::nlohmann_json)
        add_library(nlohmann_json::nlohmann_json ALIAS nlohmann_json)
    endif()
    message(STATUS "nlohmann_json: using vendored header at include/nlohmann/json.hpp")
endif()

if(WIN32)
    # Production-hardening runtime (dependency-free: Windows stdlib + CNG).
    # Built unconditionally on Windows because it has no external dependency,
    # so CI and shipped binaries get the same hardened layer.
    if(EXISTS "${CMAKE_SOURCE_DIR}/src/production/CMakeLists.txt")
        add_subdirectory(src/production)
    else()
        message(STATUS "rawrxd_production_hardening EXCLUDED: src/production not present")
    endif()

    # Native Computer Use (Win32 C++20) â?" new candidate IDE path only.
    if(EXISTS "${CMAKE_SOURCE_DIR}/src/computer_use/CMakeLists.txt")
        add_subdirectory(src/computer_use)
    else()
        message(STATUS "rawrxd_computer_use EXCLUDED: src/computer_use not present")
    endif()

    add_subdirectory(src/workflow)
    # Deep2 AutoTune â?" native C++20 tuning core (Windows-only, no Qt)
    if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_autotune/CMakeLists.txt")
        add_subdirectory(tools/deep2_autotune)
    else()
        message(STATUS "deep2_autotune EXCLUDED: tools/deep2_autotune/CMakeLists.txt not present")
    endif()
    # Agent ESP â?" native C++20 event telemetry (Windows-only, no Qt)
    if(EXISTS "${CMAKE_SOURCE_DIR}/tools/agent_esp/rawrxd_agent_esp/CMakeLists.txt")
        add_subdirectory(tools/agent_esp/rawrxd_agent_esp)
    else()
        message(STATUS "agent_esp EXCLUDED: tools/agent_esp/rawrxd_agent_esp/CMakeLists.txt not present")
    endif()
endif()

# ============================================================
# Advanced Orchestration Modules (Phase 1-6 Implementation)
# ============================================================
message(STATUS "Adding advanced orchestration modules for AI-native IDE")
# The orchestration modules (orchestration/git/terminal/paint) are Qt6-based
# (RawrXDOrchestration, RawrXDGit, RawrXDTerminal link Qt6::*). They are
# excluded from native dependency-free builds and reported, never skipped
# silently. With Qt6 present they build normally (and fail loudly if any of
# their sources or subdirectory build files are missing).
# Native dependency-free build: Qt-dependent orchestration modules excluded.
# RawrXDOrchestration, RawrXDGit, RawrXDTerminal, RawrXDPaint require Qt6
# and are not built in this native, dependency-free configuration.
list(APPEND RAWRXD_QT_TARGETS RawrXDOrchestration RawrXDGit RawrXDTerminal RawrXDPaint)
message(STATUS "Qt-dependent orchestration modules EXCLUDED (native dependency-free build): RawrXDOrchestration, RawrXDGit, RawrXDTerminal, RawrXDPaint")

# Qt-based IDE shell (separate executable, no Vulkan)
# NOTE: Qt6 is optional and this project does not depend on it. When Qt6 is
# absent these targets are excluded and reported (see the summary at the end
# of this file). No second find_package(Qt6 ...) here: a partial component
# list could re-enable Qt6_FOUND after the Qt6-guarded helper functions above
# were skipped, producing "Unknown CMake command" errors at the call sites.
if(MSVC)
else()
    message(STATUS "MSVC not detected; skipping Qt6 targets to avoid MinGW/MSVC mismatch")
endif()

# Win32-based IDE (MSVC only to match Qt)

# ============================================================================
# Universal GGUF probe (model-agnostic Deep2 integration)
# ============================================================================
# Discovers every model installed in the local ollama store, parses each blob
# architecturally (any arch, any ggml quant, any tensor layout) and runs a real
# ggml op on the model's own weights - so Deep2 works regardless of model.
find_package(Vulkan QUIET)
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/gguf_universal_probe.cpp")
    add_executable(gguf_universal_probe tools/gguf_universal_probe.cpp)
    target_include_directories(gguf_universal_probe PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        $ENV{VULKAN_SDK}/Include
    )
    if(TARGET ggml_interface)
        target_link_libraries(gguf_universal_probe PRIVATE ggml_interface)
    endif()
    if(MSVC)
        target_compile_options(gguf_universal_probe PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(gguf_universal_probe PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    set_target_properties(gguf_universal_probe PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "gguf_universal_probe enabled (any-model GGUF integration)")
endif()

# ============================================================================
# Deep2 per-token performance profiler (native, dependency-free)
# ============================================================================
# First move of the 5x throughput program (128.78 -> 643.90 TPS on Nemotron
# 30B MoE): profile the real per-token decode path before optimizing. Reports
# per-phase ms/token, weight bandwidth, dominant phase. No Qt, no external deps.
# gguf_loader.h pulls in vulkan_compute.h, so the Vulkan SDK include path is
# required (it is discovered here, not hardcoded).
find_package(Vulkan QUIET)
# The repo's include/ ships a vulkan/vulkan.h STUB (no vk* entry points), which
# FindVulkan is happy to resolve. Point the target at the real SDK instead:
# VULKAN_SDK (set by the SDK installer) wins over the discovered stub path.
set(_rawrxd_vk_sdk_inc "$ENV{VULKAN_SDK}/Include")
if(NOT EXISTS "${_rawrxd_vk_sdk_inc}/vulkan/vulkan.h")
    set(_rawrxd_vk_sdk_inc "${Vulkan_INCLUDE_DIRS}")
endif()
if(NOT EXISTS "${_rawrxd_vk_sdk_inc}/vulkan/vulkan.h")
    set(_rawrxd_vk_sdk_inc "")
endif()
message(STATUS "profiler gate: Vulkan_FOUND=${Vulkan_FOUND} vulkan_include='${_rawrxd_vk_sdk_inc}'")
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_token_profiler.cpp" AND EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/generic_vulkan_matmul.cpp" AND Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(deep2_token_profiler
        tools/deep2_token_profiler.cpp
        src/utils/Diagnostics.cpp
        src/utils/input_sanitizer.cpp
    )
    target_include_directories(deep2_token_profiler PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${_rawrxd_vk_sdk_inc}
    )
    # The GGUF loader chain includes vulkan_compute.h -> vulkan/vulkan.h, which
    # comes from the real Vulkan SDK (see _rawrxd_vk_sdk_inc above) - ggml itself
    # is linked through ggml_interface and needs no extra include path.
    if(TARGET ggml_interface)
        target_link_libraries(deep2_token_profiler PRIVATE ggml_interface)
    endif()
    if(MSVC)
        target_compile_options(deep2_token_profiler PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_token_profiler PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    set_target_properties(deep2_token_profiler PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "deep2_token_profiler enabled (ggml + Vulkan SDK)")
else()
    message(STATUS "deep2_token_profiler EXCLUDED: profiler source or Vulkan SDK not available")
endif()

# Gate 4 â?" native forward dispatch audit.
#
# Registered inside the SAME Vulkan guard as deep2_token_profiler, with the same
# conventions, because this auditor had no CMake target at all: its source exists
# (tools/deep2_parity_trace.cpp, implements --gate4 <cpu|gpu>) but nothing
# registered it, so `cmake --build --target help` did not list it and the only
# way anyone had run it was a hand-rolled cl command. A gate that cannot be
# reproduced through the build system is not CI-enforceable and cannot be
# certified, regardless of what a direct compile previously produced.
#
# The guard is deliberately the same one that gates the sibling: --gate4 gpu
# requires the Vulkan SDK include path, and on a machine without it the target
# must be EXCLUDED with a message rather than silently building a GPU-less
# auditor and letting a missing Vulkan path look like a certification pass.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_parity_trace.cpp" AND EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/generic_vulkan_matmul.cpp" AND Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(deep2_parity_trace
        tools/deep2_parity_trace.cpp
        src/deep2/runtime_graph_executor.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/asm_stubs.cpp
        src/deep2/op_linear.cpp
        src/deep2/op_gdn.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        # RAWRXD_GATE4_LINK_001: the QuantDot implementation layer and the
        # Vulkan engine it drives. The dispatch layer's five entry points
        # (DotBlocked, DotF16, BeginBatch, EndBatch, LastReceipt) are DEFINED
        # in src/deep2/quant_dot_dispatch.cpp - it is not a generated stub -
        # and it calls the ::VulkanCompute GPU execution path DEFINED in
        # src/vulkan_compute.cpp. Without both translation units the target
        # links with LNK2019 on exactly those five QuantDot symbols, because
        # runtime_graph_executor.cpp and op_linear.cpp are their only callers
        # in this target. These are the identical translation units the
        # hand-rolled tools/build_deep2_parity_trace.bat compiles, so the
# CMake target and the bat now share ONE definition of the build.
        src/deep2/generic_vulkan_matmul.cpp
src/deep2/quant_dot_dispatch.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp
        src/vulkan_compute_attn.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/Diagnostics.cpp
        src/utils/input_sanitizer.cpp
    )
    target_include_directories(deep2_parity_trace PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${_rawrxd_vk_sdk_inc}
    )
    if(TARGET ggml_interface)
        target_link_libraries(deep2_parity_trace PRIVATE ggml_interface)
    endif()
    # The Vulkan loader library (vulkan-1.lib): src/vulkan_compute.cpp invokes
    # the vk* entry points directly, and the GPU-native audit is required to
    # reach a real device rather than a CPU substitute.
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_parity_trace PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_parity_trace PRIVATE ggml-vulkan)
    endif()
    if(TARGET rawrxd_compression_core)
        target_link_libraries(deep2_parity_trace PRIVATE rawrxd_compression_core)
    endif()
    if(MSVC)
        target_compile_options(deep2_parity_trace PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_parity_trace PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    set_target_properties(deep2_parity_trace PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "deep2_parity_trace enabled (Gate 4 dispatch audit; ggml + Vulkan SDK)")
else()
    message(STATUS "deep2_parity_trace EXCLUDED: auditor source or Vulkan SDK unavailable - "
                   "Gate 4 GPU audit will be SKIPPED_UNSUPPORTED, never PASS")
endif()

# D03-E native argmax fixtures A01-A18.  Exercises the global ::VulkanCompute
# argmax dispatch (deep2_argmax.spv) against an authoritative CPU sampler that
# replicates the shader's exact sentinel/comparator, including the degenerate
# all-NaN and all-(-inf) cases.  Uses the same source/link graph as
# deep2_parity_trace so src/vulkan_compute.cpp (which DEFINES ArgmaxDevice /
# DispatchArgmax / RecordArgmax) links without a separate library target.
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2_argmax_fixtures.cpp" AND
   EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/generic_vulkan_matmul.cpp" AND
   Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(deep2_argmax_fixtures
        tests/deep2_argmax_fixtures.cpp
        src/deep2/runtime_graph_executor.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/asm_stubs.cpp
        src/deep2/op_linear.cpp
        src/deep2/op_gdn.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/generic_vulkan_matmul.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/Diagnostics.cpp
        src/utils/input_sanitizer.cpp
        src/deep2/MoEPlaceLiveCounters.cpp
    )
    target_include_directories(deep2_argmax_fixtures PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${_rawrxd_vk_sdk_inc}
    )
    if(TARGET ggml_interface)
        target_link_libraries(deep2_argmax_fixtures PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_argmax_fixtures PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_argmax_fixtures PRIVATE ggml-vulkan)
    endif()
    if(TARGET rawrxd_compression_core)
        target_link_libraries(deep2_argmax_fixtures PRIVATE rawrxd_compression_core)
    endif()
    if(MSVC)
        target_compile_options(deep2_argmax_fixtures PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_argmax_fixtures PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    set_target_properties(deep2_argmax_fixtures PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    # The fixture loads its SPIR-V via the relative path
    # "src/deep2/shaders/deep2_argmax.spv"; run it from the source tree so that
    # path resolves. Without this, CTest runs from the binary dir and every
    # dispatch fails with "Failed to open SPIR-V file" (a configuration gap, not
    # a numerical defect).
    add_test(NAME deep2_argmax_fixtures
        COMMAND deep2_argmax_fixtures
        WORKING_DIRECTORY "${CMAKE_SOURCE_DIR}")
    message(STATUS "deep2_argmax_fixtures enabled (D03-E native argmax A01-A18)")
else()
    message(STATUS "deep2_argmax_fixtures EXCLUDED: fixture source or Vulkan SDK unavailable - "
                   "argmax fixtures will be SKIPPED_UNSUPPORTED, never PASS")
endif()

# D03-R01 descriptor reclamation stress fixture. Same source/link graph as the
# argmax fixture (it drives the same ::VulkanCompute argmax dispatch).
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2_descriptor_stress.cpp" AND
   EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/generic_vulkan_matmul.cpp" AND
   Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(deep2_descriptor_stress
        tests/deep2_descriptor_stress.cpp
        src/deep2/runtime_graph_executor.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/asm_stubs.cpp
        src/deep2/op_linear.cpp
        src/deep2/op_gdn.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/generic_vulkan_matmul.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/Diagnostics.cpp
        src/utils/input_sanitizer.cpp
        src/deep2/MoEPlaceLiveCounters.cpp
    )
    target_include_directories(deep2_descriptor_stress PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${_rawrxd_vk_sdk_inc}
    )
    if(TARGET ggml_interface)
        target_link_libraries(deep2_descriptor_stress PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_descriptor_stress PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_descriptor_stress PRIVATE ggml-vulkan)
    endif()
    if(TARGET rawrxd_compression_core)
        target_link_libraries(deep2_descriptor_stress PRIVATE rawrxd_compression_core)
    endif()
endif()

# D03-E/F PG02 production greedy LM-head->argmax fixture. Exercises the
# CPUInference::VulkanCompute adapter consumer (DispatchGEMVQuantLmHeadArgmax).
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2_production_greedy.cpp" AND
   EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/generic_vulkan_matmul.cpp" AND
   Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(deep2_production_greedy
        tests/deep2_production_greedy.cpp
        src/deep2/runtime_graph_executor.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/vulkan_compute_engine_adapter.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/asm_stubs.cpp
        src/deep2/op_linear.cpp
        src/deep2/op_gdn.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/generic_vulkan_matmul.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/Diagnostics.cpp
        src/utils/input_sanitizer.cpp
        src/deep2/MoEPlaceLiveCounters.cpp
    )
    target_include_directories(deep2_production_greedy PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${_rawrxd_vk_sdk_inc}
    )
    if(TARGET ggml_interface)
        target_link_libraries(deep2_production_greedy PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_production_greedy PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_production_greedy PRIVATE ggml-vulkan)
    endif()
    if(TARGET rawrxd_compression_core)
        target_link_libraries(deep2_production_greedy PRIVATE rawrxd_compression_core)
    endif()
endif()

# D03-E/F PG06 non-interactive production generate() certification driver.
# Links the authoritative engine library and invokes the real generate() method.
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2_production_generate_verify.cpp")
    add_executable(deep2_production_generate_verify
        tests/deep2_production_generate_verify.cpp
    )
    target_include_directories(deep2_production_generate_verify PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${_rawrxd_vk_sdk_inc}
    )
    target_link_libraries(deep2_production_generate_verify PRIVATE deep2_engine_lib)
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_production_generate_verify PRIVATE Vulkan::Vulkan)
    endif()
endif()

# D03-F F05-G3 numerical-summary argmax fixtures (N01â?"N20).
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2_argmax_summary_fixtures.cpp")
    add_executable(deep2_argmax_summary_fixtures
        tests/deep2_argmax_summary_fixtures.cpp
    )
    target_include_directories(deep2_argmax_summary_fixtures PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${_rawrxd_vk_sdk_inc}
    )
    target_link_libraries(deep2_argmax_summary_fixtures PRIVATE deep2_engine_lib)
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_argmax_summary_fixtures PRIVATE Vulkan::Vulkan)
    endif()
endif()

# Production timing witness.  Keep this on the same source/link graph as the
# dispatch-parity auditor: the executor references both the Deep2 GDN Vulkan
# implementation and the legacy quant-dot Vulkan implementation, whose source
# files intentionally share the basename `vulkan_compute.cpp`.  CMake keeps
# those object paths distinct; a hand-written cl command does not.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_bench_tps.cpp" AND
   EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/generic_vulkan_matmul.cpp" AND
   Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(deep2_bench_tps
        tools/deep2_bench_tps.cpp
        src/deep2/runtime_graph_executor.cpp
        src/deep2/generic_vulkan_matmul.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/asm_stubs.cpp
        src/deep2/op_linear.cpp
        src/deep2/op_gdn.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/deep2/moe_timing.cpp
        src/deep2/moe_timing_graph.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp
        src/utils/Diagnostics.cpp
        src/utils/input_sanitizer.cpp
    )
    target_include_directories(deep2_bench_tps PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${_rawrxd_vk_sdk_inc}
    )
    if(TARGET ggml_interface)
        target_link_libraries(deep2_bench_tps PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_bench_tps PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_bench_tps PRIVATE ggml-vulkan)
    endif()
    if(MSVC)
        target_compile_options(deep2_bench_tps PRIVATE /EHsc /std:c++20 /bigobj
            $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_bench_tps PRIVATE -std=c++20 -fexceptions
            $<$<CONFIG:Release>:-O2>)
    endif()
    target_compile_definitions(deep2_bench_tps PRIVATE
        NOMINMAX _CRT_SECURE_NO_WARNINGS
        DEEP2_SHADER_DIR="${CMAKE_SOURCE_DIR}/src/deep2/shaders"
    )
    set_target_properties(deep2_bench_tps PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "deep2_bench_tps enabled (production timing witness)")
else()
    message(STATUS "deep2_bench_tps EXCLUDED: benchmark source or Vulkan SDK unavailable")
endif()

# QG20 / SPRINT 01 -- CANONICAL LINKAGE.
# deep2_certify_core_lib owns, exactly once, the production translation units the
# full-model certifier needs that are NOT already owned by deep2_engine_lib.
# These units used to be re-listed directly in the deep2_gpu_certify executable
# (duplicate production ownership).  They are now compiled a single time here and
# resolved through canonical target ownership.  deep2_engine_lib supplies the
# remaining production units (op_gdn, generic_vulkan_matmul, QuantKernelRegistry,
# GpuDeviceLostReset*, asm_stubs, MoEPlaceLiveCounters, ...).  No duplicate-symbol
# or unresolved-symbol suppression is used anywhere in this path.
if(EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/runtime_graph_executor.cpp" AND Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_library(deep2_certify_core_lib STATIC
        src/deep2/runtime_graph_executor.cpp
        src/deep2/op_linear.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/deep2/vulkan_compute.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/Diagnostics.cpp
        src/utils/input_sanitizer.cpp
    )
    target_include_directories(deep2_certify_core_lib PUBLIC
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/src
        ${_rawrxd_vk_sdk_inc}
    )
    target_link_libraries(deep2_certify_core_lib PUBLIC
        Vulkan::Vulkan
        rawrxd_compression_core
    )
    if(TARGET ggml_interface)
        target_link_libraries(deep2_certify_core_lib PUBLIC ggml_interface)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_certify_core_lib PUBLIC ggml-vulkan)
    endif()
    if(MSVC)
        target_compile_options(deep2_certify_core_lib PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_certify_core_lib PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    target_compile_definitions(deep2_certify_core_lib PRIVATE
        NOMINMAX _CRT_SECURE_NO_WARNINGS
        DEEP2_SHADER_DIR="${CMAKE_SOURCE_DIR}/src/deep2/shaders"
    )
endif()

# Full-model certification runner.  This is intentionally a separate target
# from the metadata probes: it binds the complete runtime graph, executes the
# supplied token sequence, and compares the full vocabulary logits on the GPU
# and CPU-pinned paths.  A build or metadata pass must never be reported as a
# full-model certification result.
#
# SPRINT 01: the executable now compiles ONLY its certification-specific source
# (tools/deep2_gpu_certify.cpp).  Every production translation unit is resolved
# through canonical library ownership -- deep2_certify_core_lib here, and
# deep2_engine_lib via the late link added after that library is defined (a
# target may only be linked once it exists in the current CMake scope).
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_gpu_certify.cpp" AND TARGET deep2_certify_core_lib AND Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(deep2_gpu_certify
        tools/deep2_gpu_certify.cpp
    )
    target_include_directories(deep2_gpu_certify PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${_rawrxd_vk_sdk_inc}
    )
    target_link_libraries(deep2_gpu_certify PRIVATE deep2_certify_core_lib)
    if(TARGET ggml_interface)
        target_link_libraries(deep2_gpu_certify PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_gpu_certify PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_gpu_certify PRIVATE ggml-vulkan)
    endif()
    if(TARGET rawrxd_compression_core)
        target_link_libraries(deep2_gpu_certify PRIVATE rawrxd_compression_core)
    endif()
    if(MSVC)
        target_compile_options(deep2_gpu_certify PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_gpu_certify PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    target_compile_definitions(deep2_gpu_certify PRIVATE
        NOMINMAX _CRT_SECURE_NO_WARNINGS
        DEEP2_SHADER_DIR="${CMAKE_SOURCE_DIR}/src/deep2/shaders"
    )
    set_target_properties(deep2_gpu_certify PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "deep2_gpu_certify enabled (canonical deep2_engine_lib linkage)")
else()
    message(STATUS "deep2_gpu_certify EXCLUDED: source or Vulkan SDK unavailable")
endif()

# Reproducible dual-device split-forward witness.  This target is deliberately
# separate from the full-model GPU certification target: it proves that the
# executor can route later blocks to a second Vulkan device and records
# per-device submissions plus CPU-fallback state.  It must never be confused
# with device discovery alone or with the frozen product executable.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_dualgpu_forward.cpp" AND
   EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/generic_vulkan_matmul.cpp" AND
   Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    # Same-process model lifecycle probe (A -> B -> A) over one Vulkan cache.
    add_executable(deep2_lifecycle_probe
        tools/deep2_lifecycle_probe.cpp
        src/deep2/op_gdn.cpp
        src/deep2/runtime_graph_executor.cpp
        src/deep2/generic_vulkan_matmul.cpp
        src/deep2/op_linear.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/deep2/moe_timing.cpp
        src/deep2/moe_timing_graph.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/asm_stubs.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/Diagnostics.cpp
        src/utils/input_sanitizer.cpp)
    target_include_directories(deep2_lifecycle_probe PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${_rawrxd_vk_sdk_inc})
    if(TARGET ggml_interface)
        target_link_libraries(deep2_lifecycle_probe PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_lifecycle_probe PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_lifecycle_probe PRIVATE ggml-vulkan)
    endif()
    if(TARGET rawrxd_compression_core)
        target_link_libraries(deep2_lifecycle_probe PRIVATE rawrxd_compression_core)
    endif()
    if(MSVC)
        target_compile_options(deep2_lifecycle_probe PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_lifecycle_probe PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()

    # Headless, request-scoped Strata chat harness. Same sources as the bench;
    # proves text -> executor -> streamed tokens with residency telemetry.
    add_executable(deep2_strata_chat
        tools/deep2_strata_chat.cpp
        src/deep2/op_gdn.cpp
        src/deep2/runtime_graph_executor.cpp
        src/deep2/generic_vulkan_matmul.cpp
        src/deep2/op_linear.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/deep2/moe_timing.cpp
        src/deep2/moe_timing_graph.cpp
        src/deep2/MoEPlaceLiveCounters.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/asm_stubs.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/Diagnostics.cpp
        src/utils/input_sanitizer.cpp)
    target_include_directories(deep2_strata_chat PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${_rawrxd_vk_sdk_inc})
    if(TARGET ggml_interface)
        target_link_libraries(deep2_strata_chat PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_strata_chat PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_strata_chat PRIVATE ggml-vulkan)
    endif()
    if(TARGET rawrxd_compression_core)
        target_link_libraries(deep2_strata_chat PRIVATE rawrxd_compression_core)
    endif()
    if(MSVC)
        target_compile_options(deep2_strata_chat PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_strata_chat PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()

    # Reusable request-scoped Strata chat session (headless). Same sources as the
    # benchmark; this is the component the IDE/CLI will call once integrated.
    add_executable(deep2_strata_chat_session
        tools/deep2_strata_chat_session.cpp
        src/deep2/op_gdn.cpp
        src/deep2/runtime_graph_executor.cpp
        src/deep2/moe_timing_graph.cpp
        src/deep2/generic_vulkan_matmul.cpp
        src/deep2/op_linear.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/deep2/moe_timing.cpp
        src/deep2/moe_timing_graph.cpp
        src/deep2/MoEPlaceLiveCounters.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/asm_stubs.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/Diagnostics.cpp
        src/utils/input_sanitizer.cpp)
    # SOLO-09 multi-turn / KV-cache persistence acceptance (two turns, one session).
    add_executable(deep2_strata_chat_multiturn
        tools/deep2_strata_chat_multiturn.cpp
        src/deep2/op_gdn.cpp
        src/deep2/runtime_graph_executor.cpp
        src/deep2/moe_timing_graph.cpp
        src/deep2/generic_vulkan_matmul.cpp
        src/deep2/op_linear.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/deep2/moe_timing.cpp
        src/deep2/MoEPlaceLiveCounters.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/asm_stubs.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/Diagnostics.cpp
        src/utils/input_sanitizer.cpp)
    target_include_directories(deep2_strata_chat_multiturn PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/src/deep2 ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${_rawrxd_vk_sdk_inc})
    if(TARGET ggml_interface)
        target_link_libraries(deep2_strata_chat_multiturn PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_strata_chat_multiturn PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_strata_chat_multiturn PRIVATE ggml-vulkan)
    endif()
    if(TARGET rawrxd_compression_core)
        target_link_libraries(deep2_strata_chat_multiturn PRIVATE rawrxd_compression_core)
    endif()
    if(MSVC)
        target_compile_options(deep2_strata_chat_multiturn PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_strata_chat_multiturn PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    # Track E headless acceptance: same production StrataChatSession the IDE
    # bridge uses, exercised without an interactive desktop.
    add_executable(strata_bridge_acceptance
        tools/strata_bridge_acceptance.cpp
        src/cpu_inference_engine_impl.cpp
        src/agentic/BackendModifiers.cpp
        src/deep2/op_gdn.cpp
        src/deep2/runtime_graph_executor.cpp
        src/deep2/moe_timing_graph.cpp
        src/deep2/generic_vulkan_matmul.cpp
        src/deep2/op_linear.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/deep2/moe_timing.cpp
        src/deep2/MoEPlaceLiveCounters.cpp
        src/deep2/moe_timing_graph.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/asm_stubs.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/Diagnostics.cpp
        src/utils/input_sanitizer.cpp)
    target_include_directories(strata_bridge_acceptance PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${_rawrxd_vk_sdk_inc})
    if(TARGET ggml_interface)
        target_link_libraries(strata_bridge_acceptance PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(strata_bridge_acceptance PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(strata_bridge_acceptance PRIVATE ggml-vulkan)
    endif()
    if(TARGET rawrxd_compression_core)
        target_link_libraries(strata_bridge_acceptance PRIVATE rawrxd_compression_core)
    endif()
    target_include_directories(deep2_strata_chat_session PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${_rawrxd_vk_sdk_inc})
    if(TARGET ggml_interface)
        target_link_libraries(deep2_strata_chat_session PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_strata_chat_session PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_strata_chat_session PRIVATE ggml-vulkan)
    endif()
    if(TARGET rawrxd_compression_core)
        target_link_libraries(deep2_strata_chat_session PRIVATE rawrxd_compression_core)
    endif()
    if(MSVC)
        target_compile_options(deep2_strata_chat_session PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_strata_chat_session PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()

    # Strata expert-residency benchmark. Same graph-executor sources as
    # deep2_dualgpu_forward; produces the machine-readable strata_bench_<tag>.json
    # receipts used as the residency certification baseline.
    add_executable(deep2_strata_bench
        tools/deep2_strata_bench.cpp
        src/deep2/op_gdn.cpp
        src/deep2/runtime_graph_executor.cpp
        src/deep2/moe_timing_graph.cpp
        src/deep2/generic_vulkan_matmul.cpp
        src/deep2/op_linear.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/deep2/moe_timing.cpp
        src/deep2/MoEPlaceLiveCounters.cpp
        src/deep2/moe_timing_graph.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/asm_stubs.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/Diagnostics.cpp
        src/utils/input_sanitizer.cpp)
    target_include_directories(deep2_strata_bench PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${_rawrxd_vk_sdk_inc})
    if(TARGET ggml_interface)
        target_link_libraries(deep2_strata_bench PRIVATE ggml_interface)
    endif()
    if(TARGET rawrxd_compression_core)
        target_link_libraries(deep2_strata_bench PRIVATE rawrxd_compression_core)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_strata_bench PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_strata_bench PRIVATE ggml-vulkan)
    endif()
    if(MSVC)
        target_compile_options(deep2_strata_bench PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_strata_bench PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()

    add_executable(deep2_dualgpu_forward
        tools/deep2_dualgpu_forward.cpp
        src/deep2/op_gdn.cpp
        src/deep2/runtime_graph_executor.cpp
        src/deep2/generic_vulkan_matmul.cpp
        src/deep2/op_linear.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/deep2/moe_timing.cpp
        src/deep2/moe_timing_graph.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/asm_stubs.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/Diagnostics.cpp
        src/utils/input_sanitizer.cpp)
    target_include_directories(deep2_dualgpu_forward PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${_rawrxd_vk_sdk_inc})
    if(TARGET ggml_interface)
        target_link_libraries(deep2_dualgpu_forward PRIVATE ggml_interface)
    endif()
    if(TARGET rawrxd_compression_core)
        target_link_libraries(deep2_dualgpu_forward PRIVATE rawrxd_compression_core)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_dualgpu_forward PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_dualgpu_forward PRIVATE ggml-vulkan)
    endif()
    if(MSVC)
        target_compile_options(deep2_dualgpu_forward PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_dualgpu_forward PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    target_compile_definitions(deep2_dualgpu_forward PRIVATE
        NOMINMAX _CRT_SECURE_NO_WARNINGS
        DEEP2_SHADER_DIR="${CMAKE_SOURCE_DIR}/src/deep2/shaders")
    set_target_properties(deep2_dualgpu_forward PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "deep2_dualgpu_forward enabled (split-device dispatch witness)")
else()
    message(STATUS "deep2_dualgpu_forward EXCLUDED: source or Vulkan SDK unavailable")
endif()

# Native Qwen4Exp reverse-engineering contract extractor.  This target is
# intentionally dependency-free and read-only: it audits real shard manifests
# before any operator is lowered into the executable Vulkan graph.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_reverse_engineer.cpp")
    add_executable(deep2_reverse_engineer tools/deep2_reverse_engineer.cpp)
    target_compile_features(deep2_reverse_engineer PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(deep2_reverse_engineer PRIVATE /EHsc $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_reverse_engineer PRIVATE -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    set_target_properties(deep2_reverse_engineer PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "deep2_reverse_engineer enabled (native Qwen4Exp contract audit)")
endif()

# GDN lowering contract and independent state-continuity harness.  This target
# intentionally stops at reference arithmetic; it must not be treated as GPU
# execution or Qwen4Exp certification until a production descriptor path owns
# the shader dispatch and an independent model trace passes.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_gdn_parity_harness.cpp")
    add_executable(deep2_gdn_parity_harness
        tools/deep2_gdn_parity_harness.cpp
        src/deep2/op_gdn.cpp)
    target_include_directories(deep2_gdn_parity_harness PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR})
    target_compile_features(deep2_gdn_parity_harness PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(deep2_gdn_parity_harness PRIVATE /EHsc $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_gdn_parity_harness PRIVATE -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    set_target_properties(deep2_gdn_parity_harness PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    add_test(NAME deep2_gdn_reference_contract
        COMMAND deep2_gdn_parity_harness)
    message(STATUS "deep2_gdn_parity_harness enabled (reference-only GDN contract)")
endif()

find_program(GLSLC_EXECUTABLE NAMES glslc
    HINTS "$ENV{VULKAN_SDK}/Bin" "$ENV{VULKAN_SDK}/bin")
if(EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_qwen4exp_gdn.comp" AND GLSLC_EXECUTABLE)
    add_custom_command(
        OUTPUT "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_qwen4exp_gdn.spv"
        COMMAND ${GLSLC_EXECUTABLE}
            "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_qwen4exp_gdn.comp"
            -o "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_qwen4exp_gdn.spv"
        DEPENDS "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_qwen4exp_gdn.comp"
        COMMENT "Compiling Qwen4Exp GDN shader")
    add_custom_target(deep2_qwen4exp_gdn_shader ALL
        DEPENDS "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_qwen4exp_gdn.spv")
endif()

# Accumulating packed-GEMV shader (partial-row tiling). Same 7-field push
# contract as deep2_qgemv_accum.comp; subgroup ops require SPIR-V 1.3.
if(EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_qgemv_accum.comp" AND GLSLC_EXECUTABLE)
    add_custom_command(
        OUTPUT "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_qgemv_accum.spv"
        COMMAND ${GLSLC_EXECUTABLE} --target-env=vulkan1.3
            "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_qgemv_accum.comp"
            -o "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_qgemv_accum.spv"
        DEPENDS "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_qgemv_accum.comp"
        COMMENT "Compiling accumulating packed-GEMV shader")
    add_custom_target(deep2_qgemv_accum_shader ALL
        DEPENDS "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_qgemv_accum.spv")
endif()

# D03-F F05-A: dedicated numerical-summary argmax shader (6 bindings, private
# descriptor layout; does not touch qSetLayout_).
if(EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_argmax_summary.comp" AND GLSLC_EXECUTABLE)
    add_custom_command(
        OUTPUT "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_argmax_summary.spv"
        COMMAND ${GLSLC_EXECUTABLE} --target-env=vulkan1.3
            "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_argmax_summary.comp"
            -o "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_argmax_summary.spv"
        DEPENDS "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_argmax_summary.comp"
        COMMENT "Compiling numerical-summary argmax shader")
    add_custom_target(deep2_argmax_summary_shader ALL
        DEPENDS "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_argmax_summary.spv")
endif()

# Qwen3.5 gated-attention shader.  Host dispatch integration is intentionally
# kept separate from the generic ops pipeline because this shader has six
# storage-buffer bindings and a distinct push-constant contract.
if(EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/shaders/attn_qwen35_gated.comp" AND GLSLC_EXECUTABLE)
    add_custom_command(
        OUTPUT "${CMAKE_SOURCE_DIR}/src/deep2/shaders/attn_qwen35_gated.spv"
        COMMAND ${GLSLC_EXECUTABLE}
            "${CMAKE_SOURCE_DIR}/src/deep2/shaders/attn_qwen35_gated.comp"
            -o "${CMAKE_SOURCE_DIR}/src/deep2/shaders/attn_qwen35_gated.spv"
        DEPENDS "${CMAKE_SOURCE_DIR}/src/deep2/shaders/attn_qwen35_gated.comp"
        COMMENT "Compiling Qwen3.5 gated-attention shader")
    add_custom_target(deep2_qwen35_gated_shader ALL
        DEPENDS "${CMAKE_SOURCE_DIR}/src/deep2/shaders/attn_qwen35_gated.spv")
endif()

# Native SSM/Mamba-2 depthwise causal convolution shader (Nemotron-H).
if(EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_ssm_conv1d.comp" AND GLSLC_EXECUTABLE)
    add_custom_command(
        OUTPUT "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_ssm_conv1d.spv"
        COMMAND ${GLSLC_EXECUTABLE}
            "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_ssm_conv1d.comp"
            -o "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_ssm_conv1d.spv"
        DEPENDS "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_ssm_conv1d.comp"
        COMMENT "Compiling SSM depthwise causal conv1d shader")
    add_custom_target(deep2_ssm_conv1d_shader ALL
        DEPENDS "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_ssm_conv1d.spv")
endif()

if(GLSLC_EXECUTABLE)
    # The resident Deep2 GEMV pipeline loads this checked-in SPIR-V at runtime.
    # Keep the artifact tied to its source so a correctness fix cannot silently
    # rebuild the host executable while continuing to run stale shader code.
    set(_deep2_resident_qgemv_source
        "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_qgemv.comp")
    set(_deep2_resident_qgemv_output
        "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_qgemv.spv")
    add_custom_command(
        OUTPUT "${_deep2_resident_qgemv_output}"
        COMMAND ${GLSLC_EXECUTABLE} -O --target-env=vulkan1.2
            "${_deep2_resident_qgemv_source}"
            -o "${_deep2_resident_qgemv_output}"
        DEPENDS "${_deep2_resident_qgemv_source}"
        VERBATIM
        COMMENT "Compiling resident Deep2 Q4/Q6 GEMV shader")
    add_custom_target(deep2_resident_qgemv_shader
        DEPENDS "${_deep2_resident_qgemv_output}")

    # Authoritative source for the zero-copy Q4_K pipeline. The runtime loads
    # "gemv_q4k.spv"; generate it from the SAME authoritative .comp source so
    # the prebuilt binary can never drift from source. Chained under the
    # resident shader target so every existing dependency rebuilds it.
    set(_deep2_q4k_resident_output
        "${CMAKE_SOURCE_DIR}/src/deep2/shaders/gemv_q4k.spv")
    add_custom_command(
        OUTPUT "${_deep2_q4k_resident_output}"
        COMMAND ${GLSLC_EXECUTABLE} -O --target-env=vulkan1.2
            "${_deep2_resident_qgemv_source}"
            -o "${_deep2_q4k_resident_output}"
        DEPENDS "${_deep2_resident_qgemv_source}"
        VERBATIM
        COMMENT "Compiling authoritative Q4_K zero-copy GEMV shader (gemv_q4k.spv)")
    add_custom_target(deep2_q4k_resident_shader
        DEPENDS "${_deep2_q4k_resident_output}")
    add_dependencies(deep2_resident_qgemv_shader deep2_q4k_resident_shader)

    # V02: authoritative group-local gated RMSNorm shader (Nemotron-H Mamba-2).
    set(_deep2_ssm_norm_source
        "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_ssm_norm.comp")
    set(_deep2_ssm_norm_output
        "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_ssm_norm.spv")
    add_custom_command(
        OUTPUT "${_deep2_ssm_norm_output}"
        COMMAND ${GLSLC_EXECUTABLE} -O --target-env=vulkan1.2
            "${_deep2_ssm_norm_source}"
            -o "${_deep2_ssm_norm_output}"
        DEPENDS "${_deep2_ssm_norm_source}"
        VERBATIM
        COMMENT "Compiling Deep2 group-local gated RMSNorm shader")
    add_custom_target(deep2_ssm_norm_shader
        DEPENDS "${_deep2_ssm_norm_output}")
    add_dependencies(deep2_resident_qgemv_shader deep2_ssm_norm_shader)

    # V03: authoritative causal depthwise conv1d shader (Nemotron-H Mamba-2).
    set(_deep2_ssm_conv_source
        "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_ssm_conv.comp")
    set(_deep2_ssm_conv_output
        "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_ssm_conv.spv")
    add_custom_command(
        OUTPUT "${_deep2_ssm_conv_output}"
        COMMAND ${GLSLC_EXECUTABLE} -O --target-env=vulkan1.2
            "${_deep2_ssm_conv_source}"
            -o "${_deep2_ssm_conv_output}"
        DEPENDS "${_deep2_ssm_conv_source}"
        VERBATIM
        COMMENT "Compiling Deep2 causal conv1d shader")
    add_custom_target(deep2_ssm_conv_shader
        DEPENDS "${_deep2_ssm_conv_output}")
    add_dependencies(deep2_resident_qgemv_shader deep2_ssm_conv_shader)

    # V04: authoritative selective recurrent scan shader (Nemotron-H Mamba-2).
    set(_deep2_ssm_scan_source
        "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_ssm_scan.comp")
    set(_deep2_ssm_scan_output
        "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_ssm_scan.spv")
    add_custom_command(
        OUTPUT "${_deep2_ssm_scan_output}"
        COMMAND ${GLSLC_EXECUTABLE} -O --target-env=vulkan1.2
            "${_deep2_ssm_scan_source}"
            -o "${_deep2_ssm_scan_output}"
        DEPENDS "${_deep2_ssm_scan_source}"
        VERBATIM
        COMMENT "Compiling Deep2 selective scan shader")
    add_custom_target(deep2_ssm_scan_shader
        DEPENDS "${_deep2_ssm_scan_output}")
    add_dependencies(deep2_resident_qgemv_shader deep2_ssm_scan_shader)

    set(_deep2_tiled4x_qgemv_source
        "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_qgemv_tiled4x.comp")
    set(_deep2_tiled4x_qgemv_output
        "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_qgemv_tiled4x.spv")
    add_custom_command(
        OUTPUT "${_deep2_tiled4x_qgemv_output}"
        COMMAND ${GLSLC_EXECUTABLE} -O --target-env=vulkan1.3
            "${_deep2_tiled4x_qgemv_source}"
            -o "${_deep2_tiled4x_qgemv_output}"
        DEPENDS "${_deep2_tiled4x_qgemv_source}"
        VERBATIM
        COMMENT "Compiling tiled Deep2 Q4_K GEMV shader")
    add_custom_target(deep2_tiled4x_qgemv_shader
        DEPENDS "${_deep2_tiled4x_qgemv_output}")

    # D10-A: native Vulkan range-decoder for REAPSELF Entropy blocks.
    set(_deep2_entropy_decode_source
        "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_entropy_decode.comp")
    set(_deep2_entropy_decode_output
        "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_entropy_decode.spv")
    add_custom_command(
        OUTPUT "${_deep2_entropy_decode_output}"
        COMMAND ${GLSLC_EXECUTABLE} -O --target-env=vulkan1.2
            "${_deep2_entropy_decode_source}"
            -o "${_deep2_entropy_decode_output}"
        DEPENDS "${_deep2_entropy_decode_source}"
        VERBATIM
        COMMENT "Compiling native REAPSELF entropy decode shader")
    add_custom_target(deep2_entropy_decode_shader
        DEPENDS "${_deep2_entropy_decode_output}")

    # REC-05B: independent CPU Q4_K numerical oracle (no GPU deps).
    if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_q4k_cpu_oracle.cpp")
        add_executable(deep2_q4k_cpu_oracle tools/deep2_q4k_cpu_oracle.cpp)
        if(MSVC)
            target_compile_options(deep2_q4k_cpu_oracle PRIVATE /std:c++20 /utf-8)
        else()
            target_compile_options(deep2_q4k_cpu_oracle PRIVATE -std=c++20)
        endif()
        set_target_properties(deep2_q4k_cpu_oracle PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
    endif()

    # The fused MoE accumulator uses the checked-in spec-ops shader for its
    # scaled-add operation.  Keep this binary tied to the GLSL source just as
    # the resident GEMV shader is, otherwise a host-side fix can run against a
    # stale spec_ops.spv and silently lose the device contribution.
    set(_deep2_spec_ops_source
        "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_spec_ops.comp")
    set(_deep2_spec_ops_output
        "${CMAKE_SOURCE_DIR}/src/deep2/shaders/deep2_spec_ops.spv")
    add_custom_command(
        OUTPUT "${_deep2_spec_ops_output}"
        COMMAND ${GLSLC_EXECUTABLE} -O --target-env=vulkan1.3
            "${_deep2_spec_ops_source}"
            -o "${_deep2_spec_ops_output}"
        DEPENDS "${_deep2_spec_ops_source}"
        VERBATIM
        COMMENT "Compiling Deep2 fused spec-ops shader")
    add_custom_target(deep2_spec_ops_shader
        DEPENDS "${_deep2_spec_ops_output}")

    # Every consumer that can bind the resident QGEMV pipeline must depend on
    # the generated SPIR-V.  Without this edge, a shader-only correction can
    # rebuild the host executable while leaving a stale checked-in artifact
    # in place for parity or GPU smoke tests.
    if(TARGET deep2_parity_trace)
        add_dependencies(deep2_parity_trace deep2_resident_qgemv_shader)
    endif()

    # Quant GEMV is intentionally specialized by format.  Keeping one
    # runtime type-switch shader forces the register allocator and control
    # flow to pay for the worst Q6 path on every invocation.  This target
    # compiles every supported packed format and fails the build immediately
    # if glslc cannot produce an artifact (never mask stderr/exit status).
    set(_rawrxd_quant_specialized_outputs)
    foreach(_tile row4 row8)
        foreach(_quant_kind q4k=0 q6k=1 q2k=5 q3k=6 q5k=8)
            string(REPLACE "=" ";" _kind_pair "${_quant_kind}")
            list(GET _kind_pair 0 _kind_name)
            list(GET _kind_pair 1 _kind_id)
            set(_quant_src "${CMAKE_SOURCE_DIR}/tools/shaders/quant_dot_${_tile}.comp")
            set(_quant_out "${CMAKE_SOURCE_DIR}/tools/shaders/quant_dot_${_tile}_${_kind_name}_specialized.spv")
            add_custom_command(
                OUTPUT "${_quant_out}"
                COMMAND ${GLSLC_EXECUTABLE} -O --target-env=vulkan1.2
                    "-DDEEP2_SPECIALIZED_KIND=${_kind_id}"
                    "${_quant_src}" -o "${_quant_out}"
                DEPENDS "${_quant_src}"
                VERBATIM
                COMMENT "Compiling specialized ${_tile} ${_kind_name} quant GEMV")
            list(APPEND _rawrxd_quant_specialized_outputs "${_quant_out}")
        endforeach()
    endforeach()
    add_custom_target(deep2_quant_specialized_shaders ALL
        DEPENDS ${_rawrxd_quant_specialized_outputs})

    set(_rawrxd_qwen4exp_operator_shader_sources
        deep2_qwen4exp_ple
        deep2_qwen4exp_hc_combine
        deep2_qwen4exp_qsa_score
        deep2_qwen4exp_moe_router)
    set(_rawrxd_qwen4exp_operator_shader_outputs)
    foreach(_shader ${_rawrxd_qwen4exp_operator_shader_sources})
        add_custom_command(
            OUTPUT "${CMAKE_SOURCE_DIR}/src/deep2/shaders/${_shader}.spv"
            COMMAND ${GLSLC_EXECUTABLE}
                "${CMAKE_SOURCE_DIR}/src/deep2/shaders/${_shader}.comp"
                -o "${CMAKE_SOURCE_DIR}/src/deep2/shaders/${_shader}.spv"
            DEPENDS "${CMAKE_SOURCE_DIR}/src/deep2/shaders/${_shader}.comp"
            COMMENT "Compiling Qwen4Exp ${_shader} shader")
        list(APPEND _rawrxd_qwen4exp_operator_shader_outputs
            "${CMAKE_SOURCE_DIR}/src/deep2/shaders/${_shader}.spv")
    endforeach()
    add_custom_target(deep2_qwen4exp_operator_shaders ALL
        DEPENDS ${_rawrxd_qwen4exp_operator_shader_outputs})

    # Remaining SPIR-V modules loaded by name at runtime. Each entry is
    # source|output|flags so a fresh clone produces every runtime shader.
    set(_rawrxd_runtime_shader_specs
        "src/deep2/shaders/deep2_ops.comp|src/deep2/shaders/deep2_ops.spv|"
        "src/backend/gemv_q4k_dump.comp|src/deep2/shaders/gemv_q4k_dump.spv|-O,--target-env=vulkan1.3"
        "src/deep2/shaders/deep2_argmax.comp|src/deep2/shaders/deep2_argmax.spv|"
        "src/deep2/shaders/deep2_b33_splitkv_partial.comp|src/deep2/shaders/deep2_b33_splitkv_partial.spv|"
        "src/deep2/shaders/deep2_b34_splitkv_reduce.comp|src/deep2/shaders/deep2_b34_splitkv_reduce.spv|"
        "src/deep2/shaders/deep2_mla_attention.comp|src/deep2/shaders/attn_decode_mla.spv|"
        "src/deep2/shaders/deep2_moe_topk.comp|src/deep2/shaders/deep2_moe_topk.spv|-O,--target-env=vulkan1.1"
        "src/deep2/shaders/deep2_qgemv_nvfp4.comp|src/deep2/shaders/deep2_qgemv_nvfp4.spv|-O,--target-env=vulkan1.2"
        "src/deep2/shaders/deep2_spec_accept.comp|src/deep2/shaders/deep2_spec_accept.spv|-O,--target-env=vulkan1.2"
        "src/deep2/shaders/deep2_spec_attn.comp|src/deep2/shaders/deep2_spec_attn.spv|-O,--target-env=vulkan1.2"
        "src/deep2/shaders/deep2_qgemv_batch.comp|src/deep2/shaders/deep2_qgemv_batch.spv|-O,--target-env=vulkan1.3"
        "src/deep2/shaders/deep2_qgemv_batch4row.comp|src/deep2/shaders/deep2_qgemv_batch4row.spv|-O,--target-env=vulkan1.3"
        "src/deep2/shaders/deep2_qgemv_batch8row.comp|src/deep2/shaders/deep2_qgemv_batch8row.spv|-O,--target-env=vulkan1.3"
        "tools/shaders/fp16_gemv.comp|tools/shaders/fp16_gemv.spv|"
        "tools/shaders/fp16_gemv_row4.comp|tools/shaders/fp16_gemv_row4.spv|"
        "tools/shaders/quant_attn_decode.comp|tools/shaders/quant_attn_decode.spv|"
        "tools/shaders/matmul_fixed.comp|tools/shaders/matmul_fixed.spv|-O,--target-env=vulkan1.2"
        "tools/shaders/quant_dot.comp|tools/shaders/quant_dot.spv|-O,--target-env=vulkan1.2"
        "tools/shaders/rope_fixed.comp|tools/shaders/rope_fixed.spv|-O,--target-env=vulkan1.2"
        "tools/shaders/quant_dot_row4.comp|tools/shaders/quant_dot_row4.spv|-O,--target-env=vulkan1.2"
        "tools/shaders/quant_dot_row8.comp|tools/shaders/quant_dot_row8.spv|-O,--target-env=vulkan1.2"
        "tools/shaders/quant_dot_row4.comp|tools/shaders/quant_dot_row4_q6tile.spv|-O,--target-env=vulkan1.2,-DDEEP2_Q6_SHARED_TILE=1"
        "tools/shaders/quant_dot_row8.comp|tools/shaders/quant_dot_row8_q6tile.spv|-O,--target-env=vulkan1.2,-DDEEP2_Q6_SHARED_TILE=1")
    set(_rawrxd_runtime_shader_outputs)
    foreach(_spec ${_rawrxd_runtime_shader_specs})
        string(REPLACE "|" ";" _spec_parts "${_spec}")
        list(GET _spec_parts 0 _shader_src)
        list(GET _spec_parts 1 _shader_out)
        list(GET _spec_parts 2 _shader_flags)
        string(REPLACE "," ";" _shader_flags "${_shader_flags}")
        add_custom_command(
            OUTPUT "${CMAKE_SOURCE_DIR}/${_shader_out}"
            COMMAND ${GLSLC_EXECUTABLE} ${_shader_flags}
                "${CMAKE_SOURCE_DIR}/${_shader_src}"
                -o "${CMAKE_SOURCE_DIR}/${_shader_out}"
            DEPENDS "${CMAKE_SOURCE_DIR}/${_shader_src}"
            VERBATIM
            COMMENT "Compiling runtime shader ${_shader_out}")
        list(APPEND _rawrxd_runtime_shader_outputs "${CMAKE_SOURCE_DIR}/${_shader_out}")
    endforeach()
    add_custom_target(rawrxd_runtime_shaders ALL
        DEPENDS ${_rawrxd_runtime_shader_outputs})
    add_dependencies(deep2_resident_qgemv_shader rawrxd_runtime_shaders)
endif()
# Every shader target must be built whenever a GPU consumer is built, including
# builds that name individual targets instead of ALL_BUILD.
if(TARGET deep2_resident_qgemv_shader)
    foreach(_shader_target deep2_qwen4exp_gdn_shader deep2_qgemv_accum_shader deep2_argmax_summary_shader
            deep2_qwen35_gated_shader deep2_ssm_conv1d_shader deep2_tiled4x_qgemv_shader
            deep2_entropy_decode_shader deep2_spec_ops_shader deep2_quant_specialized_shaders
            deep2_qwen4exp_operator_shaders)
        if(TARGET ${_shader_target})
            add_dependencies(deep2_resident_qgemv_shader ${_shader_target})
        endif()
    endforeach()
endif()

# CPU operator contract harness. It exercises the exact Qwen4Exp geometry for
# PLE, hyperconnections, QSA scoring/selection, and sparse-MoE routing. Expert
# execution remains fail-closed until IQ2_S/MXFP4 dequantization is certified.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_qwen4exp_operator_harness.cpp")
    add_executable(deep2_qwen4exp_operator_harness
        tools/deep2_qwen4exp_operator_harness.cpp
        src/deep2/op_ple.cpp
        src/deep2/op_hyperconnection.cpp
        src/deep2/op_qsa.cpp
        src/deep2/op_sparse_moe.cpp)
    target_include_directories(deep2_qwen4exp_operator_harness PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR})
    target_compile_features(deep2_qwen4exp_operator_harness PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(deep2_qwen4exp_operator_harness PRIVATE /EHsc $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_qwen4exp_operator_harness PRIVATE -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    set_target_properties(deep2_qwen4exp_operator_harness PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    add_test(NAME deep2_qwen4exp_operator_contract
        COMMAND deep2_qwen4exp_operator_harness)
    message(STATUS "deep2_qwen4exp_operator_harness enabled (PLE/HC/QSA/MoE contracts)")
endif()

# Physical Vulkan topology telemetry. This target reports real device heaps and
# queues only; it is deliberately separate from the certifier and never claims
# an operator allocation or execution.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_dynamic_interceptor.cpp" AND EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/generic_vulkan_matmul.cpp" AND Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(deep2_dynamic_interceptor tools/deep2_dynamic_interceptor.cpp)
    target_include_directories(deep2_dynamic_interceptor PRIVATE ${_rawrxd_vk_sdk_inc})
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_dynamic_interceptor PRIVATE Vulkan::Vulkan)
    endif()
    target_compile_features(deep2_dynamic_interceptor PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(deep2_dynamic_interceptor PRIVATE /EHsc $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_dynamic_interceptor PRIVATE -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    set_target_properties(deep2_dynamic_interceptor PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "deep2_dynamic_interceptor enabled (real Vulkan topology telemetry)")
endif()

# Qwen4Exp shader-to-Vulkan wiring probe. It creates real PLE and
# Hyperconnection pipeline objects but submits no inference work.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_qwen4exp_pipeline_probe.cpp" AND EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/generic_vulkan_matmul.cpp" AND Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(deep2_qwen4exp_pipeline_probe tools/deep2_qwen4exp_pipeline_probe.cpp)
    target_include_directories(deep2_qwen4exp_pipeline_probe PRIVATE ${_rawrxd_vk_sdk_inc})
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_qwen4exp_pipeline_probe PRIVATE Vulkan::Vulkan)
    endif()
    target_compile_features(deep2_qwen4exp_pipeline_probe PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(deep2_qwen4exp_pipeline_probe PRIVATE /EHsc $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_qwen4exp_pipeline_probe PRIVATE -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    set_target_properties(deep2_qwen4exp_pipeline_probe PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "deep2_qwen4exp_pipeline_probe enabled (physical shader wiring)" )
endif()

# Real isolated GDN execution probe. This allocates synthetic Qwen4Exp-shaped
# buffers, submits one Vulkan dispatch, and compares output plus recurrent state
# against the independent CPU reference. It is an operator certificate only;
# it never advances the Qwen4Exp full-model gate.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_qwen4exp_gdn_probe.cpp" AND
   EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/op_gdn.cpp" AND
   Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(deep2_qwen4exp_gdn_probe
        tools/deep2_qwen4exp_gdn_probe.cpp
        src/deep2/op_gdn.cpp)
    target_include_directories(deep2_qwen4exp_gdn_probe PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR} ${_rawrxd_vk_sdk_inc})
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_qwen4exp_gdn_probe PRIVATE Vulkan::Vulkan)
    endif()
    target_compile_features(deep2_qwen4exp_gdn_probe PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(deep2_qwen4exp_gdn_probe PRIVATE /EHsc $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_qwen4exp_gdn_probe PRIVATE -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    if(TARGET deep2_qwen4exp_gdn_shader)
        add_dependencies(deep2_qwen4exp_gdn_probe deep2_qwen4exp_gdn_shader)
    endif()
    set_target_properties(deep2_qwen4exp_gdn_probe PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "deep2_qwen4exp_gdn_probe enabled (real isolated GDN dispatch)")
endif()

# Real isolated GPU probes for the remaining Qwen4Exp scalar operators. These
# use bounded synthetic buffers and independent CPU contracts; they do not
# admit the full model or alter the production executor's fail-closed boundary.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_qwen4exp_operator_probe.cpp" AND
   EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/op_ple.cpp" AND
   Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(deep2_qwen4exp_operator_probe
        tools/deep2_qwen4exp_operator_probe.cpp
        src/deep2/op_ple.cpp
        src/deep2/op_hyperconnection.cpp
        src/deep2/op_qsa.cpp
        src/deep2/op_sparse_moe.cpp)
    target_include_directories(deep2_qwen4exp_operator_probe PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR} ${_rawrxd_vk_sdk_inc})
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_qwen4exp_operator_probe PRIVATE Vulkan::Vulkan)
    endif()
    target_compile_features(deep2_qwen4exp_operator_probe PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(deep2_qwen4exp_operator_probe PRIVATE /EHsc $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_qwen4exp_operator_probe PRIVATE -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    if(TARGET deep2_qwen4exp_operator_shaders)
        add_dependencies(deep2_qwen4exp_operator_probe deep2_qwen4exp_operator_shaders)
    endif()
    set_target_properties(deep2_qwen4exp_operator_probe PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    add_test(NAME deep2_qwen4exp_operator_gpu_probe
        COMMAND deep2_qwen4exp_operator_probe
            "${CMAKE_SOURCE_DIR}/src/deep2/shaders/")
    message(STATUS "deep2_qwen4exp_operator_probe enabled (PLE/HC/QSA/router GPU dispatch)")
endif()

# Canonical GGML Vulkan quantization probe.  Deep2's hand-written quant-dot
# shader intentionally remains limited to its certified Q2/Q4/Q6 layouts;
# this target proves that the bundled GGML Vulkan backend can execute the
# Qwen4Exp expert formats (IQ2_S and MXFP4) without a CPU expansion.  It is a
# prerequisite for production MoE lowering, not a full-model certificate.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_generic_vulkan_quant_probe.cpp" AND
   EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/generic_vulkan_matmul.cpp" AND
   Vulkan_FOUND AND _rawrxd_vk_sdk_inc AND TARGET ggml-vulkan)
    add_executable(deep2_generic_vulkan_quant_probe
        tools/deep2_generic_vulkan_quant_probe.cpp
        src/deep2/generic_vulkan_matmul.cpp)
    target_include_directories(deep2_generic_vulkan_quant_probe PRIVATE
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
        ${_rawrxd_vk_sdk_inc})
    target_link_libraries(deep2_generic_vulkan_quant_probe PRIVATE
        ggml-vulkan ggml)
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_generic_vulkan_quant_probe PRIVATE Vulkan::Vulkan)
    endif()
    target_compile_features(deep2_generic_vulkan_quant_probe PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(deep2_generic_vulkan_quant_probe PRIVATE /EHsc $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_generic_vulkan_quant_probe PRIVATE -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    set_target_properties(deep2_generic_vulkan_quant_probe PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    add_test(NAME deep2_generic_vulkan_quant_probe
        COMMAND deep2_generic_vulkan_quant_probe)
    message(STATUS "deep2_generic_vulkan_quant_probe enabled (canonical IQ2_S/MXFP4 GPU path)")
endif()

# Enterprise source-to-parity closure manifest.  This read-only target hashes
# the reverse-engineered contract, executor boundary, shader source/SPIR-V,
# pipeline probe, and independent parity references.  It deliberately records
# command submission and full-model execution as NOT_RUN until ExecuteToken
# owns descriptor updates and real dispatches for every Qwen4Exp operator.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_enterprise_manifest.cpp")
    add_executable(deep2_enterprise_manifest tools/deep2_enterprise_manifest.cpp)
    target_compile_features(deep2_enterprise_manifest PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(deep2_enterprise_manifest PRIVATE /EHsc $<$<CONFIG:Release>:/O2>)
        target_link_libraries(deep2_enterprise_manifest PRIVATE Bcrypt)
    else()
        target_compile_options(deep2_enterprise_manifest PRIVATE -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    set_target_properties(deep2_enterprise_manifest PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "deep2_enterprise_manifest enabled (source-to-parity closure receipt)")
endif()

# Gate 7 D1 â?" batched multi-token prefill full-logit parity.
# RAWRXD_DEEP2_D1_PREFILL_PARITY verifies Executor::PrefillBatch against the
# serial ExecuteToken path: full-logit BIT_EXACT over a prefix sweep + causal
# KV via continued decode. Same source set as deep2_parity_trace so the
# batched path is exercised against the identical kernels the cert path uses.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_d1_prefill_parity.cpp" AND EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/generic_vulkan_matmul.cpp" AND Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(deep2_d1_prefill_parity
        tools/deep2_d1_prefill_parity.cpp
        src/deep2/runtime_graph_executor.cpp
        src/deep2/moe_timing_graph.cpp
        src/deep2/generic_vulkan_matmul.cpp
        src/deep2/op_linear.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/asm_stubs.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/op_gdn.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/input_sanitizer.cpp
        src/utils/Diagnostics.cpp
    )
    target_include_directories(deep2_d1_prefill_parity PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${_rawrxd_vk_sdk_inc}
    )
    if(TARGET ggml_interface)
        target_link_libraries(deep2_d1_prefill_parity PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_d1_prefill_parity PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_d1_prefill_parity PRIVATE ggml-vulkan)
    endif()
    if(TARGET rawrxd_compression_core)
        target_link_libraries(deep2_d1_prefill_parity PRIVATE rawrxd_compression_core)
    endif()
    if(MSVC)
        target_compile_options(deep2_d1_prefill_parity PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_d1_prefill_parity PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    target_compile_definitions(deep2_d1_prefill_parity PRIVATE
        NOMINMAX _CRT_SECURE_NO_WARNINGS
        DEEP2_SHADER_DIR="${CMAKE_SOURCE_DIR}/src/deep2/shaders"
    )
    set_target_properties(deep2_d1_prefill_parity PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "deep2_d1_prefill_parity enabled (D1 batched-prefill parity; ggml + Vulkan SDK)")
else()
    message(STATUS "deep2_d1_prefill_parity EXCLUDED: tool source or Vulkan SDK unavailable")
endif()

# Gate 8 â?" Speculative Verification Benchmark (RAWRXD_DEEP2_SPEC_VERIFY_001).
#
# Measures Deep2 native batched speculative verification against the serial
# greedy decode path on a REAL GGUF, with per-workload (code/prose) acceptance
# rates. The fused LM-head path (DispatchGemvQ4KBatch) is exercised when the
# model has a Q4_K LM head and perPosLogits is requested.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_spec_bench.cpp" AND EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/generic_vulkan_matmul.cpp" AND Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(deep2_spec_bench
        tools/deep2_spec_bench.cpp
        src/deep2/runtime_graph_executor.cpp
        src/deep2/generic_vulkan_matmul.cpp
        src/deep2/op_linear.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/asm_stubs.cpp
        src/deep2/deep2_speculative.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/op_gdn.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/input_sanitizer.cpp
        src/utils/Diagnostics.cpp
    )
    target_include_directories(deep2_spec_bench PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${_rawrxd_vk_sdk_inc}
    )
    # gguf_loader.cpp includes codec/compression_core.h and calls
    # rawrxd::compression::{compress,decompress}. Without this the compressed
    # GGUF path resolves at compile time and fails at link time with two
    # unresolved externals; the compression core is dependency-free (zlib-only)
    # so this does not drag Deep2 or Qt into the target.
    if(TARGET rawrxd_compression_core)
        target_link_libraries(deep2_spec_bench PRIVATE rawrxd_compression_core)
    endif()
    if(TARGET ggml_interface)
        target_link_libraries(deep2_spec_bench PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_spec_bench PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_spec_bench PRIVATE ggml-vulkan)
    endif()
    if(MSVC)
        target_compile_options(deep2_spec_bench PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_spec_bench PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    target_compile_definitions(deep2_spec_bench PRIVATE
        NOMINMAX _CRT_SECURE_NO_WARNINGS
        RAWRXD_TOOL_OWNS_FP16_GEMV=1
        DEEP2_SHADER_DIR="${CMAKE_SOURCE_DIR}/src/deep2/shaders"
    )
    set_target_properties(deep2_spec_bench PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "deep2_spec_bench enabled (Speculative verification benchmark; ggml + Vulkan SDK)")
else()
    message(STATUS "deep2_spec_bench EXCLUDED: tool source or Vulkan SDK unavailable")
endif()

# HEXMAG_PARALLEL_WORKTREE_001 â?" HexMag parallel swarm execution certification.
# Requires MASM (RAWR_HAS_MASM) and HexMag runtime sources.
# Note: hexmag_finalize_policy is header-only (inline); hexmag_client is not yet implemented.
if(FALSE AND EXISTS "${CMAKE_SOURCE_DIR}/~dev/rawrxd/tests/hexmag_repeat_tuner_cert.cpp" AND
   EXISTS "${CMAKE_SOURCE_DIR}/~dev/rawrxd/src/asm/RawrXD_HexMag_RepeatTuner.asm" AND
   EXISTS "${CMAKE_SOURCE_DIR}/~dev/rawrxd/src/asm/RawrXD_HexMag_Swarm.asm" AND
   EXISTS "${CMAKE_SOURCE_DIR}/~dev/rawrxd/src/core/hexmag_runtime_controller.cpp" AND
   EXISTS "${CMAKE_SOURCE_DIR}/~dev/rawrxd/src/core/hexmag_control_plane.cpp" AND
   EXISTS "${CMAKE_SOURCE_DIR}/~dev/rawrxd/src/core/hexmag_oracle_binder.cpp")
    # Repeat tuner MASM object library
    add_library(rawrxd_hexmag_repeat OBJECT
        ${CMAKE_SOURCE_DIR}/~dev/rawrxd/src/asm/RawrXD_HexMag_RepeatTuner.asm
    )
    set_source_files_properties(${CMAKE_SOURCE_DIR}/~dev/rawrxd/src/asm/RawrXD_HexMag_RepeatTuner.asm
        PROPERTIES LANGUAGE ASM_MASM)
    # Without LINKER_LANGUAGE CMake resolves the object library's language from
    # the target's first CXX source (none here) and then applies the C++ compile
    # rules to the assembler, emitting A4018 warnings for every /Zc /GS /MD flag
    # and leaving the expected .obj unproduced. Pin it to MASM.
    set_target_properties(rawrxd_hexmag_repeat PROPERTIES
        LINKER_LANGUAGE ASM_MASM
    )
    if(MSVC)
        # MASM-specific options only (no C++ options), scoped by language so they
        # can never be mirrored onto a CXX translation unit.
        target_compile_options(rawrxd_hexmag_repeat PRIVATE
            $<$<COMPILE_LANGUAGE:ASM_MASM>:/Zi /Cx /W3 /errorReport:prompt>
        )
    endif()

    # HexMag repeat tuner cert
    add_executable(hexmag_repeat_tuner_cert
        ${CMAKE_SOURCE_DIR}/~dev/rawrxd/tests/hexmag_repeat_tuner_cert.cpp
        $<TARGET_OBJECTS:rawrxd_hexmag_repeat>
    )
    target_include_directories(hexmag_repeat_tuner_cert PRIVATE
        ${CMAKE_SOURCE_DIR}/~dev/rawrxd/src/agentic
        ${CMAKE_SOURCE_DIR}/~dev/rawrxd/src
    )
    target_compile_definitions(hexmag_repeat_tuner_cert PRIVATE RAWR_HAS_MASM=1)
    if(MSVC)
        target_compile_options(hexmag_repeat_tuner_cert PRIVATE /EHsc /W4 /std:c++20)
    endif()
    set_target_properties(hexmag_repeat_tuner_cert PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "[Agentic] HexMag repeat tuner cert: hexmag_repeat_tuner_cert")

    # HexMag IDE E2E cert (uses runtime controller, control plane, oracle binder, swarm MASM)
    add_executable(hexmag_ide_e2e_cert
        ${CMAKE_SOURCE_DIR}/~dev/rawrxd/tests/hexmag_ide_e2e_cert.cpp
        ${CMAKE_SOURCE_DIR}/~dev/rawrxd/src/core/hexmag_runtime_controller.cpp
        ${CMAKE_SOURCE_DIR}/~dev/rawrxd/src/core/hexmag_control_plane.cpp
        ${CMAKE_SOURCE_DIR}/~dev/rawrxd/src/core/hexmag_oracle_binder.cpp
        ${CMAKE_SOURCE_DIR}/~dev/rawrxd/src/asm/RawrXD_HexMag_Swarm.asm
        $<TARGET_OBJECTS:rawrxd_hexmag_repeat>
    )
    set_source_files_properties(${CMAKE_SOURCE_DIR}/~dev/rawrxd/src/asm/RawrXD_HexMag_Swarm.asm
        PROPERTIES LANGUAGE ASM_MASM)
    target_include_directories(hexmag_ide_e2e_cert PRIVATE
        ${CMAKE_SOURCE_DIR}/~dev/rawrxd/src
        ${CMAKE_SOURCE_DIR}/~dev/rawrxd/src/agentic
        ${CMAKE_SOURCE_DIR}/include
    )
    target_compile_definitions(hexmag_ide_e2e_cert PRIVATE RAWR_HAS_MASM=1)
    if(MSVC)
        # C++ options for C++ sources, MASM options for MASM sources
        target_compile_options(hexmag_ide_e2e_cert PRIVATE
            $<$<COMPILE_LANGUAGE:CXX>:/EHsc /W4 /std:c++20>
            $<$<COMPILE_LANGUAGE:ASM_MASM>:/Zi /Cx /W3 /errorReport:prompt>
        )
    endif()
    set_target_properties(hexmag_ide_e2e_cert PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "[Agentic] HexMag IDE E2E cert: hexmag_ide_e2e_cert")

    # HexMag runtime controller cert (uses runtime controller, control plane, oracle binder, swarm MASM)
    add_executable(hexmag_runtime_controller_cert
        ${CMAKE_SOURCE_DIR}/~dev/rawrxd/tests/hexmag_runtime_controller_cert.cpp
        ${CMAKE_SOURCE_DIR}/~dev/rawrxd/src/core/hexmag_runtime_controller.cpp
        ${CMAKE_SOURCE_DIR}/~dev/rawrxd/src/core/hexmag_control_plane.cpp
        ${CMAKE_SOURCE_DIR}/~dev/rawrxd/src/core/hexmag_oracle_binder.cpp
        ${CMAKE_SOURCE_DIR}/~dev/rawrxd/src/asm/RawrXD_HexMag_Swarm.asm
        $<TARGET_OBJECTS:rawrxd_hexmag_repeat>
    )
    set_source_files_properties(${CMAKE_SOURCE_DIR}/~dev/rawrxd/src/asm/RawrXD_HexMag_Swarm.asm
        PROPERTIES LANGUAGE ASM_MASM)
    target_include_directories(hexmag_runtime_controller_cert PRIVATE
        ${CMAKE_SOURCE_DIR}/~dev/rawrxd/src
        ${CMAKE_SOURCE_DIR}/include
    )
    target_compile_definitions(hexmag_runtime_controller_cert PRIVATE RAWR_HAS_MASM=1)
    if(MSVC)
        target_compile_options(hexmag_runtime_controller_cert PRIVATE
            $<$<COMPILE_LANGUAGE:CXX>:/EHsc /W4 /std:c++20>
            $<$<COMPILE_LANGUAGE:ASM_MASM>:/Zi /Cx /W3 /errorReport:prompt>
        )
    endif()
    set_target_properties(hexmag_runtime_controller_cert PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "[Agentic] HexMag runtime controller cert: hexmag_runtime_controller_cert")
else()
    message(STATUS "HexMag cert targets EXCLUDED: required sources not found")
endif()

# Gate 11 â?" Long-Context KV Correctness (DEEP2_CONTEXT_SCALING_001).
# Progress through 4K, 32K, 128K, 512K, and 1M where supported.
# Verify KV contents, memory residency, position handling, and measured decode scaling.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_context_scaling.cpp" AND EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/generic_vulkan_matmul.cpp" AND Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(deep2_context_scaling
        tools/deep2_context_scaling.cpp
        src/deep2/runtime_graph_executor.cpp
        src/deep2/moe_timing_graph.cpp
        src/deep2/generic_vulkan_matmul.cpp
        src/deep2/op_linear.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/asm_stubs.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/op_gdn.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/input_sanitizer.cpp
        src/utils/Diagnostics.cpp
    )
    target_include_directories(deep2_context_scaling PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${_rawrxd_vk_sdk_inc}
    )
    if(TARGET ggml_interface)
        target_link_libraries(deep2_context_scaling PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_context_scaling PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_context_scaling PRIVATE ggml-vulkan)
    endif()
    if(TARGET rawrxd_compression_core)
        target_link_libraries(deep2_context_scaling PRIVATE rawrxd_compression_core)
    endif()
    if(MSVC)
        target_compile_options(deep2_context_scaling PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_context_scaling PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    target_compile_definitions(deep2_context_scaling PRIVATE
        NOMINMAX _CRT_SECURE_NO_WARNINGS
        RAWRXD_TOOL_OWNS_FP16_GEMV=1
        DEEP2_SHADER_DIR="${CMAKE_SOURCE_DIR}/src/deep2/shaders"
    )
    set_target_properties(deep2_context_scaling PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "deep2_context_scaling enabled (Long-context KV certification; ggml + Vulkan SDK)")
else()
    message(STATUS "deep2_context_scaling EXCLUDED: tool source or Vulkan SDK unavailable")
endif()

# Gate 9 â?" GGUF Lifecycle Certification (DEEP2_GGUF_LIFECYCLE_001).
# Tests load, generate, cancel, unload, reload, and corrupted GGUF handling
# with memory accounting and fail-closed architecture dispatch.
# Uses the same minimal source set as deep2_spec_bench.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_gguf_lifecycle.cpp" AND EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/generic_vulkan_matmul.cpp" AND Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(deep2_gguf_lifecycle
        tools/deep2_gguf_lifecycle.cpp
        src/deep2/runtime_graph_executor.cpp
        src/deep2/generic_vulkan_matmul.cpp
        src/deep2/op_linear.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/asm_stubs.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/op_gdn.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/input_sanitizer.cpp
        src/utils/Diagnostics.cpp
    )
    target_include_directories(deep2_gguf_lifecycle PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${_rawrxd_vk_sdk_inc}
    )
    if(TARGET ggml_interface)
        target_link_libraries(deep2_gguf_lifecycle PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_gguf_lifecycle PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_gguf_lifecycle PRIVATE ggml-vulkan)
    endif()
    if(TARGET rawrxd_compression_core)
        target_link_libraries(deep2_gguf_lifecycle PRIVATE rawrxd_compression_core)
    endif()
    if(MSVC)
        target_compile_options(deep2_gguf_lifecycle PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_gguf_lifecycle PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    target_compile_definitions(deep2_gguf_lifecycle PRIVATE
        NOMINMAX _CRT_SECURE_NO_WARNINGS
        DEEP2_SHADER_DIR="${CMAKE_SOURCE_DIR}/src/deep2/shaders"
    )
    set_target_properties(deep2_gguf_lifecycle PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "deep2_gguf_lifecycle enabled (GGUF lifecycle certification; ggml + Vulkan SDK)")
else()
    message(STATUS "deep2_gguf_lifecycle EXCLUDED: tool source or Vulkan SDK unavailable")
endif()

# Gate 4 kernel evidence (RAWRXD_DEEP2_GPU_QUANT_DOT_001): the native Vulkan
# quantised-dot verifier. It builds synthetic Q4_K/Q6_K rows plus Q8_K
# activations, runs vc.ExecuteQuantDot on the REAL device and compares it
# against an independent CPU decode of the same GGML block layouts
# (cosine >= 0.999999 and relative <= 1e-4 per shape). It previously existed
# only as a hand-compiled tool, so its PASS could not be re-proved from a
# clean tree; it is now registered under the same Vulkan guard as the
# dispatch auditor, and EXCLUDED (never silently passed) without a device.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/gpu_quant_dot_verify.cpp" AND Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(gpu_quant_dot_verify
        tools/gpu_quant_dot_verify.cpp
        src/vulkan_compute.cpp
    )
    target_include_directories(gpu_quant_dot_verify PRIVATE
        # include/ FIRST: the tool's bare "vulkan_compute.h" must resolve to
        # the global ::VulkanCompute this binary builds, not the Deep2 one.
        # The repo root is what makes src/vulkan_compute.cpp's prefixed
        # "include/vulkan_compute.h" resolve to the same header.
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${_rawrxd_vk_sdk_inc}
    )
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(gpu_quant_dot_verify PRIVATE Vulkan::Vulkan)
    endif()
    if(MSVC)
        target_compile_options(gpu_quant_dot_verify PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(gpu_quant_dot_verify PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    set_target_properties(gpu_quant_dot_verify PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "gpu_quant_dot_verify enabled (native Vulkan quant-dot kernel evidence)")
else()
    message(STATUS "gpu_quant_dot_verify EXCLUDED: Vulkan SDK unavailable - kernel parity evidence cannot be produced")
endif()

# Gate 4 kernel evidence on REAL GGUF weights (RAWRXD_DEEP2_GPU_QUANT_DOT_002):
# runs VulkanCompute::ExecuteQuantDot on bytes read from a real GGUF tensor
# with a real activation, and compares the GPU result against BOTH ggml's own
# float dequantise+dot and an independent CPU integer-lane decode. Synthetic
# shapes cannot expose data-dependent accumulation behaviour; real weight
# distributions can. Same Vulkan guard as its siblings.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/gpu_quant_dot_realweights.cpp" AND Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(gpu_quant_dot_realweights
        tools/gpu_quant_dot_realweights.cpp
        src/vulkan_compute.cpp
    )
    target_include_directories(gpu_quant_dot_realweights PRIVATE
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
        ${_rawrxd_vk_sdk_inc}
    )
    if(TARGET ggml_interface)
        target_link_libraries(gpu_quant_dot_realweights PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(gpu_quant_dot_realweights PRIVATE Vulkan::Vulkan)
    endif()
    if(MSVC)
        target_compile_options(gpu_quant_dot_realweights PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(gpu_quant_dot_realweights PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    set_target_properties(gpu_quant_dot_realweights PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "gpu_quant_dot_realweights enabled (native Vulkan quant-dot on real GGUF weights)")
else()
    message(STATUS "gpu_quant_dot_realweights EXCLUDED: source or Vulkan SDK unavailable")
endif()

# Gate 9 â?" Fused Speculative LM-Head Runtime (DEEP2_SPEC_FUSED_RUNTIME_001).
# Verifies that DispatchGemvQ4KBatch is reached by the real speculative
# verification path, with correct per-position logits and measured launch
# reduction. Uses the same Vulkan guard as deep2_spec_bench.
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2_fused_lmhead_verify.cpp" AND Vulkan_FOUND AND 
_rawrxd_vk_sdk_inc)
    add_executable(deep2_fused_lmhead_verify
        tests/deep2_fused_lmhead_verify.cpp
        # Logf_() is defined exactly once, in Deep2Log.cpp.
        src/deep2/Deep2Log.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/KVCache.cpp
        src/deep2/vulkan_compute.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/Diagnostics.cpp
        src/utils/input_sanitizer.cpp
        src/streaming_gguf_loader.cpp
    )
    target_link_libraries(deep2_fused_lmhead_verify PRIVATE deep2_engine_lib)
    target_include_directories(deep2_fused_lmhead_verify PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tests
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${_rawrxd_vk_sdk_inc}
    )
    if(TARGET ggml_interface)
        target_link_libraries(deep2_fused_lmhead_verify PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_fused_lmhead_verify PRIVATE Vulkan::Vulkan)
    endif()
    if(MSVC)
        target_compile_options(deep2_fused_lmhead_verify PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_fused_lmhead_verify PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    target_compile_definitions(deep2_fused_lmhead_verify PRIVATE
        NOMINMAX _CRT_SECURE_NO_WARNINGS
        DEEP2_SHADER_DIR="${CMAKE_SOURCE_DIR}/src/deep2/shaders"
    )
    set_target_properties(deep2_fused_lmhead_verify PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "deep2_fused_lmhead_verify enabled (Fused speculative LM-head certification; ggml + Vulkan SDK)")
else()
    message(STATUS "deep2_fused_lmhead_verify EXCLUDED: test source or Vulkan SDK unavailable")
endif()

# deep2_benchmark â?" production Deep2Engine benchmark (REAP/Deep2 matrix Aâ?"G).
# Drives the REAL engine (no simplified inference): GGUF load, Vulkan device
# selection, warmup/prefill/decode timing, GPU dispatch + MoE counters, JSON.
if(EXISTS "${CMAKE_SOURCE_DIR}/src/deep2_benchmark.cpp" AND Vulkan_FOUND AND
   _rawrxd_vk_sdk_inc)
    add_executable(deep2_benchmark
        src/deep2_benchmark.cpp
        # Logf_() is defined exactly once, in Deep2Log.cpp.
        src/deep2/Deep2Log.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/KVCache.cpp
        src/deep2/vulkan_compute.cpp
        # MoE timing counters (Deep2Bench_Moe* accessors) â?" standalone, no ggml.
        src/deep2/moe_timing.cpp
        src/deep2/moe_timing_graph.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/Diagnostics.cpp
        src/utils/input_sanitizer.cpp
        src/streaming_gguf_loader.cpp
    )
    target_link_libraries(deep2_benchmark PRIVATE deep2_engine_lib)
    target_include_directories(deep2_benchmark PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${_rawrxd_vk_sdk_inc}
    )
    if(TARGET ggml_interface)
        target_link_libraries(deep2_benchmark PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_benchmark PRIVATE Vulkan::Vulkan)
    endif()
    if(MSVC)
        target_compile_options(deep2_benchmark PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_benchmark PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    target_compile_definitions(deep2_benchmark PRIVATE
        NOMINMAX _CRT_SECURE_NO_WARNINGS
        DEEP2_SHADER_DIR="${CMAKE_SOURCE_DIR}/src/deep2/shaders"
    )
    set_target_properties(deep2_benchmark PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "deep2_benchmark enabled (production Deep2Engine benchmark; ggml + Vulkan SDK)")
else()
    message(STATUS "deep2_benchmark EXCLUDED: source or Vulkan SDK unavailable")
endif()

# RAWRXD_POLYMORPHIC_NATIVE_EXECUTION_005 â?" native blackboard acceptance (Deep2).
if(EXISTS "${CMAKE_SOURCE_DIR}/contracts/blackboard_native_execution_test.cpp" AND Vulkan_FOUND AND
   _rawrxd_vk_sdk_inc)
    add_executable(deep2_blackboard_native
        contracts/blackboard_native_execution_test.cpp
        src/deep2/Deep2Log.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/KVCache.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/moe_timing.cpp
        src/deep2/moe_timing_graph.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/Diagnostics.cpp
        src/utils/input_sanitizer.cpp
        src/streaming_gguf_loader.cpp
    )
    target_link_libraries(deep2_blackboard_native PRIVATE deep2_engine_lib)
    target_include_directories(deep2_blackboard_native PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${_rawrxd_vk_sdk_inc}
    )
    if(TARGET ggml_interface)
        target_link_libraries(deep2_blackboard_native PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_blackboard_native PRIVATE Vulkan::Vulkan)
    endif()
    if(MSVC)
        target_compile_options(deep2_blackboard_native PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_blackboard_native PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    target_compile_definitions(deep2_blackboard_native PRIVATE
        NOMINMAX _CRT_SECURE_NO_WARNINGS
        DEEP2_SHADER_DIR="${CMAKE_SOURCE_DIR}/src/deep2/shaders"
    )
    set_target_properties(deep2_blackboard_native PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "deep2_blackboard_native enabled (native polymorphic blackboard; Deep2Engine)")
endif()

# Gate 10 â?" Q6_K Row-Level Differential Test
# Verifies Q6_K GEMV kernel produces identical results for direct call vs row-sliced call
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/q6k_row_differential_test.cpp")
    add_executable(q6k_row_differential_test
        tests/q6k_row_differential_test.cpp
    )
    target_link_libraries(q6k_row_differential_test PRIVATE deep2_engine_lib)
    target_include_directories(q6k_row_differential_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tests
        ${CMAKE_SOURCE_DIR}/src/deep2
    )
    if(MSVC)
        target_compile_options(q6k_row_differential_test PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(q6k_row_differential_test PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    target_compile_definitions(q6k_row_differential_test PRIVATE
        NOMINMAX _CRT_SECURE_NO_WARNINGS
    )
    set_target_properties(q6k_row_differential_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "q6k_row_differential_test enabled (Q6_K row-level differential test)")
else()
    message(STATUS "q6k_row_differential_test EXCLUDED: test source unavailable")
endif()

# Gate 7 hybrid evidence (RAWRXD_GATE7_HYBRID_001): independent Mamba2 block-0
# reference probe. It decodes the SSM weights through ggml's own dequantiser
# (a different decode path from the executor) and recomputes the block-0 mixer
# with independent float arithmetic, so the first divergent tensor of the
# hybrid can be localised instead of inferred from end-to-end logits.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/mamba2_ref_probe.cpp")
    add_executable(mamba2_ref_probe tools/mamba2_ref_probe.cpp)
    target_include_directories(mamba2_ref_probe PRIVATE
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
    )
    if(TARGET ggml_interface)
        target_link_libraries(mamba2_ref_probe PRIVATE ggml_interface)
    endif()
    if(MSVC)
        target_compile_options(mamba2_ref_probe PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(mamba2_ref_probe PRIVATE -std=c++20 $<$<CONFIG:Release>:-O2>)
    endif()
    set_target_properties(mamba2_ref_probe PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "mamba2_ref_probe enabled (independent Mamba2 block-0 reference)")
endif()

# Gate 9 agentic E2E harness (RAWRXD_AUTONOMOUS_AGENT_E2E_001): drives a real
# inference -> tool-call -> real execution -> observation -> resumed inference
# loop over the native Deep2 executor, and prints a tool receipt (every
# invocation, its observation size, and the final verdict) as its conclusion.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_agentic_loop.cpp" AND EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/generic_vulkan_matmul.cpp")
    add_executable(deep2_agentic_loop
        tools/deep2_agentic_loop.cpp
        tools/process_runner.cpp
        # Logf_() is defined exactly once, in Deep2Log.cpp, for this target too.
        src/deep2/Deep2Log.cpp
        src/deep2/runtime_graph_executor.cpp
        # Defines g_moe_router_ms/g_moe_expert_ms/g_moe_router_calls/g_moe_expert_calls
        # referenced by runtime_graph_executor.cpp (LNK2001 if omitted).
        src/deep2/moe_timing_graph.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/asm_stubs.cpp
        src/deep2/op_linear.cpp
        src/deep2/op_gdn.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/Diagnostics.cpp
        src/utils/input_sanitizer.cpp
        src/utils/secure_buffer.cpp
        src/utils/crash_handler.cpp
        # Cloud API client (Qt-free, WinHTTP native) â?" required by
        # tools/deep2_agentic_loop.cpp CloudApiClient path (LNK2019 if omitted).
        src/universal_model_router.cpp
        src/cloud_api_client.cpp
    )
    target_include_directories(deep2_agentic_loop PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${CMAKE_SOURCE_DIR}/tools/deep2_snap/deep2_snap
        ${CMAKE_SOURCE_DIR}/tools/agent_esp/rawrxd_agent_esp
        ${CMAKE_SOURCE_DIR}/tools/snap_process_guard
        ${CMAKE_SOURCE_DIR}/tools/snap_supervisor
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
        ${_rawrxd_vk_sdk_inc}
    )
    if(TARGET ggml-vulkan)
        target_sources(deep2_agentic_loop PRIVATE
            src/deep2/generic_vulkan_matmul.cpp)
        target_compile_definitions(deep2_agentic_loop PRIVATE RAWRXD_DEEP2_VULKAN_BACKEND=1)
    else()
        target_sources(deep2_agentic_loop PRIVATE
            src/deep2/generic_vulkan_matmul_unavailable.cpp)
    endif()
    if(TARGET deep2_snap)
        target_link_libraries(deep2_agentic_loop PRIVATE deep2_snap)
    endif()
    # Native compression core: gguf_loader.cpp calls codec::deflate/inflate for
    # compressed GGUF tensors. Declared unconditionally above, so it exists here
    # regardless of Qt6 availability.
    if(TARGET rawrxd_compression_core)
        target_link_libraries(deep2_agentic_loop PRIVATE rawrxd_compression_core)
    endif()
    if(TARGET ggml_interface)
        target_link_libraries(deep2_agentic_loop PRIVATE ggml_interface)
    endif()
    if(TARGET rawrxd_agent_esp)
        target_link_libraries(deep2_agentic_loop PRIVATE rawrxd_agent_esp)
    endif()
    if(TARGET snap_process_guard)
        target_link_libraries(deep2_agentic_loop PRIVATE snap_process_guard)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_agentic_loop PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_agentic_loop PRIVATE ggml-vulkan)
    endif()
    # Link the real Deep2Engine so the agent uses batched prefill and GPU kernels
    if(TARGET deep2_engine_lib)
        target_link_libraries(deep2_agentic_loop PRIVATE deep2_engine_lib)
        target_compile_definitions(deep2_agentic_loop PRIVATE HAVE_DEEP2_ENGINE=1)
    endif()
    # Link WinHTTP for cloud API client
    if(MSVC)
        target_link_libraries(deep2_agentic_loop PRIVATE winhttp.lib)
    endif()
    if(MSVC)
        # /utf-8: keep UTF-8 punctuation as UTF-8 in the binary. Without it MSVC
        # can embed CP1252 0x97 for em-dash into reinjected Ollama JSON and
        # nlohmann::json::dump throws type_error.316 (Issue49 HTTP200 FAIL).
        target_compile_options(deep2_agentic_loop PRIVATE /EHsc /std:c++20 /utf-8 /bigobj $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_agentic_loop PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    set_target_properties(deep2_agentic_loop PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "deep2_agentic_loop enabled (Gate 9 agentic E2E harness)")
endif()

# P0 agent-security certification: executable proof for tool_security.hpp
# (authorization, workspace guard, job isolation, cancel, durable receipts).
if(WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/tools/agent_security_smoke.cpp")
    add_executable(agent_security_smoke
        tools/agent_security_smoke.cpp
    )
    target_include_directories(agent_security_smoke PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
    )
    target_compile_options(agent_security_smoke PRIVATE /EHsc /std:c++20 /utf-8)
    set_target_properties(agent_security_smoke PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "agent_security_smoke enabled (P0 agent security)")
endif()

# S1 SAST rule engine (TOP50 S1): dependency-free C/C++ static analysis with
# a declarative rule table; emits JSON findings for the Problems panel.
if(EXISTS "${CMAKE_SOURCE_DIR}/src/security/sast_rule_engine.cpp")
    add_library(rawrxd_sast STATIC
        src/security/sast_rule_engine.cpp
    )
    target_include_directories(rawrxd_sast PUBLIC ${CMAKE_SOURCE_DIR}/src)
    if(MSVC)
        target_compile_options(rawrxd_sast PRIVATE /EHsc /std:c++20 /utf-8)
    endif()
    add_executable(sast_scan tools/sast_scan.cpp)
    target_link_libraries(sast_scan PRIVATE rawrxd_sast)
    target_include_directories(sast_scan PRIVATE ${CMAKE_SOURCE_DIR}/src)
    add_executable(sast_rule_test tests/sast_rule_test.cpp)
    target_link_libraries(sast_rule_test PRIVATE rawrxd_sast)
    target_include_directories(sast_rule_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    set_target_properties(sast_scan sast_rule_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "rawrxd_sast + sast_scan enabled (TOP50 S1)")
endif()

# S2 secrets scanner (TOP50 S2): API keys/tokens/private keys/entropy.
if(EXISTS "${CMAKE_SOURCE_DIR}/src/security/secrets_scanner.cpp")
    add_library(rawrxd_secrets STATIC
        src/security/secrets_scanner.cpp
    )
    target_include_directories(rawrxd_secrets PUBLIC ${CMAKE_SOURCE_DIR}/src)
    if(MSVC)
        target_compile_options(rawrxd_secrets PRIVATE /EHsc /std:c++20 /utf-8)
    endif()
    add_executable(secrets_scan tools/secrets_scan.cpp)
    target_link_libraries(secrets_scan PRIVATE rawrxd_secrets)
    target_include_directories(secrets_scan PRIVATE ${CMAKE_SOURCE_DIR}/src)
    add_executable(secrets_rule_test tests/secrets_rule_test.cpp)
    target_link_libraries(secrets_rule_test PRIVATE rawrxd_secrets)
    target_include_directories(secrets_rule_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    set_target_properties(secrets_scan secrets_rule_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "rawrxd_secrets + secrets_scan enabled (TOP50 S2)")
endif()

# S3 dependency audit / SCA (TOP50 S3): offline advisory matching.
if(EXISTS "${CMAKE_SOURCE_DIR}/src/security/dependency_audit.cpp")
    add_library(rawrxd_dependency_audit STATIC
        src/security/dependency_audit.cpp
    )
    target_include_directories(rawrxd_dependency_audit PUBLIC ${CMAKE_SOURCE_DIR}/src)
    if(MSVC)
        target_compile_options(rawrxd_dependency_audit PRIVATE /EHsc /std:c++20 /utf-8)
    endif()
    add_executable(dependency_audit tools/dependency_audit.cpp)
    target_link_libraries(dependency_audit PRIVATE rawrxd_dependency_audit)
    target_include_directories(dependency_audit PRIVATE ${CMAKE_SOURCE_DIR}/src)
    add_executable(dependency_rule_test tests/dependency_rule_test.cpp)
    target_link_libraries(dependency_rule_test PRIVATE rawrxd_dependency_audit)
    target_include_directories(dependency_rule_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    set_target_properties(dependency_audit dependency_rule_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "rawrxd_dependency_audit + dependency_audit enabled (TOP50 S3)")
endif()

# S4 SBOM export (TOP50 S4): CycloneDX from the dependency inventory.
if(EXISTS "${CMAKE_SOURCE_DIR}/src/security/sbom_export.cpp")
    add_library(rawrxd_sbom STATIC
        src/security/sbom_export.cpp
    )
    target_include_directories(rawrxd_sbom PUBLIC ${CMAKE_SOURCE_DIR}/src)
    if(MSVC)
        target_compile_options(rawrxd_sbom PRIVATE /EHsc /std:c++20 /utf-8)
    endif()
    add_executable(sbom_export tools/sbom_export.cpp)
    target_link_libraries(sbom_export PRIVATE rawrxd_sbom rawrxd_dependency_audit)
    target_include_directories(sbom_export PRIVATE ${CMAKE_SOURCE_DIR}/src)
    add_executable(sbom_rule_test tests/sbom_rule_test.cpp)
    target_link_libraries(sbom_rule_test PRIVATE rawrxd_sbom rawrxd_dependency_audit)
    target_include_directories(sbom_rule_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    set_target_properties(sbom_export sbom_rule_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "rawrxd_sbom + sbom_export enabled (TOP50 S4)")
endif()

# I5/T3 test explorer (TOP50 I5/T3): discovery + isolated execution.
if(WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/src/test_explorer/test_explorer.cpp")
    add_library(rawrxd_test_explorer STATIC
        src/test_explorer/test_explorer.cpp
    )
    target_include_directories(rawrxd_test_explorer PUBLIC
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/agentic)
    if(MSVC)
        target_compile_options(rawrxd_test_explorer PRIVATE /EHsc /std:c++20 /utf-8)
    endif()
    add_executable(test_explorer tools/test_explorer.cpp)
    target_link_libraries(test_explorer PRIVATE rawrxd_test_explorer)
    target_include_directories(test_explorer PRIVATE ${CMAKE_SOURCE_DIR}/src)
    add_executable(test_explorer_rule_test tests/test_explorer_rule_test.cpp)
    target_link_libraries(test_explorer_rule_test PRIVATE rawrxd_test_explorer)
    target_include_directories(test_explorer_rule_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    set_target_properties(test_explorer test_explorer_rule_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "rawrxd_test_explorer + test_explorer enabled (TOP50 I5/T3)")
endif()

# R1 ELF/Mach-O/PE loaders (TOP50 R1).
if(EXISTS "${CMAKE_SOURCE_DIR}/src/reverse_engineering/binary_loaders.cpp")
    add_library(rawrxd_bin_loaders STATIC
        src/reverse_engineering/binary_loaders.cpp
    )
    target_include_directories(rawrxd_bin_loaders PUBLIC ${CMAKE_SOURCE_DIR}/src)
    if(MSVC)
        target_compile_options(rawrxd_bin_loaders PRIVATE /EHsc /std:c++20 /utf-8)
    endif()
    add_executable(bin_info tools/bin_info.cpp)
    target_link_libraries(bin_info PRIVATE rawrxd_bin_loaders)
    target_include_directories(bin_info PRIVATE ${CMAKE_SOURCE_DIR}/src)
    add_executable(bin_info_test tests/bin_info_test.cpp)
    target_link_libraries(bin_info_test PRIVATE rawrxd_bin_loaders)
    target_include_directories(bin_info_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    set_target_properties(bin_info bin_info_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "rawrxd_bin_loaders + bin_info enabled (TOP50 R1)")
endif()

# R3 RE vulnerability rules (TOP50 R3).
if(EXISTS "${CMAKE_SOURCE_DIR}/src/reverse_engineering/re_vuln_rules.cpp")
    add_library(rawrxd_re_vuln STATIC
        src/reverse_engineering/re_vuln_rules.cpp
    )
    target_include_directories(rawrxd_re_vuln PUBLIC ${CMAKE_SOURCE_DIR}/src)
    if(MSVC)
        target_compile_options(rawrxd_re_vuln PRIVATE /EHsc /std:c++20 /utf-8)
    endif()
    add_executable(re_vuln_scan tools/re_vuln_scan.cpp)
    target_link_libraries(re_vuln_scan PRIVATE rawrxd_re_vuln)
    target_include_directories(re_vuln_scan PRIVATE ${CMAKE_SOURCE_DIR}/src)
    add_executable(re_vuln_test tests/re_vuln_test.cpp)
    target_link_libraries(re_vuln_test PRIVATE rawrxd_re_vuln)
    target_include_directories(re_vuln_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    set_target_properties(re_vuln_scan re_vuln_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "rawrxd_re_vuln + re_vuln_scan enabled (TOP50 R3)")
endif()

# Codex Ultimate PE analysis, disassembly, decompilation, and reconstruction.
if(EXISTS "${CMAKE_SOURCE_DIR}/src/reverse_engineering/pe_analyzer.cpp" AND
   EXISTS "${CMAKE_SOURCE_DIR}/src/reverse_engineering/disassembler.cpp" AND
   EXISTS "${CMAKE_SOURCE_DIR}/src/reverse_engineering/decompiler.cpp" AND
   EXISTS "${CMAKE_SOURCE_DIR}/src/reverse_engineering/codex_ultimate.cpp")
    add_library(rawrxd_codex STATIC
        src/reverse_engineering/pe_analyzer.cpp
        src/reverse_engineering/disassembler.cpp
        src/reverse_engineering/decompiler.cpp
        src/reverse_engineering/codex_ultimate.cpp
    )
    target_include_directories(rawrxd_codex PUBLIC
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/reverse_engineering)
    if(MSVC)
        target_compile_options(rawrxd_codex PRIVATE /EHsc /std:c++20 /utf-8)
        target_link_libraries(rawrxd_codex PUBLIC kernel32.lib)
    endif()
    add_executable(CodexUltimate tools/codex_ultimate.cpp)
    target_link_libraries(CodexUltimate PRIVATE rawrxd_codex kernel32)
    target_include_directories(CodexUltimate PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/reverse_engineering)
    add_executable(codex_ultimate_test tests/codex_ultimate_test.cpp)
    target_link_libraries(codex_ultimate_test PRIVATE rawrxd_codex kernel32)
    target_include_directories(codex_ultimate_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/reverse_engineering)
    set_target_properties(CodexUltimate codex_ultimate_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "rawrxd_codex + CodexUltimate enabled")
endif()

# T2 coverage report parsing (TOP50 T2).

if(EXISTS "${CMAKE_SOURCE_DIR}/src/testing/coverage_report.cpp")
    add_library(rawrxd_coverage STATIC
        src/testing/coverage_report.cpp
    )
    target_include_directories(rawrxd_coverage PUBLIC ${CMAKE_SOURCE_DIR}/src)
    if(MSVC)
        target_compile_options(rawrxd_coverage PRIVATE /EHsc /std:c++20 /utf-8)
    endif()
    add_executable(coverage_report tools/coverage_report.cpp)
    target_link_libraries(coverage_report PRIVATE rawrxd_coverage)
    target_include_directories(coverage_report PRIVATE ${CMAKE_SOURCE_DIR}/src)
    add_executable(coverage_test tests/coverage_test.cpp)
    target_link_libraries(coverage_test PRIVATE rawrxd_coverage)
    target_include_directories(coverage_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    set_target_properties(coverage_report coverage_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "rawrxd_coverage + coverage_report enabled (TOP50 T2)")
endif()

# T1 fuzz harnesses (TOP50 T1): real parsers, standalone main.
if(WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/test/fuzz/fuzz_targets.cpp")
    add_executable(fuzz_targets test/fuzz/fuzz_targets.cpp)
    target_link_libraries(fuzz_targets PRIVATE
        rawrxd_bin_loaders rawrxd_sast rawrxd_rag)
    target_include_directories(fuzz_targets PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/agentic)
    if(MSVC)
        target_compile_options(fuzz_targets PRIVATE /EHsc /std:c++20 /utf-8)
    endif()
    set_target_properties(fuzz_targets PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "fuzz_targets enabled (TOP50 T1)")
endif()

# Deterministic VerifyBuildRun certification (no model calls).
if(WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/tests/verify_buildrun_test.cpp")
    add_executable(verify_buildrun_test
        tests/verify_buildrun_test.cpp
        tools/process_runner.cpp
    )
    target_include_directories(verify_buildrun_test PRIVATE
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/agentic)
    if(MSVC)
        target_compile_options(verify_buildrun_test PRIVATE /EHsc /std:c++20 /utf-8)
    endif()
    set_target_properties(verify_buildrun_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "verify_buildrun_test enabled (deterministic)")
endif()

# Deterministic RunProcess exit-code certification.
if(WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/tests/process_runner_test.cpp")
    add_executable(process_runner_test
        tests/process_runner_test.cpp
        tools/process_runner.cpp
    )
    target_include_directories(process_runner_test PRIVATE
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/agentic)
    if(MSVC)
        target_compile_options(process_runner_test PRIVATE /EHsc /std:c++20 /utf-8)
    endif()
    set_target_properties(process_runner_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "process_runner_test enabled (exit codes)")
endif()

# A6/HexMag shared backend acceptance (agent_history, agent_policy,
# bulk_fix, subagent_core, agentic/SubAgentManager).
if(WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/tests/subagent_acceptance_test.cpp")
    add_executable(subagent_acceptance
        tests/subagent_acceptance_test.cpp
        src/agent_history.cpp
        src/agent_policy.cpp
        src/agent/autonomous_subagent.cpp
        src/subagent_core.cpp
        src/agentic/SubAgentManager.cpp
    )
    target_include_directories(subagent_acceptance PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/agentic
        ${CMAKE_SOURCE_DIR}/src/win32app
        ${CMAKE_SOURCE_DIR}/include
    )
    if(MSVC)
        target_compile_options(subagent_acceptance PRIVATE /EHsc /std:c++20 /utf-8)
    endif()
    set_target_properties(subagent_acceptance PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "subagent_acceptance enabled (A6/HexMag backend)")
endif()

# HexMag swarm orchestrator acceptance (TOP50 HexMag): real linkage proof.
if(WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/src/agentic/HexMagSwarmOrchestrator.cpp")
    add_executable(hexmag_acceptance
        tests/hexmag_acceptance_test.cpp
        src/agentic/HexMagSwarmOrchestrator.cpp
        src/agentic/HexMagRepeatTunerBridge.cpp
        src/agentic/AgentOrchestrator.cpp
        src/agentic/AdvancedAgentCoordinator.cpp
        src/agentic/conflict_resolution.cpp
        src/agents/AgentMemory.cpp
        src/agents/Planner.cpp
        src/agents/CEOAgent.cpp
        src/agent/autonomous_subagent.cpp
        src/agent/delegated_agents.cpp
        src/agent/adaptive_retry.cpp
        src/agent_history.cpp
        src/agent_policy.cpp
        src/subagent_core.cpp
        src/agentic/SubAgentManager.cpp
    )
    target_link_libraries(hexmag_acceptance PRIVATE deep2_engine_lib)
    target_include_directories(hexmag_acceptance PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/agentic
        ${CMAKE_SOURCE_DIR}/src/agents
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/win32app
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/3rdparty/json/include
    )
    if(MSVC)
        target_compile_options(hexmag_acceptance PRIVATE /EHsc /std:c++20 /utf-8)
    endif()
    set_target_properties(hexmag_acceptance PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "hexmag_acceptance enabled (HexMag linkage)")
endif()

# D5 live hardware data breakpoint acceptance (backend-level).
if(WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/tests/data_breakpoint_test.cpp")
    enable_language(C)
    add_executable(d5_debuggee tests/fixtures/d5_debuggee.cpp)
    # Export main so the backend's export-breakpoint resolution can bind it.
    target_link_options(d5_debuggee PRIVATE "/EXPORT:main")
    set_target_properties(d5_debuggee PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    add_executable(data_breakpoint_test
        tests/data_breakpoint_test.cpp
        src/win32app/Win32NativeDebugBackend.cpp
    )
    target_include_directories(data_breakpoint_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/win32app)
    if(MSVC)
        target_compile_options(data_breakpoint_test PRIVATE /EHsc /std:c++20 /utf-8)
    endif()
    set_target_properties(data_breakpoint_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "data_breakpoint_test enabled (TOP50 D5)")
endif()

# P0 adaptive VRAM admission certification.
if(WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/tests/execution_policy_test.cpp")
    add_executable(execution_policy_test
        tests/execution_policy_test.cpp
    )
    target_link_libraries(execution_policy_test PRIVATE deep2_engine_lib)
    target_include_directories(execution_policy_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/deep2)
    if(MSVC)
        target_compile_options(execution_policy_test PRIVATE /EHsc /std:c++20 /utf-8)
    endif()
    set_target_properties(execution_policy_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "execution_policy_test enabled (P0 adaptive VRAM)")
endif()

# S5 DAST bridge (TOP50 S5).
if(EXISTS "${CMAKE_SOURCE_DIR}/src/security/dast_bridge.cpp")
    add_library(rawrxd_dast STATIC
        src/security/dast_bridge.cpp
    )
    target_include_directories(rawrxd_dast PUBLIC ${CMAKE_SOURCE_DIR}/src)
    if(MSVC)
        target_compile_options(rawrxd_dast PRIVATE /EHsc /std:c++20 /utf-8)
    endif()
    add_executable(dast_import tools/dast_import.cpp)
    target_link_libraries(dast_import PRIVATE rawrxd_dast)
    target_include_directories(dast_import PRIVATE ${CMAKE_SOURCE_DIR}/src)
    add_executable(dast_test tests/dast_test.cpp)
    target_link_libraries(dast_test PRIVATE rawrxd_dast)
    target_include_directories(dast_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    set_target_properties(dast_import dast_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "rawrxd_dast + dast_import enabled (TOP50 S5)")
endif()

# S7 tamper-evident audit log (TOP50 S7): real SHA-256 hash chain.
if(EXISTS "${CMAKE_SOURCE_DIR}/src/security/audit_log.cpp")
    add_library(rawrxd_audit STATIC
        src/security/audit_log.cpp
    )
    target_include_directories(rawrxd_audit PUBLIC ${CMAKE_SOURCE_DIR}/src)
    if(MSVC)
        target_compile_options(rawrxd_audit PRIVATE /EHsc /std:c++20 /utf-8)
    endif()
    add_executable(audit_log tools/audit_log.cpp)
    target_link_libraries(audit_log PRIVATE rawrxd_audit)
    target_include_directories(audit_log PRIVATE ${CMAKE_SOURCE_DIR}/src)
    add_executable(audit_log_test tests/audit_log_test.cpp)
    target_link_libraries(audit_log_test PRIVATE rawrxd_audit)
    target_include_directories(audit_log_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    set_target_properties(audit_log audit_log_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "rawrxd_audit + audit_log enabled (TOP50 S7)")
endif()

# A3 codebase RAG index (TOP50 A3): BM25 lexical retrieval, dependency-free.
if(EXISTS "${CMAKE_SOURCE_DIR}/src/rag/codebase_index.cpp")
    add_library(rawrxd_rag STATIC
        src/rag/codebase_index.cpp
    )
    target_include_directories(rawrxd_rag PUBLIC ${CMAKE_SOURCE_DIR}/src)
    if(MSVC)
        target_compile_options(rawrxd_rag PRIVATE /EHsc /std:c++20 /utf-8)
    endif()
    add_executable(rag_index tools/rag_index.cpp)
    target_link_libraries(rag_index PRIVATE rawrxd_rag)
    target_include_directories(rag_index PRIVATE ${CMAKE_SOURCE_DIR}/src)
    add_executable(rag_rule_test tests/rag_rule_test.cpp)
    target_link_libraries(rag_rule_test PRIVATE rawrxd_rag)
    target_include_directories(rag_rule_test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    set_target_properties(rag_index rag_rule_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    message(STATUS "rawrxd_rag + rag_index enabled (TOP50 A3)")
endif()

# AgenticLoopBridge recovery gate: exercises the real Win32 process-launch
# lifecycle without a model or cloud service.  The executable is emitted to a
# separate directory so no helper sibling is discoverable; this makes the
# missing-helper and bridge-reuse outcomes deterministic and non-synthetic.
if(WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/tools/agentic_loop_bridge_recovery_smoke.cpp" AND
   EXISTS "${CMAKE_SOURCE_DIR}/src/win32app/Win32IDE_AgenticLoopBridge.cpp")
    add_executable(agentic_loop_timeout_helper
        tools/agentic_loop_timeout_helper.cpp
    )
    set_target_properties(agentic_loop_timeout_helper PROPERTIES
        OUTPUT_NAME "deep2_agentic_loop"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bridge_smoke_timeout"
    )
    add_executable(agentic_loop_bridge_recovery_smoke
        tools/agentic_loop_bridge_recovery_smoke.cpp
        tools/agentic_loop_bridge_smoke_logger.cpp
        src/win32app/Win32IDE_AgenticLoopBridge.cpp
    )
    target_include_directories(agentic_loop_bridge_recovery_smoke PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/win32app
        ${CMAKE_SOURCE_DIR}/src/snap
        ${CMAKE_SOURCE_DIR}/src/deep2/watchdog
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/tools/snap_process_guard
        ${CMAKE_SOURCE_DIR}/tools/snap_supervisor
        ${CMAKE_SOURCE_DIR}/tools/agent_esp/rawrxd_agent_esp
    )
    # Win32IDE.h transitively includes vulkan_compute.h.  Keep this headless
    # lifecycle target buildable with the same real SDK include path used by
    # the native IDE, while remaining dependency-free when Vulkan is absent.
    if(_rawrxd_vk_sdk_inc)
        target_include_directories(agentic_loop_bridge_recovery_smoke PRIVATE
            ${_rawrxd_vk_sdk_inc})
    endif()
    target_link_libraries(agentic_loop_bridge_recovery_smoke PRIVATE
        user32
        advapi32
        psapi
        ws2_32
    )
    target_compile_definitions(agentic_loop_bridge_recovery_smoke PRIVATE
        _WINSOCKAPI_
        WIN32_LEAN_AND_MEAN
    )
    target_compile_options(agentic_loop_bridge_recovery_smoke PRIVATE /EHsc /std:c++20)
    add_dependencies(agentic_loop_bridge_recovery_smoke agentic_loop_timeout_helper)
    set_target_properties(agentic_loop_bridge_recovery_smoke PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bridge_smoke"
    )
    message(STATUS "agentic_loop_bridge_recovery_smoke enabled")
endif()

# ============================================================================
# H01/H02: Host-driven autonomous repair loop (RAWR_AUTONOMOUS_REPAIR_E2E_001)
# Host controls: read -> present to model -> get patch -> apply -> build -> test -> retry
# Model only outputs fixed source code. No TOOL protocol, no free-form commands.
# ============================================================================
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_agentic_repair.cpp" AND EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/generic_vulkan_matmul.cpp" AND Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(deep2_agentic_repair
        tools/deep2_agentic_repair.cpp
        src/deep2/runtime_graph_executor.cpp
        src/deep2/generic_vulkan_matmul.cpp
        src/deep2/op_linear.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/asm_stubs.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/op_gdn.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/input_sanitizer.cpp
        src/utils/Diagnostics.cpp
    )
    target_include_directories(deep2_agentic_repair PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
        ${_rawrxd_vk_sdk_inc}
    )
    if(TARGET ggml_interface)
        target_link_libraries(deep2_agentic_repair PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_agentic_repair PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_agentic_repair PRIVATE ggml-vulkan)
    endif()
    if(MSVC)
        target_compile_options(deep2_agentic_repair PRIVATE /EHsc /std:c++20 /bigobj $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_agentic_repair PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    target_compile_definitions(deep2_agentic_repair PRIVATE
        NOMINMAX _CRT_SECURE_NO_WARNINGS
        DEEP2_SHADER_DIR="${CMAKE_SOURCE_DIR}/src/deep2/shaders"
    )
    set_target_properties(deep2_agentic_repair PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "deep2_agentic_repair enabled (H01/H02 host-driven autonomous repair)")
endif()

# ============================================================================
# RAWRXD_EXEC_TRUTH: authoritative inference execution trace.
# Answers "one pass per layer" vs "one pass per token per layer", and proves
# which backend actually executes each tensor op (with fallback reasons).
# ============================================================================
if(FALSE AND EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_exec_trace.cpp" AND EXISTS 
   "${CMAKE_SOURCE_DIR}/src/deep2/generic_vulkan_matmul.cpp" AND Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(deep2_exec_trace
        tools/deep2_exec_trace.cpp
        src/deep2/runtime_graph_executor.cpp
        src/deep2/op_gdn.cpp
        src/deep2/generic_vulkan_matmul.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/asm_stubs.cpp
        src/deep2/op_linear.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/vulkan_compute.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/Diagnostics.cpp
        src/utils/input_sanitizer.cpp
    )
    target_include_directories(deep2_exec_trace PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
        ${_rawrxd_vk_sdk_inc}
    )
    if(TARGET ggml_interface)
        target_link_libraries(deep2_exec_trace PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_exec_trace PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_exec_trace PRIVATE ggml-vulkan)
    endif()
    if(MSVC)
        target_compile_options(deep2_exec_trace PRIVATE /EHsc /std:c++20 /bigobj $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_exec_trace PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    target_compile_definitions(deep2_exec_trace PRIVATE
        NOMINMAX _CRT_SECURE_NO_WARNINGS
        DEEP2_SHADER_DIR="${CMAKE_SOURCE_DIR}/src/deep2/shaders"
    )
    set_target_properties(deep2_exec_trace PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "deep2_exec_trace enabled (RAWRXD_EXEC_TRUTH authoritative trace)")
endif()

# ============================================================================
# H11-P1..P4: batched-prefill numerical parity vs the serial reference.
# Gate 5 (command fusion) may only be optimised after this passes.
# ============================================================================
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_prefill_parity.cpp" AND EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/generic_vulkan_matmul.cpp" AND Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(deep2_prefill_parity
        tools/deep2_prefill_parity.cpp
        src/deep2/runtime_graph_executor.cpp
        src/deep2/generic_vulkan_matmul.cpp
        src/deep2/op_linear.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/deep2/QuantKernelRegistry.cpp
        src/deep2/asm_stubs.cpp
        src/deep2/vulkan_compute.cpp
        src/deep2/op_gdn.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        src/utils/input_sanitizer.cpp
        src/utils/Diagnostics.cpp
    )
    target_include_directories(deep2_prefill_parity PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tools
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
        ${_rawrxd_vk_sdk_inc}
    )
    # Same linkage reason as deep2_spec_bench: gguf_loader.cpp calls the
    # dependency-free rawrxd::compression core, so the compressed GGUF path
    # links instead of failing with unresolved compress/decompress.
    if(TARGET rawrxd_compression_core)
        target_link_libraries(deep2_prefill_parity PRIVATE rawrxd_compression_core)
    endif()
    if(TARGET ggml_interface)
        target_link_libraries(deep2_prefill_parity PRIVATE ggml_interface)
    endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(deep2_prefill_parity PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml-vulkan)
        target_link_libraries(deep2_prefill_parity PRIVATE ggml-vulkan)
    endif()
    if(MSVC)
        target_compile_options(deep2_prefill_parity PRIVATE /EHsc /std:c++20 /bigobj $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_prefill_parity PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    target_compile_definitions(deep2_prefill_parity PRIVATE
        NOMINMAX _CRT_SECURE_NO_WARNINGS
        DEEP2_SHADER_DIR="${CMAKE_SOURCE_DIR}/src/deep2/shaders"
    )
    set_target_properties(deep2_prefill_parity PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "deep2_prefill_parity enabled (H11-P1..P4 parity + H11-P6 dispatch profile)")
endif()

# ============================================================================
# Custom GPU compute environment (Deep2::VulkanCompute + KernelRegistry-backed
# quantised dispatch)
#
# This is the subsystem that sits above the raw Vulkan device layer: the
# kernel/registry/dispatch surface that Deep2Engine talks to. It used to live
# only in the ~dev scratch tree, so anything that included
# "vulkan_compute.h" from a Deep2 translation unit resolved the *device-level*
# include/vulkan_compute.h instead (a different class, without DispatchGEMVQuant,
# DispatchGEMV, GemvSuccessCount, SetPinResidentBudget or the CPUInference
# alias). That is why Deep2Engine could never be built from this tree.
#
# The headers now ship beside the engine in src/deep2/, so a quoted include
# from src/deep2/ finds them before the include/ path.
# ============================================================================
# Deep2 build enforcement: if a product that REQUIRES these sources is requested
# but the source is missing, fail closed at configure instead of silently
# omitting the engine/GPU library (which would yield a green build without Deep2).
if(ENABLE_VULKAN AND NOT EXISTS ${CMAKE_SOURCE_DIR}/src/deep2/vulkan_compute.cpp)
    message(FATAL_ERROR "ENABLE_VULKAN=ON but src/deep2/vulkan_compute.cpp is missing")
endif()
if(RAWRXD_BUILD_DEEP2_ENGINE AND NOT EXISTS ${CMAKE_SOURCE_DIR}/src/deep2/Deep2Engine.cpp)
    message(FATAL_ERROR "RAWRXD_BUILD_DEEP2_ENGINE=ON but src/deep2/Deep2Engine.cpp is missing")
endif()
if(ENABLE_VULKAN AND EXISTS ${CMAKE_SOURCE_DIR}/src/deep2/vulkan_compute.cpp AND EXISTS ${CMAKE_SOURCE_DIR}/src/deep2/vulkan_compute.h)
    add_library(rawrxd_gpu_compute STATIC
        src/deep2/vulkan_compute.cpp
        # VulkanCompute dispatches GenericVulkan::MatVec / MatVecBatch. Keep the
        # production adapter in this library so consumers such as
        # reap_zero_mla_test do not need executable-specific symbol injection.
        src/deep2/generic_vulkan_matmul.cpp
        # quant_dot_dispatch.cpp intentionally includes the device-level
        # ::VulkanCompute contract from include/vulkan_compute.h.  The Deep2
        # VulkanCompute above is a separate class in namespace Deep2, so the
        # device-level implementation must be part of this library as well;
        # otherwise consumers such as RawrXD-CLI-V2 fail at link time with
        # unresolved ::VulkanCompute symbols.
        src/vulkan_compute.cpp
        # Device-level GQA attention is split from the core wrapper and is
        # required by QuantDot::AttnDecodeGqa consumers.
        src/vulkan_compute_attn.cpp
        # G44 link fix: vulkan_compute.cpp calls QuantDot::WeightCacheRetention();
        # keep the policy definition in the same library so consumers do not need
        # executable-specific symbol injection.
        src/deep2/quant_dot_dispatch.cpp
        src/deep2/QuantKernelRegistry.cpp
        # QuantKernelRegistry's real fallback/registration owners live in the
        # shared Deep2 asm_stubs translation unit.  Keep this dependency on
        # the production compute library so class-level consumers do not
        # require executable-specific symbol injection.
        src/deep2/asm_stubs.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp
        src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
        src/streaming_gguf_loader.cpp
        src/gguf_loader.cpp
        src/gguf_vocab_resolver.cpp
        # streaming_gguf_loader uses the shared Diagnostics facade.  Keep the
        # implementation in this library so every consumer gets one owner for
        # the symbols instead of relying on a particular executable to supply
        # them accidentally.
        src/utils/Diagnostics.cpp
    )
    if(TARGET deep2_resident_qgemv_shader)
        add_dependencies(rawrxd_gpu_compute deep2_resident_qgemv_shader)
    endif()
    if(TARGET deep2_tiled4x_qgemv_shader)
        add_dependencies(rawrxd_gpu_compute deep2_tiled4x_qgemv_shader)
    endif()
    if(TARGET deep2_entropy_decode_shader)
        add_dependencies(rawrxd_gpu_compute deep2_entropy_decode_shader)
    endif()
    target_include_directories(rawrxd_gpu_compute PUBLIC
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/src
        # Must precede include/ so "vulkan_compute.h" resolves to the
        # Deep2::VulkanCompute definition this library implements.
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/include
    )
    if(TARGET ggml_interface)
            target_link_libraries(rawrxd_gpu_compute PUBLIC ggml_interface)
        endif()
    if(TARGET Vulkan::Vulkan)
        target_link_libraries(rawrxd_gpu_compute PUBLIC Vulkan::Vulkan)
    endif()
    if(TARGET rawrxd_compression_core)
        target_link_libraries(rawrxd_gpu_compute PUBLIC rawrxd_compression_core)
    endif()
    if(MSVC)
        target_compile_options(rawrxd_gpu_compute PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(rawrxd_gpu_compute PRIVATE -std:c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    target_compile_definitions(rawrxd_gpu_compute PRIVATE
        NOMINMAX _CRT_SECURE_NO_WARNINGS DEEP2_SHADER_DIR="${CMAKE_SOURCE_DIR}/src/deep2/shaders"
    )
    message(STATUS "rawrxd_gpu_compute enabled: Deep2::VulkanCompute buildable from the main tree")

    if(EXISTS "${CMAKE_SOURCE_DIR}/tools/reap_zero_mla_test.cpp")
        add_executable(reap_zero_mla_test tools/reap_zero_mla_test.cpp)
        target_link_libraries(reap_zero_mla_test PRIVATE rawrxd_gpu_compute)
        target_include_directories(reap_zero_mla_test PRIVATE
            ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/deep2)
        if(MSVC)
            target_compile_options(reap_zero_mla_test PRIVATE /EHsc /std:c++20)
        else()
            target_compile_options(reap_zero_mla_test PRIVATE -std=c++20 -fexceptions)
        endif()
        set_target_properties(reap_zero_mla_test PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
    endif()

    # Real class-level GDN dispatch probe. The independent shader probe proves
    # the SPIR-V contract; this target exercises the production
    # VulkanCompute::DispatchGdn state map, uploads, submission, download, and
    # ResetGdnState lifecycle without loading a full Qwen3.6 model.
    if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_vulkan_gdn_dispatch_probe.cpp")
        add_executable(deep2_vulkan_gdn_dispatch_probe
            tools/deep2_vulkan_gdn_dispatch_probe.cpp
            src/deep2/op_gdn.cpp
            # rawrxd_gpu_compute owns Deep2 VulkanCompute, whose router and
            # expert paths reference the canonical generic GGML Vulkan adapter.
            # Keep that production implementation in this standalone target;
            # never satisfy these references with the unavailable stub.
            src/deep2/generic_vulkan_matmul.cpp
            # VulkanCompute references Deep2::MoEPlaceLive(); provide the real
            # definition instead of leaving an unresolved external.
            src/deep2/MoEPlaceLiveCounters.cpp)
        target_include_directories(deep2_vulkan_gdn_dispatch_probe PRIVATE
            ${CMAKE_SOURCE_DIR}/src
            ${CMAKE_SOURCE_DIR}/src/deep2
            ${CMAKE_SOURCE_DIR}/include
            ${CMAKE_SOURCE_DIR}
            ${_rawrxd_vk_sdk_inc})
        target_link_libraries(deep2_vulkan_gdn_dispatch_probe PRIVATE rawrxd_gpu_compute)
        if(TARGET Vulkan::Vulkan)
            target_link_libraries(deep2_vulkan_gdn_dispatch_probe PRIVATE Vulkan::Vulkan)
        endif()
        if(MSVC)
            target_compile_options(deep2_vulkan_gdn_dispatch_probe PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
        else()
            target_compile_options(deep2_vulkan_gdn_dispatch_probe PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
        endif()
        target_compile_definitions(deep2_vulkan_gdn_dispatch_probe PRIVATE
            NOMINMAX _CRT_SECURE_NO_WARNINGS
            DEEP2_SHADER_DIR="${CMAKE_SOURCE_DIR}/src/deep2/shaders")
        set_target_properties(deep2_vulkan_gdn_dispatch_probe PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
        add_test(NAME deep2_vulkan_gdn_dispatch COMMAND deep2_vulkan_gdn_dispatch_probe)
        message(STATUS "deep2_vulkan_gdn_dispatch_probe enabled (class-level stateful GDN dispatch)")
    endif()

    # ------------------------------------------------------------------------
    # Deep2Engine: the engine that drives the GPU compute environment.
    #
    # Built here deliberately even though it cannot link yet. The link errors
    # ARE the deliverable: they are the exact, complete inventory of
    # CPUInference::VulkanCompute members the production engine actually calls,
    # which is the only honest way to size the remaining work. Classifying
    # that list into "adapter over Deep2::VulkanCompute", "inline", "residency
    # management", "genuinely missing kernel" and "never called" is what
    # prevents implementing ~150 methods blind.
    # ------------------------------------------------------------------------
    # ------------------------------------------------------------------------
    # MASM x64 stubs -- MANDATORY (never skipped). These real ml64 objects are
    # part of the production path (VwaRangeLineageX64, KN_O3KKEN,
    # RuntimeEvidence512_*); they are assembled in EVERY build, independent of
    # RAWRXD_BUILD_DEEP2_ENGINE. Fail closed at configure if ml64 is missing.
    # ------------------------------------------------------------------------
    if(MSVC)
        if(NOT CMAKE_ASM_MASM_COMPILER)
            message(FATAL_ERROR "MASM assembler (ml64) not found -- MASM is mandatory and must not be skipped")
        endif()
        set(_DEEP2_MASM_DIR ${CMAKE_CURRENT_BINARY_DIR}/reap_masm)
        set(_DEEP2_MASM_OBJECTS)
        foreach(_masm_name VwaRangeLineageX64 KN_O3KKEN RuntimeEvidence512_Core
                              RuntimeEvidence512_Emit RuntimeEvidence512_Collect
                              RuntimeEvidence512_IDEEmit RuntimeEvidence512_IDECollect
                              RawrXD_Pyre_CPUCaps RawrXD_Pyre_GEMM_FP32)
            if(_masm_name STREQUAL VwaRangeLineageX64 OR _masm_name STREQUAL KN_O3KKEN)
                set(_masm_src ${CMAKE_SOURCE_DIR}/src/deep2/vwa/${_masm_name}.asm)
                if(_masm_name STREQUAL KN_O3KKEN)
                    set(_masm_src ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/${_masm_name}.asm)
                endif()
            else()
                set(_masm_src ${CMAKE_SOURCE_DIR}/src/asm/${_masm_name}.asm)
            endif()
            set(_masm_obj ${_DEEP2_MASM_DIR}/${_masm_name}.obj)
            set(_masm_deps ${_masm_src})
            if(_masm_name STREQUAL RuntimeEvidence512_Collect)
                list(APPEND _masm_deps ${CMAKE_SOURCE_DIR}/src/asm/RuntimeEvidence512_Collect.inc)
            endif()
            if(_masm_name STREQUAL RuntimeEvidence512_IDEEmit)
                list(APPEND _masm_deps ${CMAKE_SOURCE_DIR}/src/asm/RuntimeEvidence512_IDEClaims.inc)
            endif()
            if(_masm_name STREQUAL KN_O3KKEN)
                list(APPEND _masm_deps ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/KN_O3KKEN.inc)
            endif()
            add_custom_command(
                OUTPUT ${_masm_obj}
                COMMAND ${CMAKE_COMMAND} -E make_directory ${_DEEP2_MASM_DIR}
                COMMAND ${CMAKE_ASM_MASM_COMPILER} /nologo /c /Fo${_masm_obj} ${_masm_src}
                DEPENDS ${_masm_deps}
                VERBATIM
                COMMENT "Assembling ${_masm_name}.asm with ml64"
            )
            list(APPEND _DEEP2_MASM_OBJECTS ${_masm_obj})
        endforeach()
        add_library(rawrxd_masm_stubs STATIC ${_DEEP2_MASM_OBJECTS})
        # The target has no compiled sources (custom-command objects only), so
        # CMake cannot infer the linker language -- set it explicitly.
        set_target_properties(rawrxd_masm_stubs PROPERTIES LINKER_LANGUAGE CXX)
        message(STATUS "MASM stubs mandatory: rawrxd_masm_stubs (7 objects, ml64)")
    endif()

    option(RAWRXD_BUILD_DEEP2_ENGINE
        "Build the experimental Deep2 engine and link it into dependent targets"
        ON)
    # Build-integrity (WORKPACKAGES Package 6): the IDE/CLI REQUIRE their product
    # dependencies (Deep2 engine, production hardening). Default ON makes a product
    # built without a required dependency a hard configure error instead of a silent
    # omission. Set OFF only for a deliberate dependency-less build.
    option(RAWRXD_REQUIRE_PRODUCT_DEPS
        "Fail configure if a product target is built without a required dependency (build integrity)" ON)
    if(RAWRXD_BUILD_DEEP2_ENGINE AND EXISTS ${CMAKE_SOURCE_DIR}/src/deep2/Deep2Engine.cpp)
        # ------------------------------------------------------------------------
        # ENGINE_RECOVERY: the subsystems above were only ever compiled as a link
        # inventory, so their out-of-class implementations were never wired in.
        # The .cpp files below already exist in src/deep2/ and define the missing
        # symbols; they are added here so the engine links as a real executable
        # instead of enumerating what is absent. Each one is guarded on EXISTS so
        # a partially-recovered tree still configures.
        #
        # NOTE: src/deep2/execution_policy/ and src/deep2/mars/, plus
        # AttnCertProbe / SsmCertProbe / MlaCertProbe / Deep2DeviceManager /
        # Deep2MultiGpuLayerPlan / ElasticDynamicBudget / K2LivePolicy /
        # FusedLiveController / Deep2LivePath, are separate translation units
        # rather than header-only declarations.
        # ------------------------------------------------------------------------
        set(_DEEP2_ENGINE_SUBSYSTEM_SOURCES
            ${CMAKE_SOURCE_DIR}/src/deep2/KVCache.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/CompressedKVCache.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/NVMeStream.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/ResidencyManager.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/VwaResolveBlocks.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/CycloneScheduler.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/SlidingWindowEngine.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/WarmupScheduler.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/MARS.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/QuantKernelRegistry.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/MoEWeightsLoader.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/MoERouter.cpp
            # Qwen3.5/3.6 GDN host recurrence (distinct from Nemotron computeSSM)
            ${CMAKE_SOURCE_DIR}/src/deep2/QwenGdnHost.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/op_gdn.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/MoEWeightProxy.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/NUFusedPacker.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/RouterPrefetchTelemetry.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/HotPatcher.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/ReverseHotpatchEngine.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/BP16Streamer.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/SovereignOutOfCoreRuntime.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/OutOfCoreRuntime.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/Chamber.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/PlasmaGovernor.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2GlobalTensorIndex.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2GpuStreamCopy.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/VulkanWeightStreamerVulkanBackend.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2MLA_GpuGemv.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2ShardIo.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2MLAAttention.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2TokenEmbedding.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2NativeStreamGate.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2NativeMoEFfn.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2NativeMoEFfn_Place.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2NativeMoEFfn_Expert.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2NativeMoEFfn_ExpertGpu.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2NativeMoEFfn_ExpertGpuDevice.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2LogitsClimb.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2LogitsSplit.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2WeightResolve.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2LivePathTensorCache.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2LivePathTensorCache_Prefetch.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2LivePathTensorCache_Emit.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2MLA_PathB.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2MLA_PathB_Attn.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2QbHostShrinkD2h.cpp
            ${CMAKE_SOURCE_DIR}/src/runtime/QbHostReadbackWindow.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/HostExchangeDiscover.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2MoEWeights.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2MLA_QPathDevice_Emit.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/DualStickBundle_Table.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/DualStickBundle_Note.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/DualStickBundle_Evict.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/DualStickBundle_Quota.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/DualStickBundle_Attr.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/DualStickBundle_Pins.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/DualStickBundle_Touch.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/DualStickExpertBundle.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/DualStickImbalance.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/DualStickImbalance_Steal.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/DualStickImbalance_Cost.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/DualStickImbalance_CostCov.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/DualStickImbalance_Ewma.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/DualStickImbalance_Observe.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/DualStickImbalance_Xfer.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/HostFutureConsumerPrefetch.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/HostFutureConsumerPrefetch_KnO3.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/HostFutureConsumerPrefetch_Move.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/HostFutureConsumerPrefetch_Nvme.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/HostFutureConsumerPrefetch_Seal.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/HostFutureConsumerPrefetch_Worker.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/DualStickStreamWindow_Vc.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/EndDeviceStep3Diag.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/GpuDeviceLostReset.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/GpuDeviceLostReset_Vk.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/MoEExpertResidencyPlace.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/MoEExpertResidencyPlace_Place.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/MoEPlaceLiveCounters.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/MoEPlaceLiveCounters_Emit.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2MLA_KvExpand_Fused.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2MLAWeights.cpp
            # Certification probes (deep2/AttnCertProbe.cpp etc.)
            ${CMAKE_SOURCE_DIR}/src/deep2/AttnCertProbe.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/SsmCertProbe.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/MlaCertProbe.cpp
            # Device manager + multi-GPU layer planning
            ${CMAKE_SOURCE_DIR}/src/deep2/Deep2DeviceManager.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/Deep2MultiGpuLayerPlan.cpp
            # Elastic residency budgeting (probe/derive/emit) and residency manager
            ${CMAKE_SOURCE_DIR}/src/deep2/ElasticDynamicBudget.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/ElasticResidencyManager.cpp
            # Live path + fused controller + K2 execution policy
            ${CMAKE_SOURCE_DIR}/src/deep2/Deep2LivePath.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/FusedLiveController.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2LivePolicy.cpp
            # Cert probes / device manager (declared, definitions live in .cpp)
            ${CMAKE_SOURCE_DIR}/src/deep2/DualGPUHook.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/GhostCache.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/TrailBrake.cpp
            # MLA gating / Qa critical path / q-path device / logits lineage are
            # owned by K2MLA_FusedQ4KT.cpp / K2MLA_QaCritical.cpp /
            # K2MLA_QPathDevice.cpp / K2LogitsLineage.cpp (batch-05);
            # K2MLA_telemetry.cpp is intentionally NOT listed because it defines
            # the same symbols and would collide (LNK2005).
            # lavapath: free-token micro-zones + future consumer page ownership
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/FreeTokenMicroZone.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/FutureConsumerSpace.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/execution_policy/ExecutionPolicy.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/execution_policy/ExecutionPolicyApply.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/execution_policy/ExecutionPolicyStore.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/execution_policy/PlacementPlan.cpp
            # Ollama blob ingestion and native blob detector implementation
            # used by RawrModelAlias and `rawr run`.  The implementation unit
            # also owns OllamaBlobParser; do not compile the legacy duplicate
            # parser unit alongside it.
            # the `rawr run <ollama-name>` front door.  Keep this in the shared
            # engine library so CLI consumers do not get unresolved symbols.
            ${CMAKE_SOURCE_DIR}/src/deep2/ollama_blob_parser_impl.cpp
            # Deep2Engine's own out-of-class members
            ${CMAKE_SOURCE_DIR}/src/deep2/Deep2Engine_missing_members.cpp
            # Canonical resident Vulkan forward path.  This is intentionally
            # separate from the historical ~dev implementation because the
            # active engine uses CPUInference::VulkanCompute's adapter ABI.
            ${CMAKE_SOURCE_DIR}/src/deep2/Deep2Engine_GpuForward.cpp
            # Sampling helpers used by the engine
            ${CMAKE_SOURCE_DIR}/src/sampling/advanced_sampler.cpp
            # ENGINE_RECOVERY batch-05: out-of-class definitions referenced by
            # the deep2 modules. mars/MARSController.cpp, mars/TensorHotpatch.cpp
            # and mars/DualGPUBackend.cpp are deliberately OMITTED (they redefine
            # MARSController members MARS.cpp already owns -> LNK2005).
            ${CMAKE_SOURCE_DIR}/src/deep2/KimiK2Config.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/ReverseTensorRecovery.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/mars/VRAMManager.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2MLA_FusedQ4KT.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2MLA_QaCritical.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2MLA_QPathDevice.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/Deep2LivePath_Gate.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2BraidExecutionPolicy.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/asm_stubs.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2LogitsLineage.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/GpuTransfer_Emit.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/MoEEliminate.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/engine_link_supplement.cpp
            # Pure-implementation out-of-class definitions (no main()). The
            # *_cert.cpp / *_parity.cpp harnesses are deliberately NOT listed
            # (each defines its own main()).
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/DualStickStreamWindow.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/DualStickStreamWindow_Acquire.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/DualStickStreamWindow_Emit.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/Deep2LivePath_Mech.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/Deep2LivePath_Pinball.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/Deep2LivePath_Thermal.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/Deep2LivePath_MechEnd.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2LivePolicy_Apply.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/Deep2MultiGpu_CostCut.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2GpuStreamCopy_Overlap.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/K2C1C9.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/StreamerParity_Post.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/StreamEngine.cpp            # Remaining CPUInference::VulkanCompute members: fused-layer
            # lifecycle, forward arena, GEMV staging, Q4_K/Q6_K dispatch and the
            # weight window. Forwards real Deep2::VulkanCompute capability and
            # fails closed where the implementation has none, so a false return
            # is a genuine "no device work happened" hand-off.
            ${CMAKE_SOURCE_DIR}/src/deep2/vulkan_compute_adapter_fused.cpp
            # Patch safety: SHA-256, stack canary, crash recovery, pre-flight
            # and the RAII guards the hot-patcher constructs.
            ${CMAKE_SOURCE_DIR}/src/deep2/HotPatcherSafety.cpp
            # Completion for the two lavapath contracts that were left with a few
            # unimplemented members. Owns FindHotByKey/PickZone/EmitWitness and
            # ConsumerCount/NotePhysicalOverwrite only.
            ${CMAKE_SOURCE_DIR}/src/deep2/lavapath/FreeTokenFutureCompletion.cpp
            # Stream engine lifecycle (ctor/dtor/Initialize/unreverseHot/
            # ReviveLayer/GetState). StreamEngine.cpp was simply not in the list.
            ${CMAKE_SOURCE_DIR}/src/deep2/StreamEngine.cpp
        )
        foreach(_s ${_DEEP2_ENGINE_SUBSYSTEM_SOURCES})
            if(NOT EXISTS "${_s}")
                message(STATUS "rawrxd_deep2_engine: subsystem source absent, skipped: ${_s}")
            endif()
        endforeach()
        foreach(_s ${_DEEP2_ENGINE_SUBSYSTEM_SOURCES})
            if(NOT EXISTS "${_s}")
                list(REMOVE_ITEM _DEEP2_ENGINE_SUBSYSTEM_SOURCES "${_s}")
            endif()
endforeach()

        # MASM x64 stubs are assembled unconditionally above (mandatory,
        # rawrxd_masm_stubs); the objects below feed deep2_engine_lib when the
        # engine is enabled -- they are never skipped.

        # Create a static library from the engine subsystem sources so other targets
        # (deep2_gpu_decode_roofline, deep2_runtime_dispatch) can link against the
        # same implementation instead of re-listing sources and risking ODR violations.
        add_library(deep2_engine_lib STATIC
            ${CMAKE_SOURCE_DIR}/src/deep2/Deep2Engine.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/engine_build_stamp.cpp
            ${CMAKE_SOURCE_DIR}/src/reap/ReapRuntimePlan.cpp
            ${CMAKE_SOURCE_DIR}/src/reap/ReapRuntime.cpp
            ${CMAKE_SOURCE_DIR}/src/reap/ReapPhysicalReduce.cpp
            ${CMAKE_SOURCE_DIR}/src/reap/ReapPhysicalReduceCalib.cpp
            ${CMAKE_SOURCE_DIR}/src/reap/ReapPhysicalReduceExport.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/ReapPhysicalBank.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/Deep2CLIBridge.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/Deep2FabricBridge.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/Deep2FabricRuntime.cpp
            # Shared lifecycle-managed Deep2 service used by AgentOrchestrator
            # and IDE/agent bridges.  Keep the implementation in the same
            # library as its public header so static-link extraction cannot
            # silently leave the agent path without a real service body.
            ${CMAKE_SOURCE_DIR}/src/deep2/Deep2InferenceService.cpp
            ${CMAKE_SOURCE_DIR}/src/agentic/AgentOrchestrator.cpp
            ${CMAKE_SOURCE_DIR}/src/agentic/tool_call_parser.cpp
            # Deep2Log.cpp defines Logf_() EXACTLY ONCE and is shared by
            # Deep2Engine.cpp and tools/deep2_agentic_loop.cpp. Every target
            # that compiles either of those needs this in the link, or Logf_
            # is unresolved.
            ${CMAKE_SOURCE_DIR}/src/deep2/Deep2Log.cpp
            # DEEP2_MODEL_FIT_AUTHORITY_001 / DEEP2_EXECUTION_AUTHORITY_001 /
            # DEEP2_BATCHED_PREFILL_001: admission-to-execution contract.
            ${CMAKE_SOURCE_DIR}/src/deep2/Deep2Engine_ModelFit.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/MultiGPU/VRAMAllocator.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/MultiGPU/GPUDeviceRegistry.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/MultiGPU/MultiGPUScheduler.cpp
            ${CMAKE_SOURCE_DIR}/src/ChatTemplate.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/vulkan_compute_engine_adapter.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/generic_vulkan_matmul.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/Deep2MlaLifecycleAdapter.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/MlaCertAuthority.cpp
            ${CMAKE_SOURCE_DIR}/src/deep2/engine_subsystems.cpp
            ${_DEEP2_MASM_OBJECTS}
            ${_DEEP2_ENGINE_SUBSYSTEM_SOURCES}
        )
        target_include_directories(deep2_engine_lib PUBLIC
            ${CMAKE_SOURCE_DIR}/src
            ${CMAKE_SOURCE_DIR}/src/deep2
            ${CMAKE_SOURCE_DIR}/include
            ${CMAKE_SOURCE_DIR}/tools/deep2_debugger
            ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
            ${CMAKE_SOURCE_DIR}/3rdparty/ggml/src
        )
        target_link_libraries(deep2_engine_lib PUBLIC
            rawrxd_fabric
            fabric_infer
            rawrxd_gpu_compute
            ggml
            Vulkan::Vulkan
        )
        if(TARGET rawrxd_compression_core)
            target_link_libraries(deep2_engine_lib PUBLIC rawrxd_compression_core)
        endif()
        target_compile_options(deep2_engine_lib PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
        target_compile_definitions(deep2_engine_lib PRIVATE
            NOMINMAX _CRT_SECURE_NO_WARNINGS
            DEEP2_SHADER_DIR="${CMAKE_SOURCE_DIR}/src/deep2/shaders"
        )
        add_dependencies(deep2_engine_lib deep2_resident_qgemv_shader)
        if(TARGET deep2_tiled4x_qgemv_shader)
            add_dependencies(deep2_engine_lib deep2_tiled4x_qgemv_shader)
        endif()
        if(TARGET deep2_entropy_decode_shader)
            add_dependencies(deep2_engine_lib deep2_entropy_decode_shader)
        endif()
        add_dependencies(deep2_engine_lib deep2_spec_ops_shader)
        set_target_properties(deep2_engine_lib PROPERTIES
            # MSVC emits static libraries as archives (.lib).  Setting only
            # LIBRARY_OUTPUT_DIRECTORY leaves the generated CLI project with
            # a bare deep2_engine_lib.lib dependency and no searchable path.
            # Keep the archive location explicit for single- and multi-config
            # generators so RawrXD-CLI-V2 links reproducibly.
            LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/Release"
            ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/Release"
            ARCHIVE_OUTPUT_DIRECTORY_DEBUG "${CMAKE_BINARY_DIR}/Debug"
            ARCHIVE_OUTPUT_DIRECTORY_RELEASE "${CMAKE_BINARY_DIR}/Release"
            ARCHIVE_OUTPUT_DIRECTORY_RELWITHDEBINFO "${CMAKE_BINARY_DIR}/RelWithDebInfo"
            ARCHIVE_OUTPUT_DIRECTORY_MINSIZEREL "${CMAKE_BINARY_DIR}/MinSizeRel"
        )

        # Main engine executable: contains the entry point and core engine logic,
        # links against the subsystem library.
        add_executable(rawrxd_deep2_engine
            ${CMAKE_SOURCE_DIR}/src/deep2/engine_main.cpp
        )
        target_link_libraries(rawrxd_deep2_engine PRIVATE deep2_engine_lib)
        set_target_properties(rawrxd_deep2_engine PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
        )

message(STATUS "deep2_engine_lib enabled (static library; rawrxd_deep2_engine executable enabled)")

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2_fabric_bridge_test.cpp")
    add_executable(deep2_fabric_bridge_test tests/deep2_fabric_bridge_test.cpp)
    target_link_libraries(deep2_fabric_bridge_test PRIVATE deep2_engine_lib)
    target_compile_options(deep2_fabric_bridge_test PRIVATE /EHsc /std:c++20)
    target_compile_definitions(deep2_fabric_bridge_test PRIVATE NOMINMAX _CRT_SECURE_NO_WARNINGS)
    add_test(NAME fabric_deep2_bridge COMMAND deep2_fabric_bridge_test)
endif()

add_executable(fabric_boundary_test tests/fabric_boundary_test.cpp)
target_link_libraries(fabric_boundary_test PRIVATE deep2_engine_lib)
target_compile_options(fabric_boundary_test PRIVATE /EHsc /std:c++20)
target_compile_definitions(fabric_boundary_test PRIVATE NOMINMAX _CRT_SECURE_NO_WARNINGS)
add_test(NAME fabric_boundary COMMAND fabric_boundary_test)

add_executable(fabric_concurrent_cli tools/fabric_concurrent_cli.cpp)
target_link_libraries(fabric_concurrent_cli PRIVATE deep2_engine_lib)
target_include_directories(fabric_concurrent_cli PRIVATE ${CMAKE_SOURCE_DIR}/src/deep2)
target_compile_options(fabric_concurrent_cli PRIVATE /EHsc /std:c++20)
target_compile_definitions(fabric_concurrent_cli PRIVATE NOMINMAX _CRT_SECURE_NO_WARNINGS)

# QG20 / SPRINT 01 -- canonical engine linkage for the full-model certifier.
# deep2_engine_lib is defined above, so it can now be linked as a real target.
# This resolves the transitive production symbols the certifier needs (for
# example Deep2::MoEPlaceLive, owned by MoEPlaceLiveCounters.cpp) without
# recompiling any production translation unit inside the certifier executable.
if(TARGET deep2_gpu_certify AND TARGET deep2_engine_lib)
    target_link_libraries(deep2_gpu_certify PRIVATE deep2_engine_lib)
    message(STATUS "deep2_gpu_certify: linked canonical deep2_engine_lib")
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tools/mars_vulkan_coexistence_test.cpp")
    add_executable(mars_vulkan_coexistence_test tools/mars_vulkan_coexistence_test.cpp)
    target_link_libraries(mars_vulkan_coexistence_test PRIVATE deep2_engine_lib)
    target_include_directories(mars_vulkan_coexistence_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src/deep2)
    if(MSVC)
        target_compile_options(mars_vulkan_coexistence_test PRIVATE /EHsc /std:c++20)
    else()
        target_compile_options(mars_vulkan_coexistence_test PRIVATE -std=c++20 -fexceptions)
    endif()
    set_target_properties(mars_vulkan_coexistence_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
endif()
    endif()
endif()

# AGGREGATE_DECODE_DEEP2_RUNTIME_001 â?" wire Deep2 after engine lib exists.
# Subdir configures before deep2_engine_lib; late link closes the residual.
# CERTIFIED=0 PROMOTE=0; SOURCE_WIRED != RUNTIME_REACHED until smoke.
if(TARGET aggregate_decode_lib AND TARGET deep2_engine_lib AND AGGREGATE_DECODE_USE_DEEP2)
    target_compile_definitions(aggregate_decode_lib PUBLIC AGGREGATE_DECODE_USE_DEEP2=1)
    target_link_libraries(aggregate_decode_lib PUBLIC deep2_engine_lib)
    message(STATUS "aggregate_decode: AGGREGATE_DECODE_USE_DEEP2=1 linked deep2_engine_lib")
elseif(TARGET aggregate_decode_lib AND AGGREGATE_DECODE_USE_DEEP2)
    message(WARNING "aggregate_decode: USE_DEEP2=ON but deep2_engine_lib missing")
endif()

# ---------------------------------------------------------------------------
# Deep2 OpenAI-compatible HTTP server (documented native port 11436).
# Sources recovered from orphan worktree onto tip; fail-closed if engine lib
# is not configured (RAWRXD_BUILD_DEEP2_ENGINE=ON required for this target).
# PROMOTE=0 â?" wiring/build != generation PASS.
# ---------------------------------------------------------------------------
if(EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/deep2_openai_server.cpp"
   AND EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/deep2_openai_server_main.cpp"
   AND TARGET deep2_engine_lib)
    add_executable(deep2_openai_server
        ${CMAKE_SOURCE_DIR}/src/deep2/deep2_openai_server_main.cpp
        ${CMAKE_SOURCE_DIR}/src/deep2/deep2_openai_server.cpp
        ${CMAKE_SOURCE_DIR}/src/deep2/engine_build_stamp.cpp
    )
    target_include_directories(deep2_openai_server PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
    )
    target_link_libraries(deep2_openai_server PRIVATE
        deep2_engine_lib
        nlohmann_json::nlohmann_json
    )
    if(WIN32)
        target_link_libraries(deep2_openai_server PRIVATE ws2_32)
    endif()
    if(MSVC)
        target_compile_options(deep2_openai_server PRIVATE /EHsc /std:c++20 /utf-8 /bigobj)
    else()
        target_compile_options(deep2_openai_server PRIVATE -std=c++20 -fexceptions)
    endif()
    set_target_properties(deep2_openai_server PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "deep2_openai_server enabled (OpenAI HTTP on :11436)")
endif()

# Lightweight IDE-integration stub server (no Deep2Engine link).
if(EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/test_api_server.cpp")
    add_executable(test_api_server
        ${CMAKE_SOURCE_DIR}/src/deep2/test_api_server.cpp
    )
    if(WIN32)
        target_link_libraries(test_api_server PRIVATE ws2_32)
    endif()
    if(MSVC)
        target_compile_options(test_api_server PRIVATE /EHsc /std:c++17 /utf-8)
    endif()
    set_target_properties(test_api_server PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "test_api_server enabled (stub HTTP on :11436)")
endif()

# ---------------------------------------------------------------------------
# Quantization correctness + CPU-state gates (DEEP2_Q5_0_SIGNED_OFFSET_001,
# DEEP2_OS_XSAVE_STATE_001). Both build without Vulkan and must pass BEFORE any
# kernel optimisation is trusted: a "faster" kernel that dequantizes wrongly is
# worse than a slow one.
# ---------------------------------------------------------------------------
if(FALSE AND EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2_q5_0_parity.cpp")
    add_executable(deep2_q5_0_parity
        tests/deep2_q5_0_parity.cpp
        ${CMAKE_SOURCE_DIR}/src/deep2/QuantKernelRegistry.cpp
        ${CMAKE_SOURCE_DIR}/src/deep2/asm_stubs.cpp
    )
    target_include_directories(deep2_q5_0_parity PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
    )
    target_compile_features(deep2_q5_0_parity PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(deep2_q5_0_parity PRIVATE /EHsc /std:c++20)
    else()
        target_compile_options(deep2_q5_0_parity PRIVATE -std=c++20)
    endif()
    enable_testing()
    add_test(NAME deep2_q5_0_parity COMMAND deep2_q5_0_parity)
endif()

if(FALSE AND EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2_cpu_state_probe.cpp")
    add_executable(deep2_cpu_state_probe
        tests/deep2_cpu_state_probe.cpp
        ${CMAKE_SOURCE_DIR}/src/deep2/QuantKernelRegistry.cpp
        ${CMAKE_SOURCE_DIR}/src/deep2/asm_stubs.cpp
    )
    target_include_directories(deep2_cpu_state_probe PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
    )
    target_compile_features(deep2_cpu_state_probe PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(deep2_cpu_state_probe PRIVATE /EHsc /std:c++20)
    else()
        target_compile_options(deep2_cpu_state_probe PRIVATE -std=c++20)
    endif()
    enable_testing()
    add_test(NAME deep2_cpu_state_probe COMMAND deep2_cpu_state_probe)
endif()

# ---------------------------------------------------------------------------
# H11 prefill parity gate (H11-P1..P4).  Runs the real engine on a real GGUF
# and compares the chunked-causal prefill against the faithful serial path for
# chunk sizes 1, 2, 16 and 128 â?" KV bytes and logits.
#
# This gate exists to make GPU command fusion (H11-P5) safe: submission-count
# optimisation must not land while any parity gate fails, because a fused path
# that changes numerics is a silent model-corruption bug, not a speedup.
#
# Requires a model; skipped (not failed) when no GGUF is supplied via
# DEEP2_H11_MODEL.
# ---------------------------------------------------------------------------
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2_h11_prefill_parity.cpp" AND TARGET deep2_engine_lib)
    add_executable(deep2_h11_prefill_parity
        tests/deep2_h11_prefill_parity.cpp
    )
    target_include_directories(deep2_h11_prefill_parity PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/tools/deep2_debugger
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
        ${_rawrxd_vk_sdk_inc}
    )
    target_link_libraries(deep2_h11_prefill_parity PRIVATE
        deep2_engine_lib
        ggml
        Vulkan::Vulkan
    )
    target_compile_features(deep2_h11_prefill_parity PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(deep2_h11_prefill_parity PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_h11_prefill_parity PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    enable_testing()
    add_test(NAME deep2_h11_prefill_parity
             COMMAND $<TARGET_FILE:deep2_h11_prefill_parity> $ENV{DEEP2_H11_MODEL})
    set_tests_properties(deep2_h11_prefill_parity PROPERTIES
        SKIP_RETURN_CODE 77)
endif()

# Gate 8 â?" GPU Decode Roofline Profiling (DEEP2_GPU_DECODE_ROOFLINE_001).
# Measures kernel execution, launch overhead, memory bandwidth, synchronization,
# KV reads, and LM-head costs per token. Optimizes the largest measured bottleneck.
# Now placed AFTER deep2_engine_lib definition so target_link_libraries can resolve it.
if(TARGET deep2_engine_lib AND EXISTS "${CMAKE_SOURCE_DIR}/tools/gpu_profiler/deep2_gpu_roofline.cpp" AND Vulkan_FOUND AND _rawrxd_vk_sdk_inc)
    add_executable(deep2_gpu_decode_roofline
        tools/gpu_profiler/deep2_gpu_roofline.cpp
    )
    target_include_directories(deep2_gpu_decode_roofline PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${_rawrxd_vk_sdk_inc}
    )
    target_link_libraries(deep2_gpu_decode_roofline PRIVATE
        deep2_engine_lib
        ggml_interface
        Vulkan::Vulkan
    )
    if(MSVC)
        target_compile_options(deep2_gpu_decode_roofline PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_gpu_decode_roofline PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    target_compile_definitions(deep2_gpu_decode_roofline PRIVATE
        NOMINMAX _CRT_SECURE_NO_WARNINGS
        DEEP2_SHADER_DIR="${CMAKE_SOURCE_DIR}/src/deep2/shaders"
    )
    set_target_properties(deep2_gpu_decode_roofline PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "deep2_gpu_decode_roofline enabled (GPU decode bottleneck profiling; ggml + Vulkan SDK)")
else()
    message(STATUS "deep2_gpu_decode_roofline EXCLUDED: deep2_engine_lib not available or test source/Vulkan SDK unavailable")
endif()

# Gate 10 diagnostic â?" uneven tensor-parallel GEMV microbenchmark. This proves
# only shard math and Vulkan timing on the local AMD devices; it is not a real
# Deep2 tensor-parallel inference certification.
if(TARGET rawrxd_gpu_compute AND TARGET deep2_engine_lib AND Vulkan_FOUND AND EXISTS "${CMAKE_SOURCE_DIR}/tools/gpu_profiler/deep2_uneven_tp_gemv.cpp")
    add_executable(deep2_uneven_tp_gemv
        tools/gpu_profiler/deep2_uneven_tp_gemv.cpp
    )
    target_link_libraries(deep2_uneven_tp_gemv PRIVATE
        rawrxd_gpu_compute
        deep2_engine_lib
        Vulkan::Vulkan
    )
    target_compile_features(deep2_uneven_tp_gemv PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(deep2_uneven_tp_gemv PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    else()
        target_compile_options(deep2_uneven_tp_gemv PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    endif()
    target_compile_definitions(deep2_uneven_tp_gemv PRIVATE NOMINMAX _CRT_SECURE_NO_WARNINGS)
    set_target_properties(deep2_uneven_tp_gemv PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "deep2_uneven_tp_gemv enabled: Vulkan uneven shard diagnostics")
endif()

# S018: standalone native Deep2 bridge lifecycle harness.  This deliberately
# links the production bridge and engine without the GUI executable or HTTP
# server, so lifecycle failures are isolated from Win32IDE startup.
if(MSVC AND TARGET deep2_engine_lib AND EXISTS "${CMAKE_SOURCE_DIR}/tools/release/bridge_lifecycle_test.cpp")
    add_executable(deep2_bridge_lifecycle_test
        tools/release/bridge_lifecycle_test.cpp
        src/win32app/Win32IDE_Deep2Bridge.cpp
        src/core/native_hotpatch.cpp
    )
    target_include_directories(deep2_bridge_lifecycle_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/watchdog
        ${CMAKE_SOURCE_DIR}/src/win32app
        ${CMAKE_SOURCE_DIR}/src/utils
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/src/snap
        ${CMAKE_SOURCE_DIR}/tools/agent_esp/rawrxd_agent_esp
        ${CMAKE_SOURCE_DIR}/tools/deep2_snap/deep2_snap
        ${CMAKE_SOURCE_DIR}/tools/snap_process_guard
        ${Vulkan_INCLUDE_DIRS}
    )
    target_compile_definitions(deep2_bridge_lifecycle_test PRIVATE
        NOMINMAX WIN32_LEAN_AND_MEAN _CRT_SECURE_NO_WARNINGS HAVE_DEEP2_ENGINE=1
    )
    target_compile_options(deep2_bridge_lifecycle_test PRIVATE /EHsc)
    target_link_libraries(deep2_bridge_lifecycle_test PRIVATE
        deep2_engine_lib rawrxd_gpu_compute comctl32 user32 shell32 advapi32
        ${Vulkan_LIBRARIES}
    )
    set_target_properties(deep2_bridge_lifecycle_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    message(STATUS "S018 deep2_bridge_lifecycle_test enabled")

    target_link_libraries(deep2_bridge_lifecycle_test PRIVATE rawrxd_x1111_hotpatch)
    add_executable(x1111_bridge_test
        tests/x1111_bridge_test.cpp
        src/win32app/Win32IDE_Deep2Bridge.cpp
        src/core/native_hotpatch.cpp
    )
    foreach(_p INCLUDE_DIRECTORIES COMPILE_DEFINITIONS COMPILE_OPTIONS LINK_LIBRARIES RUNTIME_OUTPUT_DIRECTORY)
        get_target_property(_v deep2_bridge_lifecycle_test ${_p})
        set_property(TARGET x1111_bridge_test PROPERTY ${_p} "${_v}")
    endforeach()
    set(RAWRXD_X1111_SCRATCH "${CMAKE_BINARY_DIR}/x1111_scratch" CACHE PATH "Scratch directory for X1111 model copies")
    add_test(NAME x1111_bridge_test COMMAND x1111_bridge_test ${CMAKE_SOURCE_DIR}/models/tinyllama.gguf ${RAWRXD_X1111_SCRATCH})
    add_test(NAME x1111_bridge_cpu_test COMMAND x1111_bridge_test ${CMAKE_SOURCE_DIR}/models/tinyllama.gguf ${RAWRXD_X1111_SCRATCH} --cpu)
    set_tests_properties(x1111_bridge_test x1111_bridge_cpu_test PROPERTIES LABELS x1111 TIMEOUT 900 SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
endif()

# ============================================================================
# Native (dependency-free, Qt-free) Win32 IDE
# ============================================================================
# The genuine RawrXD Win32 IDE: CreateWindow/Win32 API, D3D11/Vulkan
# transparent rendering, embedded PowerShell terminal, GGUF model loading and
# the native agentic bridge. None of these sources include Qt; the Qt-coupled
# RawrXD-Win32IDE target above mixes them with Qt widgets and is excluded from
# the dependency-free build. Enabled with -DRAWRXD_BUILD_WIN32IDE=ON.
# ============================================================================
if(MSVC AND RAWRXD_BUILD_WIN32IDE)
    find_package(Python3 COMPONENTS Interpreter REQUIRED)
    set(_chat_route_generated_dir "${CMAKE_CURRENT_BINARY_DIR}/generated")
    set(_chat_route_generated_header "${_chat_route_generated_dir}/GeneratedChatRouteMenu.h")
    add_custom_command(
        OUTPUT "${_chat_route_generated_header}"
        COMMAND "${Python3_EXECUTABLE}"
                "${CMAKE_SOURCE_DIR}/scripts/generate_chat_route_menu.py"
                --manifest "${CMAKE_SOURCE_DIR}/config/chat_model_routes.json"
                --output "${_chat_route_generated_header}"
        DEPENDS
            "${CMAKE_SOURCE_DIR}/scripts/generate_chat_route_menu.py"
            "${CMAKE_SOURCE_DIR}/config/chat_model_routes.json"
        COMMENT "Generating local/cloud chat route menu from manifest"
        VERBATIM
    )
    add_custom_target(rawrxd_chat_route_menu DEPENDS "${_chat_route_generated_header}")

        set(RAWRXD_NATIVE_IDE_SOURCES
        src/win32app/Win32IDE_MenuHandlers.cpp
        src/win32app/main_win32.cpp
        src/win32app/Win32IDE.rc
        src/win32app/Win32IDE.cpp
        src/win32app/Win32IDE_Sidebar.cpp
        src/win32app/Win32IDE_VSCodeUI.cpp
        src/win32app/Win32IDE_AgentPanel.cpp
        src/win32app/Win32IDE_AgentControllerBridge.cpp
        src/rawr_core.cpp
        src/agent/agent_controller.cpp
        src/win32app/Win32IDE_LspCommands.cpp
        src/win32app/Win32IDE_SastBridge.cpp
        src/win32app/Win32IDE_BuildParser.cpp
        src/win32app/Win32IDE_SecurityDashboard.cpp
        src/win32app/Win32IDE_PromptTemplates.cpp
        src/win32app/Win32IDE_TestExplorerTree.cpp
        src/win32app/Win32IDE_WatchUI.cpp
        src/win32app/Win32IDE_CoverageBridge.cpp
        src/win32app/Win32IDE_SubAgentPanel.cpp
        src/subagent_core.cpp
        src/agent_history.cpp
        src/agent_policy.cpp
        src/agent/autonomous_subagent.cpp
        src/win32app/Win32IDE_PowerShellPanel.cpp
        src/win32app/Win32IDE_PowerShell.cpp
src/win32app/Win32IDE_Logger.cpp
        src/win32app/Win32TerminalManager.cpp
        src/win32app/Win32IDE_FileOps.cpp
src/win32app/Win32IDE_Commands.cpp
        # Win32IDE_Core.cpp targets a different Win32IDE class layout and duplicates
        # the lifecycle methods implemented in Win32IDE_lifecycle.cpp.
        src/win32app/Win32IDE_lifecycle.cpp
        src/win32app/Win32IDE_Hotpatch.cpp
        src/core/native_hotpatch.cpp
        src/win32app/Win32IDE_Debugger.cpp
        src/win32app/Win32NativeDebugBackend.cpp
        src/win32app/Win32IDE_Autonomy.cpp
        src/win32app/Win32IDE_AgentStepTimeline.cpp
        src/win32app/Win32IDE_AnnotationOverlay.cpp
        src/win32app/Win32IDE_AuditDashboard.cpp
        src/win32app/Win32IDE_AirgappedEnterprise.cpp
        src/win32app/Win32IDE_CrashReporter.cpp
        src/win32app/Win32IDE_AgentToolSsot.cpp
        src/win32app/Win32IDE_ComputerUse.cpp
        src/win32app/ScreenPilotModelHub.cpp
        src/backend/colibri_client.cpp
        src/ui/MarkdownRtf.cpp
        src/debug/DapService.cpp
        src/win32app/Win32IDE_AgentCommands.cpp
        src/win32app/Win32IDE_AgenticLoopBridge.cpp
        src/win32app/Win32IDE_GhostText.cpp
        src/win32app/Win32IDE_GhostTextIntegration.cpp
        src/win32app/Win32IDE_LiveAudio.cpp
        # Batch 1: Core Editor Features (15 features)
        src/win32app/Win32IDE_SyntaxHighlight.cpp
        src/win32app/Win32IDE_EditKeys.cpp
        src/win32app/Win32IDE_Genesis.cpp
        src/win32app/Win32IDE_GenesisEngine.cpp
        src/win32app/Win32IDE_GenesisSource.cpp
        src/win32app/Win32IDE_Providers.cpp
        src/win32app/Win32IDE_Repair.cpp
        src/win32app/Win32IDE_SourceDebug.cpp
        src/win32app/Win32IDE_MultiCursor.cpp
        src/win32app/Win32IDE_Minimap.cpp
        src/win32app/Win32IDE_Breadcrumbs.cpp
        src/win32app/Win32IDE_OutlinePanel.cpp
        src/win32app/Win32IDE_DiffView.cpp
        src/win32app/Win32IDE_CommandPalette.cpp
        src/win32app/Win32IDE_QuickOpen.cpp
        src/win32app/Win32IDE_CodeCompletion.cpp
        src/win32app/Win32IDE_CompletionHelpers.cpp
        src/win32app/Win32IDE_ProblemsHelpers.cpp
        src/win32app/Win32IDE_Annotations.cpp
        src/win32app/Win32IDE_LinkGapHelpers.cpp
        src/win32app/Win32IDE_PeekOverlay.cpp
        src/win32app/Win32IDE_MissingActions.cpp
        src/win32app/Win32IDE_InlineCompletion.cpp
        src/win32app/Win32IDE_GoToSymbol.cpp
        src/win32app/Win32IDE_ReferencesPanel.cpp
        src/win32app/Win32IDE_SemanticIndex.cpp
        src/win32app/Win32IDE_RenamePreview.cpp
        src/win32app/Win32IDE_HoverTooltips.cpp
        # Batch 2: LSP/Language Features (15 features)
        src/win32app/Win32IDE_LSPClient.cpp
        src/win32app/Win32IDE_LSPClient_Additions.cpp
        src/win32app/AdvancedLSPClient.cpp
        src/win32app/Win32IDE_LSPServer.cpp
        src/lsp/RawrXD_LSPServer.cpp
        src/lsp/MasmLspSession.cpp
        src/core/semantic_code_intelligence.cpp
        # BATCH17_USE_AGENTIC_LIB: src/agentic/BackendRouter.cpp
        # BATCH17_USE_AGENTIC_LIB: src/agentic/PersistentTaskBacklog.cpp
        # BATCH17_USE_AGENTIC_LIB: src/agentic/RawrSwarmEvents.cpp
        src/win32app/Win32IDE_LanguagePlugin.cpp
        src/win32app/Win32IDE_SnippetEngine.cpp
        src/win32app/Win32IDE_SemanticTokens.cpp
        src/win32app/Win32IDE_CodeActions.cpp
        src/core/problems_aggregator.cpp
        src/win32app/OutlinePanel.h
        src/win32app/Win32IDE_SemanticPanel.cpp
        src/win32app/RawrXD_SymbolEngine.cpp
        # Batch 3: AI/Agent Features (15 features)
        src/win32app/Win32IDE_ChatWindow.cpp
        src/win32app/Win32IDE_ChatWindow.h
        src/win32app/Win32IDE_ContextMentionParser.cpp
        src/win32app/context/context_mention_parser.cpp
        src/win32app/context/context_mention_parser.h
        src/win32app/Win32IDE_ConsentPrompt.cpp
        src/win32app/ConsentPrompt.h
        src/win32app/Win32IDE_AgentExecutor.cpp
        src/win32app/Win32IDE_AgentExecutor.h
        src/win32app/Win32IDE_AutonomousLoop.cpp
        src/win32app/Win32IDE_AutonomousLoop.h
        src/win32app/Win32IDE_AgentExecutionFSM.cpp
        src/win32app/Win32IDE_AgentExecutionFSM.h
        src/win32app/Win32IDE_PromptTemplates.cpp
        src/win32app/Win32IDE_StaticAnalysisPanel.cpp
        src/win32app/Win32IDE_AgentStepTimeline.h
        src/win32app/DialogBoxWithInput.cpp
        src/win32app/DialogBoxWithInput.h
        src/win32app/AutonomousAgent.cpp
        src/win32app/Win32IDE_AutonomousAgent.cpp
        src/win32app/Win32IDE_ProjectRagLite.cpp
        src/win32app/Win32IDE_AgenticBrowser.cpp
        src/win32app/Win32IDE_AgenticBrowser.h
        src/win32app/Win32IDE_ModelManager.cpp
        src/win32app/Win32IDE_ModelManager.h
        src/win32app/Win32IDE_SecurityScans.cpp
        src/win32app/Win32IDE_AgentHistory.cpp
        src/win32app/ExtensionSandboxManager.cpp
        src/win32app/ExtensionSandboxManager.h
        src/core/prompt_template_engine.cpp
        src/core/static_analysis_engine.cpp
        # Batch 4: Project/Workspace/Git/Terminal/Themes (15 features)
        src/win32app/Win32IDE_Project.cpp
        src/win32app/Win32IDE_SearchPanel.cpp
        src/win32app/Win32IDE_TaskRunner.cpp
        src/win32app/Win32IDE_TerminalTabs.cpp
        src/win32app/Win32IDE_ProblemsPanel.cpp
        src/win32app/Win32IDE_CompilerPanel.cpp
        src/win32app/Win32IDE_Settings.cpp
        src/win32app/Win32IDE_Settings.h
        src/win32app/Win32IDE_Git.cpp
        src/win32app/Win32IDE_Git.h
        src/win32app/TransparentRenderer.cpp
        src/win32app/AnnotationOverlay.cpp
        src/win32app/Win32IDE_Themes.cpp
        src/win32app/Win32IDE_VRAM_Bridge.cpp
        src/win32app/Win32IDE_LayerEviction.cpp
        src/win32app/Win32IDE_Collab.cpp
        src/collab/cursor_widget.cpp
        src/collab/crdt_buffer.cpp
        src/collab/websocket_hub.cpp
        src/win32app/ScreenPilotCapture.cpp
        src/win32app/ScreenPilotLoopback.cpp
        src/marketplace/extension_package_local.cpp
        src/win32app/ProductExtensionRuntime_State.cpp
        src/win32app/ProductExtensionRuntime_Util.cpp
        src/win32app/ProductExtensionRuntime_Scan.cpp
        src/win32app/ProductExtensionRuntime_Manifest.cpp
        src/win32app/ProductExtensionRuntime_Host.cpp
        src/win32app/ProductExtensionRuntime_Activate.cpp
        src/win32app/ProductExtensionRuntime_Toggles.cpp
        src/win32app/ProductExtensionRuntime_Api.cpp
        src/win32app/ProductExtensionRuntime_Probe.cpp
        src/win32app/ProductExtensionRuntime_MasmProbe.cpp
        src/cpu_inference_engine_impl.cpp
        src/GGUFLoader.cpp
    )
    # Deep2-dependent sources - only add when deep2_engine_lib is available
    if(TARGET deep2_engine_lib)
        list(APPEND RAWRXD_NATIVE_IDE_SOURCES
            src/win32app/Win32IDE_AgenticBridge.cpp
            src/win32app/Win32IDE_Deep2Bridge.cpp
        )
        message(STATUS "RawrXD-Win32IDE-Native: Deep2 bridge sources INCLUDED")
    else()
        message(STATUS "RawrXD-Win32IDE-Native: Deep2 bridge sources EXCLUDED (deep2_engine_lib not available)")
    endif()
    set(RAWRXD_NATIVE_IDE_COMPLETE TRUE)
    set(_rawrxd_ide_missing "")
    foreach(_src ${RAWRXD_NATIVE_IDE_SOURCES})
        if(NOT EXISTS "${CMAKE_SOURCE_DIR}/${_src}")
            set(RAWRXD_NATIVE_IDE_COMPLETE FALSE)
            list(APPEND _rawrxd_ide_missing "${_src}")
        endif()
    endforeach()
    # A requested production executable must never be silently omitted:
    # fail configuration with the full list of missing sources.
    if(NOT RAWRXD_NATIVE_IDE_COMPLETE)
        message(FATAL_ERROR
            "RawrXD-Win32IDE-Native requested (RAWRXD_BUILD_WIN32IDE=ON) but "
            "required sources are missing:\n  ${_rawrxd_ide_missing}\n"
            "Fix the source list or disable RAWRXD_BUILD_WIN32IDE.")
    endif()

    if(RAWRXD_NATIVE_IDE_COMPLETE)
        add_library(rawrxd_browser STATIC
        src/win32app/rawrxd/ide/AgenticBrowserLayer.cpp)
    target_include_directories(rawrxd_browser PRIVATE
        "${CMAKE_SOURCE_DIR}/src/win32app/rawrxd/ide")
    target_link_libraries(rawrxd_browser PRIVATE ole32)
    add_executable(RawrXD-Win32IDE-Native ${RAWRXD_NATIVE_IDE_SOURCES}
            "${_chat_route_generated_header}"
            $<$<BOOL:${ENABLE_VULKAN}>:src/win32app/VulkanRenderer.cpp>
        )
        # RAWRXD chat-smoke crash: a varying-call-site KERNELBASE 0xC0000005 is the
        # stack-overflow signature (guard-page fault on the next API call). Give the
        # IDE a larger stack so deep chat/inference paths do not exhaust the default 1MB.
        if(MSVC)
            target_link_options(RawrXD-Win32IDE-Native PRIVATE /STACK:8388608)
        endif()
        # Track E Strata text path: StrataChatSession -> RuntimeGraphExecutor +
        # Universal ingest (not part of deep2_engine_lib). Same TUs the CLI and
        # strata_bridge_acceptance compile directly.
        # These Deep2 sources require deep2_engine_lib (Vulkan) for QuantDot/VulkanCompute symbols.
        # Only add them when the Deep2 engine target is available.
        if(TARGET deep2_engine_lib)
            target_sources(RawrXD-Win32IDE-Native PRIVATE
                src/deep2/runtime_graph_executor.cpp
                src/deep2/modelgenie/universal_gguf.cpp
                src/deep2/moe_timing.cpp
                src/deep2/moe_timing_graph.cpp)
        else()
            message(STATUS "RawrXD-Win32IDE-Native: Deep2 engine sources EXCLUDED (deep2_engine_lib not available)")
        endif()
        target_include_directories(RawrXD-Win32IDE-Native PRIVATE
            "${_chat_route_generated_dir}"
            ${CMAKE_SOURCE_DIR}/src
            ${CMAKE_SOURCE_DIR}/src/deep2
            ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
            ${CMAKE_SOURCE_DIR}/src/win32app
            ${CMAKE_SOURCE_DIR}/src/utils
            ${CMAKE_SOURCE_DIR}/include
            ${CMAKE_SOURCE_DIR}/src/snap
            ${CMAKE_SOURCE_DIR}/src/deep2/perf_fix
            ${CMAKE_SOURCE_DIR}/src/deep2/watchdog
            # ggml.h / ggml_type_traits for the CPU executor's quant geometry.
            ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
            # Agent ESP telemetry
            ${CMAKE_SOURCE_DIR}/tools/agent_esp/rawrxd_agent_esp
            # deep2_snap (deep2_snap.hpp, snap_process_guard.hpp) used by Win32IDE_Deep2Bridge.cpp
            ${CMAKE_SOURCE_DIR}/tools/deep2_snap/deep2_snap
            ${CMAKE_SOURCE_DIR}/tools/snap_process_guard
            # gguf_loader.h includes vulkan_compute.h -> vulkan/vulkan.h, so the
            # Vulkan SDK include path is required even when GPU compute is off.
            ${Vulkan_INCLUDE_DIRS}
        )
        target_compile_definitions(RawrXD-Win32IDE-Native PRIVATE
            NOMINMAX
            WIN32_LEAN_AND_MEAN
            _WINSOCKAPI_
            _WIN32_WINNT=0x0A00
            _CRT_SECURE_NO_WARNINGS
            _MBCS
            RAWRXD_LSP_EMBEDDED=1
            $<$<BOOL:${ENABLE_VULKAN}>:ENABLE_VULKAN=1>
        )
        target_compile_options(RawrXD-Win32IDE-Native PRIVATE
            /EHsc /FS $<$<CONFIG:Release>:/O2>
            # Emit a PDB for Release so the unhandled-exception filter can
            # symbolize the faulting worker frame (previously no .pdb existed
            # and crash logs were 0 bytes).
            $<$<CONFIG:Release>:/Zi>
            # Disable inline-function expansion (/OPT:NOICF) so the crash
            # handler's SymFromAddr resolves the exact faulting function +
            # source line instead of folded/nearby ICF-mangled frames
            # (e.g. GetHwnd+0x242c4 release-folded symbol).
        )
        # /OPT:NOICF is a linker option, not a cl.exe compile option. Passing
        # it through target_compile_options makes MSVC split it into the
        # invalid /OP, /OT, ... switches and silently ignores the intended
        # crash-symbolization policy.
        target_link_options(RawrXD-Win32IDE-Native PRIVATE
            $<$<CONFIG:Release>:/OPT:NOICF>
        )
        # RichEdit 2.0 ("RichEdit20A" / RICHEDIT_CLASSA) is used by the editor,
        # terminal and PowerShell-panel controls. The IDE reaches it only as a
        # registered window class (the PowerShell panel does
        # LoadLibrary("Riched20.dll")) plus window messages such as EM_SETTEXTEX,
        # EM_SETCHARFORMAT and EM_EXGETSEL, so no import library is strictly
        # required. Hardcoding riched32/richedit here made the link fail outright
        # on SDKs that do not ship those import libs (the 10.0.26100.0 SDK used
        # for this build has neither riched20.lib nor riched32.lib). Link them
        # when the SDK provides them, and skip silently otherwise.
        set(RAWRXD_RICHEDIT_LIBS)
        foreach(_relib riched20 riched32 richedit msftedit)
            find_library(RAWRXD_LIB_${_relib} ${_relib})
            if(RAWRXD_LIB_${_relib})
                list(APPEND RAWRXD_RICHEDIT_LIBS ${RAWRXD_LIB_${_relib}})
            endif()
        endforeach()
        if(RAWRXD_RICHEDIT_LIBS)
            message(STATUS "RawrXD-Win32IDE-Native: RichEdit import libs: ${RAWRXD_RICHEDIT_LIBS}")
        else()
            message(STATUS "RawrXD-Win32IDE-Native: RichEdit used as a runtime window class only; no import lib found in this SDK")
        endif()
        target_link_libraries(RawrXD-Win32IDE-Native PRIVATE
            rawrxd_browser
            comctl32 comdlg32 winhttp ws2_32
            ${RAWRXD_RICHEDIT_LIBS}
              shell32 user32 gdi32 dbghelp
            ole32 oleaut32 uuid advapi32 d3d11 dxgi d3dcompiler
            # TransparentRenderer (src/win32app/TransparentRenderer.cpp) uses
            # Direct2D, DirectWrite and DirectComposition for the glass /
            # composited editor surface, and DWM for the blur-behind window.
            # These were missing, so D2D1CreateFactory, DWriteCreateFactory,
            # DCompositionCreateDevice and DwmEnableBlurBehindWindow were all
            # unresolved at link time.
            d2d1 dwrite dxguid dwmapi dcomp
            winmm
            # PSAPI for process enumeration in SNAP detectors
            psapi
            # Native WaitForDebugEvent debugger backend
            dbghelp
            nlohmann_json::nlohmann_json
        )
        target_include_directories(RawrXD-Win32IDE-Native PRIVATE
            ${CMAKE_SOURCE_DIR}/src
            ${CMAKE_SOURCE_DIR}/include
        )
        add_dependencies(RawrXD-Win32IDE-Native rawrxd_chat_route_menu)
        if(TARGET genesis)
            add_dependencies(RawrXD-Win32IDE-Native genesis)
        endif()
        # Production-hardening runtime: configuration, structured logging,
        # metrics, security (AES-GCM + hash-chained audit) and readiness gates.
        # main_win32.cpp calls ProductionRuntime::init()/shutdown() and
        # exposes --health-check, so this is a hard dependency of the IDE
        # rather than an optional extra.
        if(TARGET rawrxd_production_hardening)
            target_link_libraries(RawrXD-Win32IDE-Native PRIVATE
                rawrxd_production_hardening
            )
            target_include_directories(RawrXD-Win32IDE-Native PRIVATE
                ${CMAKE_SOURCE_DIR}/src/production
            )
            message(STATUS "RawrXD-Win32IDE-Native: linked against rawrxd_production_hardening")
        elseif(RAWRXD_REQUIRE_PRODUCT_DEPS)
            message(FATAL_ERROR "RawrXD-Win32IDE-Native requires rawrxd_production_hardening but it is not a target (src/production missing). Set RAWRXD_REQUIRE_PRODUCT_DEPS=OFF only for a deliberate dependency-less build.")
        else()
            message(WARNING "RawrXD-Win32IDE-Native: rawrxd_production_hardening is not a target; the IDE will start without hardening")
        endif()
        if(RAWRXD_BUILD_SECURITY_LIB)
            target_link_libraries(RawrXD-Win32IDE-Native PRIVATE
                rawrxd_security
            )
            message(STATUS "RawrXD-Win32IDE-Native: linked against rawrxd_security")
        endif()
        set_target_properties(RawrXD-Win32IDE-Native PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
            WIN32_EXECUTABLE TRUE
        )
        # The CPU executor's row_geom()/row_dot()/dequant_all() read block size,
        # type size and the to_float converter from ggml's authoritative type
        # table, so ggml_get_type_traits must link.
        if(TARGET ggml)
            target_link_libraries(RawrXD-Win32IDE-Native PRIVATE ggml)
            target_compile_definitions(RawrXD-Win32IDE-Native PRIVATE HAVE_GGML=1)
        endif()
        if(TARGET rawrxd_agent_esp)
            target_link_libraries(RawrXD-Win32IDE-Native PRIVATE rawrxd_agent_esp)
        endif()
        # I2: SAST inline diagnostics bridge links the S1 engine.
        if(TARGET rawrxd_sast)
            target_link_libraries(RawrXD-Win32IDE-Native PRIVATE rawrxd_sast)
            message(STATUS "RawrXD-Win32IDE-Native: linked rawrxd_sast (I2)")
        endif()
        # I3: secrets scan bridge links the S2 engine.
        if(TARGET rawrxd_secrets)
            target_link_libraries(RawrXD-Win32IDE-Native PRIVATE rawrxd_secrets)
            message(STATUS "RawrXD-Win32IDE-Native: linked rawrxd_secrets (I3)")
        endif()
        # S6: security dashboard links the S3 inventory engine.
        if(TARGET rawrxd_dependency_audit)
            target_link_libraries(RawrXD-Win32IDE-Native PRIVATE rawrxd_dependency_audit)
            message(STATUS "RawrXD-Win32IDE-Native: linked rawrxd_dependency_audit (S6)")
        endif()
        # I5/T3: test explorer bridge links the discovery/execution engine.
        if(TARGET rawrxd_test_explorer)
            target_link_libraries(RawrXD-Win32IDE-Native PRIVATE rawrxd_test_explorer)
            target_include_directories(RawrXD-Win32IDE-Native PRIVATE
                ${CMAKE_SOURCE_DIR}/src/test_explorer)
            message(STATUS "RawrXD-Win32IDE-Native: linked rawrxd_test_explorer (I5)")
        endif()
        # T2: coverage bridge links the report parser.
        if(TARGET rawrxd_coverage)
            target_link_libraries(RawrXD-Win32IDE-Native PRIVATE rawrxd_coverage)
            target_include_directories(RawrXD-Win32IDE-Native PRIVATE
                ${CMAKE_SOURCE_DIR}/src/testing)
            message(STATUS "RawrXD-Win32IDE-Native: linked rawrxd_coverage (T2)")
        endif()
        # Link the real Deep2Engine so Win32IDE_Deep2Bridge uses GPU inference
        if(TARGET deep2_engine_lib)
            target_link_libraries(RawrXD-Win32IDE-Native PRIVATE deep2_engine_lib rawrxd_x1111_hotpatch)
            target_compile_definitions(RawrXD-Win32IDE-Native PRIVATE HAVE_DEEP2_ENGINE=1)
        elseif(RAWRXD_REQUIRE_PRODUCT_DEPS)
            message(FATAL_ERROR "RawrXD-Win32IDE-Native requires deep2_engine_lib but it is not configured (RAWRXD_BUILD_DEEP2_ENGINE=OFF). The product must link the real Deep2 engine; set RAWRXD_REQUIRE_PRODUCT_DEPS=OFF only for a deliberate engine-less build.")
        else()
            message(STATUS "RawrXD-Win32IDE-Native: Deep2 engine target unavailable; building without Deep2 (RAWRXD_REQUIRE_PRODUCT_DEPS=OFF)")
        endif()
        if(TARGET rawrxd_agentic_backend)
            target_link_libraries(RawrXD-Win32IDE-Native PRIVATE rawrxd_agentic_backend)
            target_compile_definitions(RawrXD-Win32IDE-Native PRIVATE
                RAWRXD_HAS_AGENT_SESSION=1)
        endif()
        if(TARGET rawrxd_computer_use)
            target_link_libraries(RawrXD-Win32IDE-Native PRIVATE rawrxd_computer_use)
            target_include_directories(RawrXD-Win32IDE-Native PRIVATE
                ${CMAKE_SOURCE_DIR}/src/computer_use)
            target_compile_definitions(RawrXD-Win32IDE-Native PRIVATE
                RAWRXD_HAS_COMPUTER_USE=1)
            message(STATUS "RawrXD-Win32IDE-Native: linked rawrxd_computer_use")
        endif()
        message(STATUS "RawrXD-Win32IDE-Native: native dependency-free Win32 IDE enabled")

        # Deterministic debuggee + headless WaitForDebugEvent verify (Track G/H).
        add_executable(debuggee_fixture tools/debuggee_fixture/debuggee_fixture.c)
        set_target_properties(debuggee_fixture PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
            OUTPUT_NAME "debuggee_fixture"
        )
        if(MSVC)
            # Export RVA must equal real body: internal calls skip ILT thunks.
            target_link_options(debuggee_fixture PRIVATE
                /INCREMENTAL:NO
                /EXPORT:break_site
                /EXPORT:g_watch_value,DATA
                /EXPORT:g_hit_counter,DATA
            )
            target_compile_options(debuggee_fixture PRIVATE /Od /Zi)
        endif()

        add_executable(debug_backend_verify
            tools/debug_backend_verify/debug_backend_verify.cpp
            src/win32app/Win32NativeDebugBackend.cpp
        )
        target_include_directories(debug_backend_verify PRIVATE
            ${CMAKE_SOURCE_DIR}/src/win32app
        )
        target_link_libraries(debug_backend_verify PRIVATE dbghelp psapi)
        set_target_properties(debug_backend_verify PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
        )
        add_dependencies(debug_backend_verify debuggee_fixture)

        # ------------------------------------------------------------------
        # Product ExtensionHost worker (BATCH_22) â?" NOT Native-Ext OUTPUT_NAME,
        # NOT SmokeE2EIPC EXCLUDE_FROM_ALL companion. Link-safe: kernel32 only.
        # Side-by-side with RawrXD-Win32IDE-Native.exe as RawrXD-ExtensionHost.exe.
        # ------------------------------------------------------------------
        if(EXISTS "${CMAKE_SOURCE_DIR}/src/win32app/ExtensionHostWorker_main.cpp")
            add_executable(RawrXD-ExtensionHost WIN32
                src/win32app/ExtensionHostWorker_main.cpp
                src/win32app/ExtensionHostWorker_Parse.cpp
                src/win32app/ExtensionHostWorker_Activate.cpp
                src/win32app/ExtensionHostWorker_Activate.h
            )
            set_target_properties(RawrXD-ExtensionHost PROPERTIES
                OUTPUT_NAME "RawrXD-ExtensionHost"
                RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
                CXX_STANDARD 20
                CXX_STANDARD_REQUIRED ON
                WIN32_EXECUTABLE TRUE
            )
            target_link_libraries(RawrXD-ExtensionHost PRIVATE kernel32)
            if(MSVC)
                target_compile_options(RawrXD-ExtensionHost PRIVATE /EHsc $<$<CONFIG:Release>:/O2>)
            endif()
            add_dependencies(RawrXD-Win32IDE-Native RawrXD-ExtensionHost)
            add_custom_command(TARGET RawrXD-Win32IDE-Native POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    "$<TARGET_FILE:RawrXD-ExtensionHost>"
                    "$<TARGET_FILE_DIR:RawrXD-Win32IDE-Native>/RawrXD-ExtensionHost.exe"
                COMMENT "Deploying product RawrXD-ExtensionHost.exe beside Native"
            )
            message(STATUS "RawrXD-ExtensionHost: product worker target enabled (ExtensionHostWorker_main)")
        else()
            message(WARNING "RawrXD-ExtensionHost SKIPPED: ExtensionHostWorker_main.cpp absent")
        endif()

        # ------------------------------------------------------------------
        # tip_ext_host_001 lane â?" separate full-feature ExtensionHost target.
        # Default OFF keeps slim RawrXD-Win32IDE-Native identical to A4F lineage.
        # NEVER writes to package\RawrXD-Win32IDE-Native.exe (immutable A4F).
        # ------------------------------------------------------------------
        if(RAWRXD_NATIVE_IDE_EXT)
            set(RAWRXD_NATIVE_IDE_EXT_SOURCES
                ${RAWRXD_NATIVE_IDE_SOURCES}
                src/core/js_extension_host.cpp
                src/core/extension_polyfill_engine.cpp
                src/core/plugin_signature.cpp
                src/modules/vscode_extension_api.cpp
                src/modules/quickjs_extension_host.cpp
                src/modules/quickjs_vscode_bindings.cpp
                src/win32app/Win32IDE_ExtHostWire.cpp
            )
            set(RAWRXD_NATIVE_IDE_EXT_COMPLETE TRUE)
            foreach(_src ${RAWRXD_NATIVE_IDE_EXT_SOURCES})
                if(NOT EXISTS "${CMAKE_SOURCE_DIR}/${_src}")
                    set(RAWRXD_NATIVE_IDE_EXT_COMPLETE FALSE)
                    message(STATUS "RawrXD-Win32IDE-Native-Ext: missing source ${_src}")
                endif()
            endforeach()

            # QuickJS provider for tip_ext only (prefer quickjs_ng, else quickjs).
            set(RAWRXD_TIP_EXT_QUICKJS_DIR "")
            if(EXISTS "${CMAKE_SOURCE_DIR}/3rdparty/quickjs_ng/quickjs.c")
                set(RAWRXD_TIP_EXT_QUICKJS_DIR "${CMAKE_SOURCE_DIR}/3rdparty/quickjs_ng")
            elseif(EXISTS "${CMAKE_SOURCE_DIR}/3rdparty/quickjs/quickjs.c")
                set(RAWRXD_TIP_EXT_QUICKJS_DIR "${CMAKE_SOURCE_DIR}/3rdparty/quickjs")
            endif()

            if(RAWRXD_NATIVE_IDE_EXT_COMPLETE AND RAWRXD_TIP_EXT_QUICKJS_DIR)
                if(NOT TARGET quickjs_static_tip_ext)
                    set(_qjs_srcs
                        ${RAWRXD_TIP_EXT_QUICKJS_DIR}/quickjs.c
                        ${RAWRXD_TIP_EXT_QUICKJS_DIR}/libregexp.c
                        ${RAWRXD_TIP_EXT_QUICKJS_DIR}/libunicode.c
                        ${RAWRXD_TIP_EXT_QUICKJS_DIR}/quickjs-libc.c
                    )
                    if(EXISTS "${RAWRXD_TIP_EXT_QUICKJS_DIR}/cutils.c")
                        list(APPEND _qjs_srcs ${RAWRXD_TIP_EXT_QUICKJS_DIR}/cutils.c)
                    endif()
                    if(EXISTS "${RAWRXD_TIP_EXT_QUICKJS_DIR}/libbf.c")
                        list(APPEND _qjs_srcs ${RAWRXD_TIP_EXT_QUICKJS_DIR}/libbf.c)
                    elseif(EXISTS "${RAWRXD_TIP_EXT_QUICKJS_DIR}/dtoa.c")
                        list(APPEND _qjs_srcs ${RAWRXD_TIP_EXT_QUICKJS_DIR}/dtoa.c)
                    endif()
                    add_library(quickjs_static_tip_ext STATIC ${_qjs_srcs})
                    set_property(TARGET quickjs_static_tip_ext PROPERTY C_STANDARD 11)
                    set_property(TARGET quickjs_static_tip_ext PROPERTY C_STANDARD_REQUIRED ON)
                    target_include_directories(quickjs_static_tip_ext PUBLIC ${RAWRXD_TIP_EXT_QUICKJS_DIR})
                    if(MSVC)
                        target_compile_options(quickjs_static_tip_ext PRIVATE
                            /W0
                            /std:c11
                            /experimental:c11atomics
                            $<$<NOT:$<CONFIG:Debug>>:/O2>
                        )
                        target_compile_definitions(quickjs_static_tip_ext PRIVATE
                            _CRT_SECURE_NO_WARNINGS
                            WIN32_LEAN_AND_MEAN
                            _WINSOCKAPI_
                            CONFIG_VERSION="2024.01.13"
                        )
                    endif()
                endif()

                add_executable(RawrXD-Win32IDE-Native-Ext ${RAWRXD_NATIVE_IDE_EXT_SOURCES}
                    "${_chat_route_generated_header}"
                    $<$<BOOL:${ENABLE_VULKAN}>:src/win32app/VulkanRenderer.cpp>
                )
                target_include_directories(RawrXD-Win32IDE-Native-Ext PRIVATE
                    "${_chat_route_generated_dir}"
                    ${CMAKE_SOURCE_DIR}/src
                    ${CMAKE_SOURCE_DIR}/src/deep2
                    ${CMAKE_SOURCE_DIR}/src/win32app
                    ${CMAKE_SOURCE_DIR}/src/modules
                    ${CMAKE_SOURCE_DIR}/src/utils
                    ${CMAKE_SOURCE_DIR}/include
                    ${CMAKE_SOURCE_DIR}/src/snap
                    ${CMAKE_SOURCE_DIR}/src/deep2/perf_fix
                    ${CMAKE_SOURCE_DIR}/src/deep2/watchdog
                    ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
                    ${CMAKE_SOURCE_DIR}/tools/agent_esp/rawrxd_agent_esp
                    ${CMAKE_SOURCE_DIR}/tools/deep2_snap/deep2_snap
                    ${CMAKE_SOURCE_DIR}/tools/snap_process_guard
                    ${RAWRXD_TIP_EXT_QUICKJS_DIR}
                    ${Vulkan_INCLUDE_DIRS}
                )
                target_compile_definitions(RawrXD-Win32IDE-Native-Ext PRIVATE
                    NOMINMAX
                    _WIN32_WINNT=0x0A00
                    _CRT_SECURE_NO_WARNINGS
                    _MBCS
                    RAWR_HAS_QUICKJS=1
                    RAWR_QUICKJS_STUB=0
                    RAWRXD_NATIVE_IDE_EXT=1
                    $<$<BOOL:${ENABLE_VULKAN}>:ENABLE_VULKAN=1>
                )
                target_compile_options(RawrXD-Win32IDE-Native-Ext PRIVATE
                    /EHsc $<$<CONFIG:Release>:/O2>
                )
                target_link_libraries(RawrXD-Win32IDE-Native-Ext PRIVATE
                    comctl32 comdlg32 winhttp
                    ${RAWRXD_RICHEDIT_LIBS}
                    shell32 user32 gdi32
                    ole32 oleaut32 uuid advapi32 d3d11 dxgi d3dcompiler
                    d2d1 dwrite dxguid dwmapi dcomp
                    psapi shlwapi wintrust crypt32 bcrypt
                    dbghelp
                    quickjs_static_tip_ext
                    nlohmann_json::nlohmann_json
                )
                add_dependencies(RawrXD-Win32IDE-Native-Ext rawrxd_chat_route_menu)
                if(TARGET rawrxd_production_hardening)
                    target_link_libraries(RawrXD-Win32IDE-Native-Ext PRIVATE rawrxd_production_hardening)
                    target_include_directories(RawrXD-Win32IDE-Native-Ext PRIVATE ${CMAKE_SOURCE_DIR}/src/production)
                endif()
                if(RAWRXD_BUILD_SECURITY_LIB)
                    target_link_libraries(RawrXD-Win32IDE-Native-Ext PRIVATE rawrxd_security)
                endif()
                if(TARGET ggml)
                    target_link_libraries(RawrXD-Win32IDE-Native-Ext PRIVATE ggml)
                    target_compile_definitions(RawrXD-Win32IDE-Native-Ext PRIVATE HAVE_GGML=1)
                endif()
                if(TARGET rawrxd_agent_esp)
                    target_link_libraries(RawrXD-Win32IDE-Native-Ext PRIVATE rawrxd_agent_esp)
                endif()
                if(TARGET deep2_engine_lib)
                    target_link_libraries(RawrXD-Win32IDE-Native-Ext PRIVATE deep2_engine_lib rawrxd_x1111_hotpatch)
                    target_compile_definitions(RawrXD-Win32IDE-Native-Ext PRIVATE HAVE_DEEP2_ENGINE=1)
                elseif(RAWRXD_REQUIRE_PRODUCT_DEPS)
                    message(FATAL_ERROR "RawrXD-Win32IDE-Native-Ext requires deep2_engine_lib but it is not configured (RAWRXD_BUILD_DEEP2_ENGINE=OFF). Set RAWRXD_REQUIRE_PRODUCT_DEPS=OFF only for a deliberate engine-less build.")
                else()
                    message(STATUS "RawrXD-Win32IDE-Native-Ext: Deep2 engine target unavailable; building without Deep2 (RAWRXD_REQUIRE_PRODUCT_DEPS=OFF)")
                endif()
                if(TARGET rawrxd_computer_use)
                    target_link_libraries(RawrXD-Win32IDE-Native-Ext PRIVATE rawrxd_computer_use)
                    target_include_directories(RawrXD-Win32IDE-Native-Ext PRIVATE
                        ${CMAKE_SOURCE_DIR}/src/computer_use)
                    target_compile_definitions(RawrXD-Win32IDE-Native-Ext PRIVATE
                        RAWRXD_HAS_COMPUTER_USE=1)
                    message(STATUS "RawrXD-Win32IDE-Native-Ext: linked rawrxd_computer_use")
                endif()
                # H01 / Issue #49: AgentSession is compiled into Ext sources
                # (see RAWRXD_NATIVE_IDE_EXT_SOURCES). Do not also link
                # rawrxd_agentic_backend here â?" that duplicates AgentSession.
                target_compile_definitions(RawrXD-Win32IDE-Native-Ext PRIVATE
                    RAWRXD_HAS_AGENT_SESSION=1)
                message(STATUS "RawrXD-Win32IDE-Native-Ext: AgentSession compiled into Ext (Issue #49 H57)")
                set_target_properties(RawrXD-Win32IDE-Native-Ext PROPERTIES
                    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
                    OUTPUT_NAME "RawrXD-Win32IDE-Native-Ext"
                    WIN32_EXECUTABLE TRUE
                )
                message(STATUS "RawrXD-Win32IDE-Native-Ext: tip_ext ExtensionHost target enabled (QuickJS=${RAWRXD_TIP_EXT_QUICKJS_DIR})")
            else()
                message(WARNING "RawrXD-Win32IDE-Native-Ext SKIPPED: EXT sources complete=${RAWRXD_NATIVE_IDE_EXT_COMPLETE} QuickJS_DIR='${RAWRXD_TIP_EXT_QUICKJS_DIR}'")
            endif()
        endif()
    else()
        list(APPEND RAWRXD_QT_TARGETS RawrXD-Win32IDE-Native)
        message(STATUS "RawrXD-Win32IDE-Native EXCLUDED: Win32 IDE sources absent from this tree")
    endif()
endif()

# Terminal test executable (MSVC only, placed in bin-msvc)
if(FALSE AND MSVC AND EXISTS "${CMAKE_SOURCE_DIR}/src/win32app/test_terminal.cpp") # Disabled until headers exist
    add_executable(test_terminal
        src/win32app/test_terminal.cpp
        src/win32app/Win32TerminalManager.cpp
        src/win32app/Win32TerminalManager.h
    )
    set_target_properties(test_terminal PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-msvc"
    )
endif()

# Chat application (MSVC only, taskbar integration)
if(FALSE AND MSVC AND ENABLE_COPILOT AND EXISTS "${CMAKE_SOURCE_DIR}/src/win32app/main_chat.cpp") # Disabled until headers exist
    add_executable(RawrXD-Chat
        src/win32app/main_chat.cpp
        src/win32app/Win32ChatApp.cpp
        src/win32app/Win32ChatApp.h
        src/win32app/ContextManager.h
    )

    target_link_libraries(RawrXD-Chat PRIVATE
        comctl32
        shell32
        winhttp
    )

    target_include_directories(RawrXD-Chat PRIVATE
        ${CMAKE_SOURCE_DIR}/include
    )

    target_compile_options(RawrXD-Chat PRIVATE /EHsc)

    set_target_properties(RawrXD-Chat PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-msvc"
        WIN32_EXECUTABLE TRUE
    )
endif()

# Vulkan SDK (optional now; can be disabled if not installed)
option(BUILD_TESTS "Build unit tests (disables Vulkan requirement)" OFF)
# ENABLE_VULKAN defined earlier at line 105 - removed duplicate definition
if(ENABLE_VULKAN)
    if(NOT BUILD_TESTS)
        find_package(Vulkan REQUIRED)
    else()
        find_package(Vulkan QUIET)
    endif()
else()
    message(STATUS "Vulkan disabled via ENABLE_VULKAN=OFF; skipping find_package")
endif()


# Compiler selection: do not force MinGW globally. Let the generator/toolchain decide.
# If you need MinGW, configure the build folder with `-G "MinGW Makefiles"`.

# Include directories
include_directories(${CMAKE_SOURCE_DIR}/include)

if(FALSE) # Disabled until headers exist
# Add main executable
add_executable(RawrXD-ModelLoader
    src/main.cpp
    src/gguf_loader.cpp
    src/vulkan_compute.cpp
    src/hf_downloader.cpp
    src/gui.cpp
    src/api_server.cpp
    src/settings.cpp
    src/telemetry.cpp
    src/telemetry/ai_metrics.cpp
    src/overclock_vendor.cpp
    src/overclock_governor.cpp
    src/baseline_profile.cpp
)

# Console-based IDE (non-Qt) interactive shell
add_executable(RawrXD-CLI
    src/rawrxd_cli.cpp
    src/gguf_loader.cpp
    src/vulkan_compute.cpp
    src/hf_downloader.cpp
    src/api_server.cpp
    src/settings.cpp
    src/telemetry.cpp
    src/overclock_vendor.cpp
    src/overclock_governor.cpp
    src/baseline_profile.cpp
)

target_link_libraries(RawrXD-CLI PRIVATE wbemuuid pdh)
if(Vulkan_FOUND)
    target_link_libraries(RawrXD-CLI PRIVATE Vulkan::Vulkan)
endif()
set_target_properties(RawrXD-CLI PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")

# Link libraries
target_link_libraries(RawrXD-ModelLoader PRIVATE
    ws2_32
    winmm
    imm32
    ole32
    oleaut32
    winspool
    advapi32
    shell32
    user32
    gdi32
    wbemuuid
    pdh
)

if(Vulkan_FOUND)
    target_link_libraries(RawrXD-ModelLoader PRIVATE Vulkan::Vulkan)
endif()

# Compiler flags
if(MSVC)
    target_compile_options(RawrXD-ModelLoader PRIVATE $<$<CONFIG:Release>:/O2> /EHsc)
else()
    target_compile_options(RawrXD-ModelLoader PRIVATE -O2 -fexceptions)
endif()
target_compile_definitions(RawrXD-ModelLoader PRIVATE _CRT_SECURE_NO_WARNINGS _WINDOWS)

# Output directory
set_target_properties(RawrXD-ModelLoader PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}"
)
endif()

if(FALSE) # Disabled until headers exist
# Benchmark target
add_executable(model_loader_bench
    src/bench_main.cpp
    src/gguf_loader.cpp
    src/vulkan_compute.cpp
    src/settings.cpp
    src/telemetry.cpp
)

target_link_libraries(model_loader_bench PRIVATE wbemuuid pdh)
if(Vulkan_FOUND)
    target_link_libraries(model_loader_bench PRIVATE Vulkan::Vulkan)
endif()

# Stress test executable for overclock governor development
add_executable(rawrxd_stress
    src/oc_stress.cpp
    src/telemetry.cpp
)
target_link_libraries(rawrxd_stress PRIVATE wbemuuid pdh)
set_target_properties(rawrxd_stress PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
if(MSVC)
    target_compile_options(model_loader_bench PRIVATE $<$<CONFIG:Release>:/O2> /EHsc)
else()
    target_compile_options(model_loader_bench PRIVATE -O2 -fexceptions)
endif()
set_target_properties(model_loader_bench PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}"
)
endif()

# Unit test targets (separate small executables) - DISABLED - files don't exist
# add_executable(rawrxd_test_baseline
#     tests/test_baseline_main.cpp
#     src/baseline_profile.cpp
#     src/settings.cpp
# )
# target_link_libraries(rawrxd_test_baseline PRIVATE wbemuuid pdh)
# set_target_properties(rawrxd_test_baseline PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

# add_executable(rawrxd_test_pid
#     tests/test_pid_main.cpp
#     src/overclock_governor.cpp
#     src/overclock_vendor.cpp
#     src/settings.cpp
# )
# target_link_libraries(rawrxd_test_pid PRIVATE wbemuuid pdh)
# set_target_properties(rawrxd_test_pid PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

if(FALSE) # Disabled until headers exist
# Native Win32 IDE executable (no Qt dependencies)
add_executable(RawrXD-IDE WIN32
    src/ide_main.cpp
    src/ide_window.cpp
)

target_include_directories(RawrXD-IDE PRIVATE include)
target_link_libraries(RawrXD-IDE PRIVATE 
    comctl32 
    comdlg32 
    shell32
)

set_target_properties(RawrXD-IDE PROPERTIES 
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    WIN32_EXECUTABLE TRUE
)
endif()

if(FALSE) # Disabled until headers exist
# Simple C++ IDE with advanced features stubs
add_executable(RawrXD-SimpleIDE
    src/qtapp/main_simple.cpp
    src/qtapp/MainWindowSimple.cpp
    src/qtapp/MainWindowSimple.h
    src/editor_buffer.cpp
    src/syntax_engine.cpp
    src/overclock_vendor.cpp
    src/overclock_governor.cpp
    src/settings.cpp
    src/telemetry.cpp
    src/baseline_profile.cpp
    src/gguf_loader.cpp
    src/telemetry/ai_metrics.cpp
    src/session/ai_session.cpp
    src/backend/ollama_client.cpp
    src/backend/websocket_server.cpp
        src/backend/colibri_client.cpp
    src/backend/agentic_tools.cpp
    src/tools/file_ops.cpp
    src/tools/git_client.cpp
    src/context/indexer.cpp
    src/context/semantic_store.cpp
    src/ui/split_layout.cpp
    src/ui/chat_panel.cpp
)

target_include_directories(RawrXD-SimpleIDE PRIVATE include)
target_link_libraries(RawrXD-SimpleIDE PRIVATE 
    user32 
    gdi32 
    wbemuuid 
    pdh
    winhttp
    ws2_32
)

set_target_properties(RawrXD-SimpleIDE PROPERTIES 
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

# Enable standard exception semantics and optimization for SimpleIDE
if(MSVC)
    target_compile_options(RawrXD-SimpleIDE PRIVATE /EHsc $<$<CONFIG:Release>:/O2>)
else()
    target_compile_options(RawrXD-SimpleIDE PRIVATE -fexceptions -O2)
endif()
target_compile_definitions(RawrXD-SimpleIDE PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()

# Chromatic Wave Demo - Chameleon/Neon effects with D3D11 (Windows-only)
# Target: 540Hz @ 3840x2160 (4K UHD)
if(WIN32)
add_executable(RawrXD-Chromatic WIN32
    src/chromatic_main.cpp
    src/ui/chromatic_window.cpp
)

target_include_directories(RawrXD-Chromatic PRIVATE 
    ${CMAKE_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/include
)
target_link_libraries(RawrXD-Chromatic PRIVATE 
    user32 
    gdi32 
    d3d11
    dxgi
    d3dcompiler
)

set_target_properties(RawrXD-Chromatic PROPERTIES 
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    WIN32_EXECUTABLE TRUE
)

if(MSVC)
    target_compile_options(RawrXD-Chromatic PRIVATE /EHsc $<$<CONFIG:Release>:/O2>)
else()
    target_compile_options(RawrXD-Chromatic PRIVATE -fexceptions -O2)
endif()
target_compile_definitions(RawrXD-Chromatic PRIVATE _CRT_SECURE_NO_WARNINGS NOMINMAX)
endif() # WIN32 - RawrXD-Chromatic

# Agentic IDE - Advanced AI-powered IDE with terminal integration (Qt-based GUI app)
# Enabled with Qt6 6.7.2+ support

message(STATUS "RawrXD-ModelLoader configured successfully with Clang C++20")

# Stub test to verify WinMain can be reached at all (Windows-only source)
if(WIN32)
    add_executable(stub_test WIN32 src/stub_main.cpp)
    # std::ofstream can throw; without /EHsc MSVC warns C4530 under /W4 /WX.
    if(MSVC)
        target_compile_options(stub_test PRIVATE /EHsc)
    else()
        target_compile_options(stub_test PRIVATE -fexceptions)
    endif()
endif()

# Qt-dependent target: test_ide_main (requires Qt6)
# Qt-dependent target: test_qmainwindow (requires Qt6)
# Qt-dependent target: test_header (requires Qt6)
if(FALSE) # Disabled until headers exist
# IDE Test Runner - Comprehensive function testing
add_executable(RawrXD-TestRunner
    src/win32app/test_runner.cpp
    src/win32app/Win32IDE.cpp
    src/win32app/Win32IDE_Commands.cpp
    src/win32app/Win32IDE_Debugger.cpp
    src/win32app/Win32IDE_FileOps.cpp
    src/win32app/Win32IDE_PowerShell.cpp
    src/win32app/Win32IDE_PowerShellPanel.cpp
        # BATCH17_LNK2005_ISOLATION: src/win32app/Win32IDE_Sidebar.cpp
    src/win32app/Win32IDE_VSCodeUI.cpp
    src/win32app/Win32IDE_AgenticBridge.cpp
    src/win32app/Win32IDE_AgentCommands.cpp
    src/win32app/Win32TerminalManager.cpp
    src/win32app/TransparentRenderer.cpp
    src/win32app/VulkanRenderer.cpp
    src/gguf_loader.cpp
    src/streaming_gguf_loader.cpp
)

target_include_directories(RawrXD-TestRunner PRIVATE
    ${CMAKE_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/src/win32app
)

target_link_libraries(RawrXD-TestRunner PRIVATE
    user32 gdi32 comctl32 comdlg32 shell32 shlwapi
    d3d11 dxgi d3dcompiler
    d2d1 dwrite dcomp dwmapi
    winhttp
)

set_target_properties(RawrXD-TestRunner PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    WIN32_EXECUTABLE TRUE
)

target_compile_options(RawrXD-TestRunner PRIVATE -O2)
target_compile_definitions(RawrXD-TestRunner PRIVATE _CRT_SECURE_NO_WARNINGS NOMINMAX)
endif()

# Q8_0 AVX2 end-to-end bench
if(RAWRXD_BUILD_BENCHMARKS AND EXISTS "${CMAKE_SOURCE_DIR}/tests/bench_q8_0_end2end.cpp")
    add_executable(bench_q8_0_end2end
        tests/bench_q8_0_end2end.cpp
        kernels/q8_0_avx2.cc
        kernels/matmul_kernel_avx2.cc
    )
    target_include_directories(bench_q8_0_end2end PRIVATE ${CMAKE_SOURCE_DIR})
    target_compile_options(bench_q8_0_end2end PRIVATE /arch:AVX2 $<$<CONFIG:Release>:/O2>)
    target_compile_definitions(bench_q8_0_end2end PRIVATE __AVX2__=1)
    set_target_properties(bench_q8_0_end2end PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
    )
endif()

# Flash-Attention AVX2 bench
if(RAWRXD_BUILD_BENCHMARKS AND EXISTS "${CMAKE_SOURCE_DIR}/tests/bench_flash_attn.cpp")
    add_executable(bench_flash_attn
        tests/bench_flash_attn.cpp
        kernels/flash_attn_avx2.cc
        kernels/matmul_kernel_avx2.cc
    )
    target_include_directories(bench_flash_attn PRIVATE ${CMAKE_SOURCE_DIR})
    target_compile_options(bench_flash_attn PRIVATE /arch:AVX2 $<$<CONFIG:Release>:/O2>)
    target_compile_definitions(bench_flash_attn PRIVATE __AVX2__=1)
    set_target_properties(bench_flash_attn PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
    )
endif()
# Flash-Attention All-Quant bench
if(RAWRXD_BUILD_BENCHMARKS AND EXISTS "${CMAKE_SOURCE_DIR}/tests/bench_flash_all_quant.cpp")
    add_executable(bench_flash_all_quant
        tests/bench_flash_all_quant.cpp
        kernels/flash_attn_avx2.cc
        kernels/matmul_kernel_avx2.cc
    )
    target_include_directories(bench_flash_all_quant PRIVATE ${CMAKE_SOURCE_DIR})
    target_compile_options(bench_flash_all_quant PRIVATE /arch:AVX2 $<$<CONFIG:Release>:/O2>)
    target_compile_definitions(bench_flash_all_quant PRIVATE __AVX2__=1)
    set_target_properties(bench_flash_all_quant PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
    )
endif()

# Flash-Attention ASM Puppeteer (Phase 4 Final Form)
if(RAWRXD_BUILD_BENCHMARKS AND EXISTS "${CMAKE_SOURCE_DIR}/tests/bench_flash_asm_puppeteer.cpp")
    if(MSVC)
        # Assemble NASM file via custom command to avoid MSBuild flags leakage
        set(FLASH_ASM_SRC ${CMAKE_SOURCE_DIR}/kernels/flash_attn_asm_avx2.asm)
        set(FLASH_ASM_OBJ ${CMAKE_CURRENT_BINARY_DIR}/flash_attn_asm_avx2.obj)
        add_custom_command(
            OUTPUT ${FLASH_ASM_OBJ}
            COMMAND nasm -f win64 -o ${FLASH_ASM_OBJ} ${FLASH_ASM_SRC}
            DEPENDS ${FLASH_ASM_SRC}
            COMMENT "Assembling flash_attn_asm_avx2.asm with nasm"
        )
        add_custom_target(flash_attn_asm_obj DEPENDS ${FLASH_ASM_OBJ})
        
        add_executable(bench_flash_asm_puppeteer
            tests/bench_flash_asm_puppeteer.cpp
            kernels/flash_attn_avx2.cc
            kernels/matmul_kernel_avx2.cc
        )
        add_dependencies(bench_flash_asm_puppeteer flash_attn_asm_obj)
        target_sources(bench_flash_asm_puppeteer PRIVATE ${FLASH_ASM_OBJ})
        target_include_directories(bench_flash_asm_puppeteer PRIVATE ${CMAKE_SOURCE_DIR})
        target_compile_options(bench_flash_asm_puppeteer PRIVATE /arch:AVX2 $<$<CONFIG:Release>:/O2>)
        target_compile_definitions(bench_flash_asm_puppeteer PRIVATE __AVX2__=1)
        set_target_properties(bench_flash_asm_puppeteer PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
        )
    endif()
endif()

# MASM God-Mode deflate benchmark
if(MSVC)
    enable_language(ASM_MASM)
    
    if(EXISTS "${CMAKE_SOURCE_DIR}/tests/bench_deflate_masm.cpp")
        # Disabled: deflate_godmode_masm.asm has broken syntax - bench only, not required for IDE
        # add_executable(bench_deflate_godmode tests/bench_deflate_masm.cpp kernels/deflate_godmode_masm.asm)
        # target_compile_definitions(bench_deflate_godmode PRIVATE NO_ZLIB_REF=1 DEFLATE_GODMODE=1)
        # set_target_properties(bench_deflate_godmode PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    endif()

    # Brutal MASM benchmark
    if(RAWRXD_BUILD_BENCHMARKS AND EXISTS "${CMAKE_SOURCE_DIR}/tests/bench_deflate_brutal.cpp")
        # Assemble the MASM source with ml64 directly. Listing the .asm in
        # add_executable made the VS generator emit it as <None> (and feed C++ flags
        # to ml64), leaving deflate_brutal_masm unresolved at link time.
        set(_brutal_obj ${CMAKE_CURRENT_BINARY_DIR}/deflate_brutal_masm.obj)
        add_custom_command(
            OUTPUT ${_brutal_obj}
            COMMAND ${CMAKE_ASM_MASM_COMPILER} /nologo /c /Fo${_brutal_obj} ${CMAKE_SOURCE_DIR}/kernels/deflate_brutal_masm.asm
            DEPENDS ${CMAKE_SOURCE_DIR}/kernels/deflate_brutal_masm.asm
            COMMENT "Assembling deflate_brutal_masm.asm with ml64"
        )
        add_executable(bench_deflate_brutal tests/bench_deflate_brutal.cpp ${_brutal_obj})
        set_target_properties(bench_deflate_brutal PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    endif()

endif()

# ARM-NEON benchmark (cross-compile or native ARM64)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|ARM64")
    enable_language(ASM)
    # Existing generic NEON bench (if present)
    if(EXISTS "${CMAKE_SOURCE_DIR}/tests/bench_deflate_neon.cpp" AND EXISTS "${CMAKE_SOURCE_DIR}/kernels/deflate_neon.S")
        add_executable(bench_deflate_neon tests/bench_deflate_neon.cpp kernels/deflate_neon.S)
        set_target_properties(bench_deflate_neon PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    endif()

    # Brutal stored-block ARM64 bench
    if(EXISTS "${CMAKE_SOURCE_DIR}/tests/bench_deflate_brutal_arm64.cpp" AND EXISTS "${CMAKE_SOURCE_DIR}/kernels/deflate_brutal_neon.S")
        add_executable(bench_deflate_brutal_arm64
            tests/bench_deflate_brutal_arm64.cpp
            kernels/deflate_brutal_neon.S
        )
        set_target_properties(bench_deflate_brutal_arm64 PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    endif()
endif()

# Add benchmark for 50MB payload
if(RAWRXD_BUILD_BENCHMARKS AND EXISTS "${CMAKE_SOURCE_DIR}/tests/bench_deflate_50mb.cpp" AND Qt6_FOUND)
    add_executable(bench_deflate_50mb tests/bench_deflate_50mb.cpp)
    target_link_libraries(bench_deflate_50mb PRIVATE brutal_compression_lib)
    set_target_properties(bench_deflate_50mb PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
else()
    list(APPEND RAWRXD_QT_TARGETS bench_deflate_50mb)
    message(STATUS "Qt target excluded (Qt6 unavailable): bench_deflate_50mb")
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/quant_engine_smoke.cpp" AND Qt6_FOUND)
    add_executable(quant_engine_test
        tests/quant_engine_smoke.cpp
    )
    target_link_libraries(quant_engine_test PRIVATE Qt6::Core quant_utils)
    set_target_properties(quant_engine_test PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
else()
    list(APPEND RAWRXD_QT_TARGETS quant_engine_test)
    message(STATUS "Qt target excluded (Qt6 unavailable): quant_engine_test")
endif()

# Simple scalar quantization smoke test (Q5/Q6 bit-packers)
add_executable(quant_scalar_smoke tests/quant_scalar_smoke.cpp)
set_target_properties(quant_scalar_smoke PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
    AUTOMOC OFF
)
# The smoke test uses try/catch around the quant kernels; without /EHsc MSVC
# warns C4530 (and /W4 /WX turns it into an error).
if(MSVC)
    target_compile_options(quant_scalar_smoke PRIVATE /EHsc)
else()
    target_compile_options(quant_scalar_smoke PRIVATE -fexceptions)
endif()

# Qt-dependent target: quant_correctness_tests (requires Qt6)
# Qt-dependent target: test_agent_coordinator (requires Qt6)
# Qt-dependent target: test_agent_coordinator_integration (requires Qt6)
# KV Cache Infrastructure Test
if(ENABLE_VULKAN)
add_executable(test_kv_cache 
    src/test_kv_cache.cpp
    src/vulkan_compute.cpp
)
target_link_libraries(test_kv_cache PRIVATE Vulkan::Vulkan)
target_include_directories(test_kv_cache PRIVATE
    ${CMAKE_SOURCE_DIR}
    ${CMAKE_SOURCE_DIR}/include
    ${Vulkan_INCLUDE_DIRS}
)
set_target_properties(test_kv_cache PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
)
endif()

# Qt-dependent target: test_gguf_loader (requires Qt6)
# Qt-dependent target: test_gguf_loader_simple (requires Qt6)
#endif()

# ========================================
# MASM Compiler Suite
# ========================================
# Custom command to assemble MASM files for the compiler suite
if(MSVC)
    enable_language(ASM_MASM)

    # ============================================================
    # MASM Self-Compiling Compiler Suite Integration
    # ============================================================
    # cmake/MASMCompiler.cmake is not present in this tree (the suite's
    # sources are absent). Report explicitly instead of failing configure;
    # ASM_MASM itself remains enabled above for the assembler targets.
    if(EXISTS "${CMAKE_SOURCE_DIR}/cmake/MASMCompiler.cmake")
        include(cmake/MASMCompiler.cmake)
    else()
        message(STATUS "MASM Compiler Suite skipped: cmake/MASMCompiler.cmake not present in this tree")
    endif()
endif()

# ========================================
# TEST SUITE INTEGRATION
# ========================================
if(RAWRXD_BUILD_TESTS)
    message(STATUS "========================================")
    message(STATUS "Building Test Suite")
    message(STATUS "========================================")

    # ------------------------------------------------------------------
    # Qt-FREE agentic resilience tests.
    # These cover the three dependency-free subsystems that give RawrXD its
    # differentiation over competing IDEs:
    #   * adaptive retries  (circuit breaker, exponential backoff + jitter)
    #   * conflict handling (3-way merge, semantic detection, auto-resolution)
    #   * delegated agents  (lifecycle, resource quotas, cross-agent messaging)
    # They MUST build and pass without Qt6, so they stay outside the Qt guard.
    # The target is configured only when every source is present in the tree;
    # when they are absent the exclusion is REPORTED - never silently claimed
    # as built or tested.
    # ------------------------------------------------------------------
    set(AGENTIC_RESILIENCE_SOURCES
        tests/agentic_resilience/agentic_resilience_test.cpp
        src/agent/adaptive_retry.cpp
        src/agent/delegated_agents.cpp
        src/agentic/conflict_resolution.cpp
    )
    set(_AGENTIC_RESILIENCE_COMPLETE TRUE)
    foreach(_src ${AGENTIC_RESILIENCE_SOURCES})
        if(NOT EXISTS "${CMAKE_SOURCE_DIR}/${_src}")
            set(_AGENTIC_RESILIENCE_COMPLETE FALSE)
        endif()
    endforeach()

    if(_AGENTIC_RESILIENCE_COMPLETE)
        add_executable(agentic-resilience-tests
            tests/agentic_resilience/agentic_resilience_test.cpp
            src/agent/adaptive_retry.cpp
            src/agent/delegated_agents.cpp
            src/agentic/conflict_resolution.cpp
        )
        target_include_directories(agentic-resilience-tests PRIVATE
            ${CMAKE_SOURCE_DIR}/src
            ${CMAKE_SOURCE_DIR}/src/agent
            ${CMAKE_SOURCE_DIR}/src/agentic
        )
        if(MSVC)
            target_compile_options(agentic-resilience-tests PRIVATE /std:c++20 /EHsc /W4)
        else()
            target_compile_options(agentic-resilience-tests PRIVATE -std=c++20 -Wall -Wextra)
            find_package(Threads REQUIRED)
            target_link_libraries(agentic-resilience-tests PRIVATE Threads::Threads)
        endif()
        add_test(NAME agentic-resilience COMMAND agentic-resilience-tests)
    else()
        list(APPEND RAWRXD_QT_TARGETS agentic-resilience-tests)
        message(STATUS "agentic-resilience-tests EXCLUDED: sources absent from this tree "
            "(tests/agentic_resilience/agentic_resilience_test.cpp, src/agent/adaptive_retry.cpp, "
            "src/agent/delegated_agents.cpp, src/agentic/conflict_resolution.cpp)")
    endif()


    # ------------------------------------------------------------------
    # Component tests (Qt-coupled components): voice_processor, terminal
    # sandbox, semantic diff, model registry, zero retention, AI merge
    # resolver. The components themselves live in src/orchestration,
    # src/terminal, src/git and src/ and are Qt6-based, so these targets
    # are configured only when Qt6 is present. Each is additionally
    # guarded on its sources being present; missing pieces are REPORTED,
    # never silently skipped. Build with Qt6 + gtest available (the CI
    # component jobs provision both).
    # ------------------------------------------------------------------
    # GoogleTest: provisioned by the CI component jobs into 3rdparty/googletest
    # (renamed from the downloaded archive). Without it the component targets
    # are excluded and reported rather than failing configure.
    set(RAWRXD_GTEST_AVAILABLE OFF)
    if(EXISTS "${CMAKE_SOURCE_DIR}/3rdparty/googletest/CMakeLists.txt")
        set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
        set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
        set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
        add_subdirectory(3rdparty/googletest EXCLUDE_FROM_ALL)
        set(RAWRXD_GTEST_AVAILABLE ON)
    else()
        message(STATUS "Component tests: 3rdparty/googletest not present - "
            "GoogleTest-based component tests will be excluded")
    endif()





endif()

# ============================================================================
# RawrXD Agentic Backend Library (Deep2 + Ollama unified inference)
# ============================================================================
# Dependency-free C++20 static library providing:
#   - InferenceBackend abstraction (Deep2 primary, Ollama backup)
#   - BackendRouter with auto/deep2/ollama/manual selection + failover
#   - ToolCallBridge (shared tool registry for both backends)
#   - PersistentTaskBacklog (durable task state)
#   - SelfRepairLoop (autonomous compile/test/diagnose/repair/rollback)
# No Qt dependency. Uses WinHTTP on Windows for HTTP transport.
#
add_library(rawrxd_agentic_backend STATIC
    src/agentic/BackendModifiers.cpp
    src/agentic/OllamaBackend.cpp
    src/agentic/Deep2Backend.cpp
    src/agentic/BackendRouter.cpp
    src/agentic/PersistentTaskBacklog.cpp
    src/agentic/SelfRepairLoop.cpp
    src/agentic/AgentMode.cpp
    src/agentic/AgentSession.cpp
    src/agentic/WorkspaceToolHost.cpp
    src/agentic/StructuredAction.cpp
    src/agentic/RawrSwarmEvents.cpp
    src/agentic/RawrLiveTools.cpp
    src/backend/ollama_client.cpp
    src/deep2/Deep2InferenceService.cpp
    src/agentic/tool_call_parser.cpp
)
target_include_directories(rawrxd_agentic_backend PUBLIC
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
)
target_link_libraries(rawrxd_agentic_backend PUBLIC
    nlohmann_json::nlohmann_json
)
if(MSVC)
    target_compile_options(rawrxd_agentic_backend PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    target_compile_definitions(rawrxd_agentic_backend PRIVATE NOMINMAX _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
    target_link_libraries(rawrxd_agentic_backend PUBLIC winhttp)
else()
    target_compile_options(rawrxd_agentic_backend PRIVATE -std=c++20 -fexceptions $<$<CONFIG:Release>:-O2>)
    find_package(Threads REQUIRED)
    target_link_libraries(rawrxd_agentic_backend PUBLIC Threads::Threads)
endif()
    message(STATUS "rawrxd_agentic_backend: Deep2 + Ollama unified backend library enabled")
    if(TARGET hexmag_acceptance)
        # AgentOrchestrator.cpp is compiled into hexmag_acceptance and calls
        # BackendRouter. Link the production agentic library instead of leaving
        # those router symbols unresolved.
        target_link_libraries(hexmag_acceptance PRIVATE rawrxd_agentic_backend)
    endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/agentic/backend_modifiers_smoke.cpp")
    add_executable(backend_modifiers_smoke
        tests/agentic/backend_modifiers_smoke.cpp
        src/agentic/BackendModifiers.cpp)
    target_include_directories(backend_modifiers_smoke PRIVATE
        "${CMAKE_SOURCE_DIR}/src" "${CMAKE_SOURCE_DIR}/include")
    if(MSVC)
        target_compile_options(backend_modifiers_smoke PRIVATE /EHsc /std:c++20)
    else()
        target_compile_options(backend_modifiers_smoke PRIVATE -std=c++20)
    endif()
    add_test(NAME backend_modifiers_smoke COMMAND backend_modifiers_smoke)
endif()

# H01 / Issue #49: Native(-Ext) is created BEFORE this library. Link here after
# add_library(rawrxd_agentic_backend) so TARGET exists (early if(TARGET) is always false).
if(TARGET RawrXD-Win32IDE-Native)
    target_link_libraries(RawrXD-Win32IDE-Native PRIVATE rawrxd_agentic_backend)
    target_compile_definitions(RawrXD-Win32IDE-Native PRIVATE RAWRXD_HAS_AGENT_SESSION=1)
    message(STATUS "RawrXD-Win32IDE-Native: POST-link rawrxd_agentic_backend")
endif()
if(TARGET RawrXD-Win32IDE-Native-Ext)
    target_link_libraries(RawrXD-Win32IDE-Native-Ext PRIVATE rawrxd_agentic_backend)
    target_compile_definitions(RawrXD-Win32IDE-Native-Ext PRIVATE RAWRXD_HAS_AGENT_SESSION=1)
    message(STATUS "RawrXD-Win32IDE-Native-Ext: POST-link rawrxd_agentic_backend (AgentSession H01)")
endif()

# WorkspaceToolHost path-containment regression. This links the production
# host implementation so sibling-prefix escapes cannot regress silently.
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/agentic/workspace_path_policy_smoke.cpp")
    add_executable(workspace_path_policy_smoke
        tests/agentic/workspace_path_policy_smoke.cpp)
    target_link_libraries(workspace_path_policy_smoke PRIVATE rawrxd_agentic_backend)
    target_include_directories(workspace_path_policy_smoke PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(workspace_path_policy_smoke PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(workspace_path_policy_smoke PRIVATE /EHsc /W4)
        target_compile_definitions(workspace_path_policy_smoke PRIVATE
            NOMINMAX _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
    else()
        target_compile_options(workspace_path_policy_smoke PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    set_target_properties(workspace_path_policy_smoke PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
    enable_testing()
    add_test(NAME workspace_path_policy_smoke COMMAND workspace_path_policy_smoke)
endif()

# Sprint 8: production acceptance propagation (build/test path). Links the real
# rawrxd_agentic_backend so a rejected acceptance cannot become a successful
# BuildEvidence/TestEvidence record or a successful plan.
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/agentic/agent_acceptance_propagation_smoke.cpp")
    add_executable(agent_acceptance_propagation_smoke
        tests/agentic/agent_acceptance_propagation_smoke.cpp)
    target_link_libraries(agent_acceptance_propagation_smoke PRIVATE rawrxd_agentic_backend)
    target_include_directories(agent_acceptance_propagation_smoke PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(agent_acceptance_propagation_smoke PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(agent_acceptance_propagation_smoke PRIVATE /EHsc /W4)
        target_compile_definitions(agent_acceptance_propagation_smoke PRIVATE
            NOMINMAX _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
    else()
        target_compile_options(agent_acceptance_propagation_smoke PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    set_target_properties(agent_acceptance_propagation_smoke PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
    enable_testing()
    add_test(NAME agent_acceptance_propagation_smoke COMMAND agent_acceptance_propagation_smoke)
endif()

# DA006: Native dual-agent orchestration acceptance host.
# Links the genuine rawrxd_agentic_backend static library and exercises
# BackendRouter + AgentOrchestrator against live Ollama endpoints
# (R9700 port 8000 / RX 7800 XT port 11434). Certifies concurrent
# inference safety: cancellation, queue saturation, endpoint failure,
# revision identity, safe shutdown, and shared-wall-clock throughput.
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/agentic/rawrxd_dual_agent_acceptance.cpp")
    add_executable(rawrxd_dual_agent_acceptance
        tests/agentic/rawrxd_dual_agent_acceptance.cpp
        src/agentic/AgentOrchestrator.cpp)
    target_link_libraries(rawrxd_dual_agent_acceptance PRIVATE rawrxd_agentic_backend)
    if(TARGET deep2_engine_lib)
        target_link_libraries(rawrxd_dual_agent_acceptance PRIVATE deep2_engine_lib)
    endif()
    target_include_directories(rawrxd_dual_agent_acceptance PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(rawrxd_dual_agent_acceptance PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(rawrxd_dual_agent_acceptance PRIVATE /EHsc /W4)
        target_compile_definitions(rawrxd_dual_agent_acceptance PRIVATE
            NOMINMAX _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
    else()
        target_compile_options(rawrxd_dual_agent_acceptance PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    set_target_properties(rawrxd_dual_agent_acceptance PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
    enable_testing()
    add_test(NAME rawrxd_dual_agent_acceptance COMMAND rawrxd_dual_agent_acceptance)
    set_tests_properties(rawrxd_dual_agent_acceptance PROPERTIES SKIP_RETURN_CODE 77 LABELS external_service)
endif()

# FG178: bounded repair of an injected bug through AgentOrchestrator::repair().
# The controller case uses a scripted model; the live case needs a real one.
if(MSVC AND CMAKE_SIZEOF_VOID_P EQUAL 8 AND EXISTS "${CMAKE_SOURCE_DIR}/tests/agentic/test_agentic_bugfix.cpp")
    get_filename_component(_fg178_vc "${CMAKE_CXX_COMPILER}/../../../../../../.." ABSOLUTE)
    set(_fg178_vcvars "${_fg178_vc}/Auxiliary/Build/vcvars64.bat")
    set(RAWRXD_FG178_ENDPOINT "http://127.0.0.1:11434" CACHE STRING "Ollama endpoint for the FG178 repair test")
    set(RAWRXD_FG178_MODEL "qwen3:8b" CACHE STRING "Ollama model for the FG178 repair test")
    add_executable(test_agentic_bugfix
        tests/agentic/test_agentic_bugfix.cpp
        src/agentic/AgentOrchestrator.cpp)
    target_link_libraries(test_agentic_bugfix PRIVATE rawrxd_agentic_backend)
    if(TARGET deep2_engine_lib)
        target_link_libraries(test_agentic_bugfix PRIVATE deep2_engine_lib)
    endif()
    target_include_directories(test_agentic_bugfix PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(test_agentic_bugfix PRIVATE cxx_std_20)
    target_compile_options(test_agentic_bugfix PRIVATE /EHsc /W4)
    target_compile_definitions(test_agentic_bugfix PRIVATE
        NOMINMAX _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
    set_target_properties(test_agentic_bugfix PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
    enable_testing()
    add_test(NAME agentic_bugfix_controller COMMAND test_agentic_bugfix
        controller ${_fg178_vcvars} ${CMAKE_CXX_COMPILER} ${CMAKE_BINARY_DIR}/fg178)
    set_tests_properties(agentic_bugfix_controller PROPERTIES TIMEOUT 600)
    add_test(NAME agentic_bugfix_live COMMAND test_agentic_bugfix
        live ${_fg178_vcvars} ${CMAKE_CXX_COMPILER} ${CMAKE_BINARY_DIR}/fg178
        ${RAWRXD_FG178_ENDPOINT} ${RAWRXD_FG178_MODEL})
    set_tests_properties(agentic_bugfix_live PROPERTIES
        SKIP_RETURN_CODE 77 LABELS external_service TIMEOUT 1200
        ENVIRONMENT "RAWRXD_OLLAMA_KEEP_ALIVE=2m")
endif()

# FG111 planning, FG116 escalation and the repair host used by the IDE.
if(MSVC AND CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(RAWRXD_FG178_ENDPOINT "http://127.0.0.1:11434" CACHE STRING "Ollama endpoint for the FG178 repair test")
    set(RAWRXD_FG178_MODEL "qwen3:8b" CACHE STRING "Ollama model for the FG178 repair test")
    enable_testing()
    function(_agent_exe name)
        add_executable(${name} ${ARGN})
        target_link_libraries(${name} PRIVATE rawrxd_agentic_backend)
        if(TARGET deep2_engine_lib)
            target_link_libraries(${name} PRIVATE deep2_engine_lib)
        endif()
        target_include_directories(${name} PRIVATE ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/deep2 ${CMAKE_SOURCE_DIR}/include)
        target_compile_features(${name} PRIVATE cxx_std_20)
        target_compile_options(${name} PRIVATE /EHsc /W4)
        target_compile_definitions(${name} PRIVATE NOMINMAX _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
        set_target_properties(${name} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
        set_property(GLOBAL APPEND PROPERTY RAWRXD_AGENT_EXES ${name})
    endfunction()
    foreach(_frag fg111_planner fg116_repair_loop agent_repair_host)
        include("${CMAKE_SOURCE_DIR}/cmake/${_frag}.cmake" OPTIONAL)
    endforeach()
    get_property(_agent_exes GLOBAL PROPERTY RAWRXD_AGENT_EXES)
    add_custom_target(agent_gate_tests DEPENDS ${_agent_exes})
    if(TARGET test_agentic_bugfix)
        add_dependencies(agent_gate_tests test_agentic_bugfix)
    endif()
endif()

# Deep2 device-loss quarantine state machine â?" CPU-only failure-injection
# (no physical Vulkan device). Certifies GpuLost::Seq Mark/RunReset/fail_closed.
if(WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2/deep2_lostseq_failure_injection.cpp"
   AND EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/lavapath/GpuDeviceLostReset.cpp")
    add_executable(deep2_lostseq_failure_injection
        tests/deep2/deep2_lostseq_failure_injection.cpp
        src/deep2/lavapath/GpuDeviceLostReset.cpp)
    target_include_directories(deep2_lostseq_failure_injection PRIVATE
        ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(deep2_lostseq_failure_injection PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(deep2_lostseq_failure_injection PRIVATE /EHsc /W4)
    else()
        target_compile_options(deep2_lostseq_failure_injection PRIVATE -Wall -Wextra)
    endif()
    set_target_properties(deep2_lostseq_failure_injection PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
    enable_testing()
    add_test(NAME deep2_lostseq_failure_injection COMMAND deep2_lostseq_failure_injection)
endif()

# Offline native REAP saliency from paired real observer captures.
add_executable(reap_activation_score tools/reap_activation_score.cpp)
target_compile_features(reap_activation_score PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(reap_activation_score PRIVATE /EHsc /W4)
else()
    target_compile_options(reap_activation_score PRIVATE -Wall -Wextra)
endif()

# Native executable-level scorer regression, no scripting-language runtime.
add_executable(reap_activation_score_fixture tests/reap_activation_score_fixture.cpp)
target_compile_features(reap_activation_score_fixture PRIVATE cxx_std_17)
enable_testing()
add_test(NAME reap_activation_score_regression
    COMMAND "${CMAKE_COMMAND}"
        "-DSCORER=$<TARGET_FILE:reap_activation_score>"
        "-DFIXTURE=$<TARGET_FILE:reap_activation_score_fixture>"
        "-DWORK=${CMAKE_CURRENT_BINARY_DIR}/reap_activation_score_fixtures"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/reap_activation_score_regression.cmake")

# Native receipt-validated candidate selection.
add_executable(reap_selection_plan tools/reap_selection_plan.cpp)
target_compile_features(reap_selection_plan PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(reap_selection_plan PRIVATE /EHsc /W4)
else()
    target_compile_options(reap_selection_plan PRIVATE -Wall -Wextra)
endif()
enable_testing()
add_test(NAME reap_selection_plan_regression
    COMMAND "${CMAKE_COMMAND}"
        "-DPLANNER=$<TARGET_FILE:reap_selection_plan>"
        "-DWORK=${CMAKE_CURRENT_BINARY_DIR}/reap_selection_plan_fixtures"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/reap_selection_plan_regression.cmake")

add_test(NAME reap_selection_pipeline_regression
    COMMAND "${CMAKE_COMMAND}"
        "-DPLANNER=$<TARGET_FILE:reap_selection_plan>"
        "-DSCORER=$<TARGET_FILE:reap_activation_score>"
        "-DFIXTURE=$<TARGET_FILE:reap_activation_score_fixture>"
        "-DWORK=${CMAKE_CURRENT_BINARY_DIR}/reap_selection_pipeline_fixtures"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/reap_selection_pipeline_regression.cmake")

add_test(NAME reap_budget_selection_regression
    COMMAND "${CMAKE_COMMAND}"
        "-DPLANNER=$<TARGET_FILE:reap_selection_plan>"
        "-DWORK=${CMAKE_CURRENT_BINARY_DIR}/reap_budget_selection_fixtures"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/reap_budget_selection_regression.cmake")

# Native whole-block GGUF tensor geometry and packed-scalar regression.
add_executable(reap_tensor_bounds_test tests/reap_tensor_bounds_test.cpp)
target_include_directories(reap_tensor_bounds_test PRIVATE "${CMAKE_SOURCE_DIR}/src")
target_compile_features(reap_tensor_bounds_test PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(reap_tensor_bounds_test PRIVATE /EHsc /W4)
else()
    target_compile_options(reap_tensor_bounds_test PRIVATE -Wall -Wextra)
endif()
enable_testing()
add_test(NAME reap_tensor_bounds_test COMMAND reap_tensor_bounds_test)
add_test(NAME quant_scalar_smoke COMMAND quant_scalar_smoke)

# FG064 - Compact Associative Postings + Verification Harness
add_executable(CompactPostingTest
    src/reap/CompactPosting.cpp
    tests/CompactPostingTest.cpp)
target_include_directories(CompactPostingTest PRIVATE
    "${CMAKE_SOURCE_DIR}/src"
    "${CMAKE_SOURCE_DIR}/src/reap")
target_compile_features(CompactPostingTest PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(CompactPostingTest PRIVATE /EHsc /W4)
else()
    target_compile_options(CompactPostingTest PRIVATE -Wall -Wextra)
endif()
add_test(NAME CompactPostingTest COMMAND CompactPostingTest)

# FG065 - RidxPostingStore: Persistent Disk-Backed Associative Index over fabric_physical
add_library(rawrxd_ridx STATIC
    src/reap/RidxPostingStore.cpp)
target_include_directories(rawrxd_ridx PUBLIC src/reap)
target_compile_features(rawrxd_ridx PUBLIC cxx_std_17)
target_link_libraries(rawrxd_ridx PUBLIC rawrxd_fabric)
if(MSVC)
    target_compile_options(rawrxd_ridx PUBLIC /EHsc /W4)
else()
    target_compile_options(rawrxd_ridx PUBLIC -Wall -Wextra)
endif()

add_executable(RidxPostingStoreTest
    tests/RidxPostingStoreTest.cpp)
target_link_libraries(RidxPostingStoreTest PRIVATE rawrxd_ridx rawrxd_fabric)
target_compile_features(RidxPostingStoreTest PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(RidxPostingStoreTest PRIVATE /EHsc /W4)
else()
    target_compile_options(RidxPostingStoreTest PRIVATE -Wall -Wextra)
endif()
add_test(NAME RidxPostingStoreTest COMMAND RidxPostingStoreTest)

# FG069 - RwalJournal: Write-Ahead Logging Sector Journal over fabric_physical
add_library(rawrxd_rwal STATIC
    src/reap/RwalJournal.cpp)
target_include_directories(rawrxd_rwal PUBLIC src/reap)
target_compile_features(rawrxd_rwal PUBLIC cxx_std_17)
target_link_libraries(rawrxd_rwal PUBLIC rawrxd_fabric)
if(MSVC)
    target_compile_options(rawrxd_rwal PUBLIC /EHsc /W4)
else()
    target_compile_options(rawrxd_rwal PUBLIC -Wall -Wextra)
endif()

add_executable(RwalJournalTest
    tests/RwalJournalTest.cpp)
target_link_libraries(RwalJournalTest PRIVATE rawrxd_rwal rawrxd_fabric)
target_compile_features(RwalJournalTest PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(RwalJournalTest PRIVATE /EHsc /W4)
else()
    target_compile_options(RwalJournalTest PRIVATE -Wall -Wextra)
endif()
add_test(NAME RwalJournalTest COMMAND RwalJournalTest)

# FG066 - Rambridge: 3,200 GiB logical address mapping (rambridge_3200GiB.S port)
add_library(rawrxd_rambridge STATIC
    src/reap/Rambridge.cpp)
target_include_directories(rawrxd_rambridge PUBLIC src/reap)
target_compile_features(rawrxd_rambridge PUBLIC cxx_std_17)
if(MSVC)
    target_compile_options(rawrxd_rambridge PUBLIC /EHsc /W4)
else()
    target_compile_options(rawrxd_rambridge PUBLIC -Wall -Wextra)
endif()

# FG066 - RampRecon: Bounded RIDX Reconstruction from RAMF Pages
add_library(rawrxd_ramprecon STATIC
    src/reap/RampRecon.cpp)
target_include_directories(rawrxd_ramprecon PUBLIC src/reap)
target_compile_features(rawrxd_ramprecon PUBLIC cxx_std_17)
target_link_libraries(rawrxd_ramprecon PUBLIC rawrxd_fabric rawrxd_ridx rawrxd_rwal rawrxd_rambridge)
if(MSVC)
    target_compile_options(rawrxd_ramprecon PUBLIC /EHsc /W4)
else()
    target_compile_options(rawrxd_ramprecon PUBLIC -Wall -Wextra)
endif()

add_executable(RampReconTest
    tests/RampReconTest.cpp)
target_link_libraries(RampReconTest PRIVATE rawrxd_ramprecon)
target_compile_features(RampReconTest PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(RampReconTest PRIVATE /EHsc /W4)
else()
    target_compile_options(RampReconTest PRIVATE -Wall -Wextra)
endif()
add_test(NAME RampReconTest COMMAND RampReconTest)

# REAP production contracts regression (Batches 311-340 source units).
# Header-only, dependency-free: exercises bounded reconstruction, cancellation,
# entropy parity, semantic metrics and the standalone acceptance contract.
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/reap_production_contracts.cpp")
    add_executable(reap_production_contracts tests/reap_production_contracts.cpp)
    target_include_directories(reap_production_contracts PRIVATE "${CMAKE_SOURCE_DIR}/src")
    target_compile_features(reap_production_contracts PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(reap_production_contracts PRIVATE /EHsc /W4)
    else()
        target_compile_options(reap_production_contracts PRIVATE -Wall -Wextra)
    endif()
    add_test(NAME reap_production_contracts COMMAND reap_production_contracts)
endif()

# Native K-quant conversion, streaming and dual-profile selection controls.
foreach(_reap_quant_test IN ITEMS reap_q4k_to_q2k_test reap_quant_range_test)
    add_executable(${_reap_quant_test} tests/${_reap_quant_test}.cpp)
    target_include_directories(${_reap_quant_test} PRIVATE "${CMAKE_SOURCE_DIR}/src")
    target_compile_features(${_reap_quant_test} PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(${_reap_quant_test} PRIVATE /EHsc /W4)
        # R23 compares the real AVX2 implementation against the scalar
        # reference on the same packed bytes.  Keep this explicit and scoped
        # to the native K-quant regression targets.
        target_compile_options(${_reap_quant_test} PRIVATE /arch:AVX2)
        target_compile_definitions(${_reap_quant_test} PRIVATE __AVX2__=1)
    else()
        target_compile_options(${_reap_quant_test} PRIVATE -Wall -Wextra)
    endif()
    enable_testing()
    add_test(NAME ${_reap_quant_test} COMMAND ${_reap_quant_test})
endforeach()
# R05: general native encoder registry (F32/F16/BF16/Q4_K -> Q8_0..Q2_K) via GGML primitives.
if(TARGET ggml-base)
    add_executable(reap_general_encoder_test tests/reap_general_encoder_test.cpp)
    target_include_directories(reap_general_encoder_test PRIVATE
        "${CMAKE_SOURCE_DIR}/src" "${CMAKE_SOURCE_DIR}/3rdparty/ggml/include")
    target_compile_features(reap_general_encoder_test PRIVATE cxx_std_17)
    target_link_libraries(reap_general_encoder_test PRIVATE ggml-base)
    if(MSVC)
        target_compile_options(reap_general_encoder_test PRIVATE /EHsc /W4)
    else()
        target_compile_options(reap_general_encoder_test PRIVATE -Wall -Wextra)
    endif()
    enable_testing()
    add_test(NAME reap_general_encoder COMMAND reap_general_encoder_test)
    add_executable(reap_writer_general_convert_test tests/reap_writer_general_convert_test.cpp)
    target_include_directories(reap_writer_general_convert_test PRIVATE
        "${CMAKE_SOURCE_DIR}/src" "${CMAKE_SOURCE_DIR}/3rdparty/ggml/include")
    target_compile_features(reap_writer_general_convert_test PRIVATE cxx_std_17)
    target_link_libraries(reap_writer_general_convert_test PRIVATE ggml-base)
    if(MSVC)
        target_compile_options(reap_writer_general_convert_test PRIVATE /EHsc /W4)
    else()
        target_compile_options(reap_writer_general_convert_test PRIVATE -Wall -Wextra)
    endif()
    add_test(NAME reap_writer_general_convert COMMAND reap_writer_general_convert_test)
endif()
if(TARGET ggml-base)
    add_executable(reap_q3k_codec_test tests/reap_q3k_codec_test.cpp)
    target_include_directories(reap_q3k_codec_test PRIVATE
        "${CMAKE_SOURCE_DIR}/src"
        "${CMAKE_SOURCE_DIR}/3rdparty/ggml/src"
        "${CMAKE_SOURCE_DIR}/3rdparty/ggml/include")
    target_compile_features(reap_q3k_codec_test PRIVATE cxx_std_17)
    target_link_libraries(reap_q3k_codec_test PRIVATE ggml-base)
    if(MSVC)
        target_compile_options(reap_q3k_codec_test PRIVATE /EHsc /W4)
    else()
        target_compile_options(reap_q3k_codec_test PRIVATE -Wall -Wextra)
    endif()
    add_test(NAME reap_q3k_codec_test COMMAND reap_q3k_codec_test)
endif()
add_executable(reap_mixed_precision_plan_test tests/reap_mixed_precision_plan_test.cpp)
target_include_directories(reap_mixed_precision_plan_test PRIVATE "${CMAKE_SOURCE_DIR}/src")
target_compile_features(reap_mixed_precision_plan_test PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(reap_mixed_precision_plan_test PRIVATE /EHsc /W4)
else()
    target_compile_options(reap_mixed_precision_plan_test PRIVATE -Wall -Wextra)
endif()
add_test(NAME reap_mixed_precision_plan_test COMMAND reap_mixed_precision_plan_test)
add_executable(reap_activation_optimizer_test tests/reap_activation_optimizer_test.cpp)
target_include_directories(reap_activation_optimizer_test PRIVATE "${CMAKE_SOURCE_DIR}/src")
target_compile_features(reap_activation_optimizer_test PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(reap_activation_optimizer_test PRIVATE /EHsc /W4)
else()
    target_compile_options(reap_activation_optimizer_test PRIVATE -Wall -Wextra)
endif()
add_test(NAME reap_activation_optimizer_test COMMAND reap_activation_optimizer_test)
add_test(NAME reap_quant_profile_regression
    COMMAND "${CMAKE_COMMAND}"
        "-DPLANNER=$<TARGET_FILE:reap_selection_plan>"
        "-DWORK=${CMAKE_CURRENT_BINARY_DIR}/reap_quant_profile_fixtures"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/reap_quant_profile_regression.cmake")

# Native group geometry and serialized prune-only export budget.
add_executable(reap_export_budget_test tests/reap_export_budget_test.cpp)
target_include_directories(reap_export_budget_test PRIVATE "${CMAKE_SOURCE_DIR}/src")
target_compile_features(reap_export_budget_test PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(reap_export_budget_test PRIVATE /EHsc /W4)
else()
    target_compile_options(reap_export_budget_test PRIVATE -Wall -Wextra)
endif()
enable_testing()
add_test(NAME reap_export_budget_test COMMAND reap_export_budget_test)

# Direct activation-output saliency and checkpoint equivalence (CPU-only).
add_executable(reap_saliency_accumulator_test tests/reap_saliency_accumulator_test.cpp)
target_include_directories(reap_saliency_accumulator_test PRIVATE "${CMAKE_SOURCE_DIR}/src")
target_compile_features(reap_saliency_accumulator_test PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(reap_saliency_accumulator_test PRIVATE /EHsc /W4)
else()
    target_compile_options(reap_saliency_accumulator_test PRIVATE -Wall -Wextra)
endif()
enable_testing()
add_test(NAME reap_saliency_accumulator_test COMMAND reap_saliency_accumulator_test)

# Native routing checkpoint persistence and resumed accumulator equivalence.
add_executable(reap_calibration_state_test tests/reap_calibration_state_test.cpp)
add_executable(reap_resume_integration_test tests/reap_resume_integration_test.cpp)
foreach(_reap_resume_test IN ITEMS reap_calibration_state_test reap_resume_integration_test)
    target_include_directories(${_reap_resume_test} PRIVATE "${CMAKE_SOURCE_DIR}/src")
    target_compile_features(${_reap_resume_test} PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(${_reap_resume_test} PRIVATE /EHsc /W4)
    else()
        target_compile_options(${_reap_resume_test} PRIVATE -Wall -Wextra)
    endif()
endforeach()
enable_testing()
add_test(NAME reap_calibration_state_test COMMAND reap_calibration_state_test
    "${CMAKE_CURRENT_BINARY_DIR}/reap_calibration_state_fixtures")
add_test(NAME reap_resume_integration_test COMMAND reap_resume_integration_test)

# Native paired capture filter, record count and overflow regression.
add_executable(reap_capture_policy_test tests/reap_capture_policy_test.cpp)
target_include_directories(reap_capture_policy_test PRIVATE "${CMAKE_SOURCE_DIR}/src")
target_compile_features(reap_capture_policy_test PRIVATE cxx_std_17)
enable_testing()
add_test(NAME reap_capture_policy_test COMMAND reap_capture_policy_test)

# Native checkpoint-wide MoE bank contract.
add_executable(reap_bank_contract_test tests/reap_bank_contract_test.cpp)
target_include_directories(reap_bank_contract_test PRIVATE "${CMAKE_SOURCE_DIR}/src")
target_compile_features(reap_bank_contract_test PRIVATE cxx_std_17)
enable_testing()
add_test(NAME reap_bank_contract_test COMMAND reap_bank_contract_test)

# P0-06C: Transfer::Execute failure injection + MayReclaim reclamation invariant.
add_executable(reap_transfer_failure_injection_test
    tests/deep2/reap_transfer_failure_injection_test.cpp)
target_include_directories(reap_transfer_failure_injection_test PRIVATE
    "${CMAKE_SOURCE_DIR}/src/deep2")
target_compile_features(reap_transfer_failure_injection_test PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(reap_transfer_failure_injection_test PRIVATE /EHsc /W4)
else()
    target_compile_options(reap_transfer_failure_injection_test PRIVATE -Wall -Wextra)
endif()
enable_testing()
add_test(NAME reap_transfer_failure_injection_test COMMAND reap_transfer_failure_injection_test)

# Native metadata-driven MoE routing core regression (softmax/sigmoid + bias +
# group-limited top-k + routed scaling + norm_topk_prob + REAP mask).
add_executable(reap_moe_routing_core_test tests/reap_moe_routing_core_test.cpp)
target_include_directories(reap_moe_routing_core_test PRIVATE "${CMAKE_SOURCE_DIR}/src/deep2")
target_compile_features(reap_moe_routing_core_test PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(reap_moe_routing_core_test PRIVATE /EHsc /W4)
else()
    target_compile_options(reap_moe_routing_core_test PRIVATE -Wall -Wextra)
endif()
enable_testing()
add_test(NAME reap_moe_routing_core_test COMMAND reap_moe_routing_core_test)

# Native Deep2::MoERouter integration regression (real production class).
add_executable(reap_moerouter_link_test
    tests/reap_moerouter_link_test.cpp
    "${CMAKE_SOURCE_DIR}/src/deep2/MoERouter.cpp"
    "${CMAKE_SOURCE_DIR}/src/deep2/ReapPhysicalBank.cpp")
target_include_directories(reap_moerouter_link_test PRIVATE "${CMAKE_SOURCE_DIR}/src/deep2")
target_compile_features(reap_moerouter_link_test PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(reap_moerouter_link_test PRIVATE /EHsc /W4)
else()
    target_compile_options(reap_moerouter_link_test PRIVATE -Wall -Wextra)
endif()
enable_testing()
add_test(NAME reap_moerouter_link_test COMMAND reap_moerouter_link_test)

# Native CPU-only MLA geometry and dedicated download ownership regressions.
foreach(_deep2_test IN ITEMS deep2_mla_geometry_test deep2_download_ownership_test)
    add_executable(${_deep2_test} "tests/deep2/${_deep2_test}.cpp")
    target_include_directories(${_deep2_test} PRIVATE "${CMAKE_SOURCE_DIR}/src")
    target_compile_features(${_deep2_test} PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(${_deep2_test} PRIVATE /EHsc /W4)
    else()
        target_compile_options(${_deep2_test} PRIVATE -Wall -Wextra)
    endif()
    enable_testing()
    add_test(NAME ${_deep2_test} COMMAND ${_deep2_test})
endforeach()

# CPU-only async ring ownership regression.
add_executable(deep2_ring_ownership_test tests/deep2/deep2_ring_ownership_test.cpp)
target_include_directories(deep2_ring_ownership_test PRIVATE "${CMAKE_SOURCE_DIR}/src")
target_compile_features(deep2_ring_ownership_test PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(deep2_ring_ownership_test PRIVATE /EHsc /W4)
else()
    target_compile_options(deep2_ring_ownership_test PRIVATE -Wall -Wextra)
endif()
enable_testing()
add_test(NAME deep2_ring_ownership_test COMMAND deep2_ring_ownership_test)

# CPU-only synchronous submission ownership regression.
add_executable(deep2_oneshot_ownership_test tests/deep2/deep2_oneshot_ownership_test.cpp)
target_include_directories(deep2_oneshot_ownership_test PRIVATE "${CMAKE_SOURCE_DIR}/src")
target_compile_features(deep2_oneshot_ownership_test PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(deep2_oneshot_ownership_test PRIVATE /EHsc /W4)
else()
    target_compile_options(deep2_oneshot_ownership_test PRIVATE -Wall -Wextra)
endif()
enable_testing()
add_test(NAME deep2_oneshot_ownership_test COMMAND deep2_oneshot_ownership_test)

# CPU-only native transfer sequencing regression.
add_executable(deep2_transfer_preflight_test tests/deep2/deep2_transfer_preflight_test.cpp)
target_include_directories(deep2_transfer_preflight_test PRIVATE "${CMAKE_SOURCE_DIR}/src")
target_compile_features(deep2_transfer_preflight_test PRIVATE cxx_std_17)
if(MSVC)
    target_compile_options(deep2_transfer_preflight_test PRIVATE /EHsc /W4)
else()
    target_compile_options(deep2_transfer_preflight_test PRIVATE -Wall -Wextra)
endif()
enable_testing()
add_test(NAME deep2_transfer_preflight_test COMMAND deep2_transfer_preflight_test)

# Centralized submission-completion decision (ReapSubmissionCompletion.hpp) â?"
# CPU-only certification of the reclaim/retain/terminal-teardown contract.
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2/deep2_submission_completion_test.cpp")
    add_executable(deep2_submission_completion_test
        tests/deep2/deep2_submission_completion_test.cpp)
    target_include_directories(deep2_submission_completion_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(deep2_submission_completion_test PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(deep2_submission_completion_test PRIVATE /EHsc /W4)
    else()
        target_compile_options(deep2_submission_completion_test PRIVATE -Wall -Wextra)
    endif()
    set_target_properties(deep2_submission_completion_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
    enable_testing()
    add_test(NAME deep2_submission_completion_test COMMAND deep2_submission_completion_test)
endif()

# Deep2 submission lifecycle state machine â?" CPU-only adversarial controls.
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2/submission_lifecycle_test.cpp")
    add_executable(deep2_submission_lifecycle_test
        tests/deep2/submission_lifecycle_test.cpp)
    target_include_directories(deep2_submission_lifecycle_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(deep2_submission_lifecycle_test PRIVATE cxx_std_17)
    find_package(Threads REQUIRED)
    target_link_libraries(deep2_submission_lifecycle_test PRIVATE Threads::Threads)
    if(MSVC)
        target_compile_options(deep2_submission_lifecycle_test PRIVATE /W4)
    endif()
    set_target_properties(deep2_submission_lifecycle_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
    enable_testing()
    add_test(NAME deep2_submission_lifecycle COMMAND deep2_submission_lifecycle_test)
    set_tests_properties(deep2_submission_lifecycle PROPERTIES TIMEOUT 120)
endif()

# G50/G53: native debugger debuggee + Win32 debug session acceptance.
if(WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/tests/debugger/native_debuggee.cpp")
    add_executable(rawr_native_debuggee tests/debugger/native_debuggee.cpp)
    if(MSVC)
        target_compile_options(rawr_native_debuggee PRIVATE /Od /Zi)
        target_link_options(rawr_native_debuggee PRIVATE /DEBUG:FULL)
    endif()
endif()
# FG094-FG100: source-level debugging through Win32NativeDebugBackend.
if(MSVC AND EXISTS "${CMAKE_SOURCE_DIR}/tests/debugger/source_debug_test.cpp")
    add_executable(source_debuggee tests/debugger/source_debuggee.cpp)
    target_compile_options(source_debuggee PRIVATE /Od /Zi /EHsc)
    target_link_options(source_debuggee PRIVATE /DEBUG:FULL /INCREMENTAL:NO)
    add_executable(source_debug_test tests/debugger/source_debug_test.cpp src/win32app/Win32NativeDebugBackend.cpp)
    target_include_directories(source_debug_test PRIVATE ${CMAKE_SOURCE_DIR}/src/win32app)
    target_compile_options(source_debug_test PRIVATE /EHsc /std:c++20 /utf-8)
    target_link_libraries(source_debug_test PRIVATE dbghelp)
    add_dependencies(source_debug_test source_debuggee)
    foreach(_case breakpoints memory stepping stack watches exceptions terminate)
        add_test(NAME source_debug_${_case} COMMAND source_debug_test ${_case}
                 $<TARGET_FILE:source_debuggee> ${CMAKE_SOURCE_DIR}/tests/debugger/source_debuggee.cpp)
        set_tests_properties(source_debug_${_case} PROPERTIES LABELS source_debug TIMEOUT 120)
    endforeach()
endif()
if(WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/tests/debugger/native_debug_session_test.cpp")
    add_executable(native_debug_session_test tests/debugger/native_debug_session_test.cpp)
    target_compile_features(native_debug_session_test PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(native_debug_session_test PRIVATE /W4)
    endif()
    add_test(NAME native_debug_session COMMAND native_debug_session_test
             $<TARGET_FILE:rawr_native_debuggee>)
    set_tests_properties(native_debug_session PROPERTIES TIMEOUT 45)
endif()

# Owned submission-quarantine registry (QuarantineRegistry.hpp) â?" CPU-only
# certification of transitive resource ownership across all resource kinds.
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2/quarantine_registry_test.cpp")
    add_executable(quarantine_registry_test
        tests/deep2/quarantine_registry_test.cpp)
    target_include_directories(quarantine_registry_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(quarantine_registry_test PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(quarantine_registry_test PRIVATE /EHsc /W4)
    else()
        target_compile_options(quarantine_registry_test PRIVATE -Wall -Wextra)
    endif()
    set_target_properties(quarantine_registry_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
    enable_testing()
    add_test(NAME quarantine_registry_test COMMAND quarantine_registry_test)
endif()

# Native certification runner (PC01/PC15 core): runs CPU acceptance tests,
# computes the shipping executable SHA-256 (bcrypt), emits a fail-closed JSON
# manifest. Native Win32, no external runtime dependencies.
if(WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/tools/rawr_certify.cpp")
    add_executable(rawr_certify tools/rawr_certify.cpp)
    target_include_directories(rawr_certify PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(rawr_certify PRIVATE cxx_std_17)
    target_link_libraries(rawr_certify PRIVATE bcrypt)
    if(MSVC)
        target_compile_options(rawr_certify PRIVATE /EHsc /W4)
    endif()
    set_target_properties(rawr_certify PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
endif()

# Independent capture comparison; standard C++ only, no Vulkan or ggml linkage.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/reap_logit_quality.cpp")
    add_executable(reap_logit_quality tools/reap_logit_quality.cpp)
    target_compile_features(reap_logit_quality PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(reap_logit_quality PRIVATE /EHsc /W4)
    else()
        target_compile_options(reap_logit_quality PRIVATE -Wall -Wextra)
    endif()
    if(EXISTS "${CMAKE_SOURCE_DIR}/tests/reap/reap_logit_quality_regression.cmake")
        enable_testing()
        add_test(NAME reap_logit_quality_regression
            COMMAND "${CMAKE_COMMAND}"
                "-DEVALUATOR=$<TARGET_FILE:reap_logit_quality>"
                "-DWORK=${CMAKE_CURRENT_BINARY_DIR}/reap_logit_quality_fixtures"
                -P "${CMAKE_SOURCE_DIR}/tests/reap/reap_logit_quality_regression.cmake")
    endif()
endif()

# Native CPU capture writer regression; does not link the inference engine or Vulkan.
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/reap/reap_cpu_capture_test.cpp")
    add_executable(reap_cpu_capture_test tests/reap/reap_cpu_capture_test.cpp)
    target_include_directories(reap_cpu_capture_test PRIVATE "${CMAKE_SOURCE_DIR}/tools")
    target_compile_features(reap_cpu_capture_test PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(reap_cpu_capture_test PRIVATE /EHsc /W4)
    else()
        target_compile_options(reap_cpu_capture_test PRIVATE -Wall -Wextra)
    endif()
    enable_testing()
    add_test(NAME reap_cpu_capture_test COMMAND reap_cpu_capture_test
        "${CMAKE_CURRENT_BINARY_DIR}/reap_cpu_capture_fixtures")
endif()

# Shared recurrent scheduling and canonical graph integration (CPU-only).
foreach(_reap_test IN ITEMS reap_visit_schedule_test reap_partial_loop_graph_test)
    if(EXISTS "${CMAKE_SOURCE_DIR}/tests/reap/${_reap_test}.cpp")
        add_executable(${_reap_test} "tests/reap/${_reap_test}.cpp")
        target_include_directories(${_reap_test} PRIVATE "${CMAKE_SOURCE_DIR}/src")
        target_compile_features(${_reap_test} PRIVATE cxx_std_17)
        if(MSVC)
            target_compile_options(${_reap_test} PRIVATE /EHsc /W4)
        else()
            target_compile_options(${_reap_test} PRIVATE -Wall -Wextra)
        endif()
        enable_testing()
        add_test(NAME ${_reap_test} COMMAND ${_reap_test})
    endif()
endforeach()

# REAP-AutoFit R02: canonical IR (physical tensors vs logical execution visits).
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/reap/reap_canonical_ir_test.cpp")
    add_executable(reap_canonical_ir_test
        tests/reap/reap_canonical_ir_test.cpp)
    target_include_directories(reap_canonical_ir_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(reap_canonical_ir_test PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(reap_canonical_ir_test PRIVATE /EHsc /W4)
    else()
        target_compile_options(reap_canonical_ir_test PRIVATE -Wall -Wextra)
    endif()
    set_target_properties(reap_canonical_ir_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
    enable_testing()
    add_test(NAME reap_canonical_ir_test COMMAND reap_canonical_ir_test)
endif()

# REAP-AutoFit R04: recurrent graph compiler (ops reference physical tensors).
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/reap/reap_graph_compile_test.cpp")
    add_executable(reap_graph_compile_test
        tests/reap/reap_graph_compile_test.cpp)
    target_include_directories(reap_graph_compile_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(reap_graph_compile_test PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(reap_graph_compile_test PRIVATE /EHsc /W4)
    else()
        target_compile_options(reap_graph_compile_test PRIVATE -Wall -Wextra)
    endif()
    set_target_properties(reap_graph_compile_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
    enable_testing()
    add_test(NAME reap_graph_compile_test COMMAND reap_graph_compile_test)
endif()

# G52: in-process Problems ListView item text/severity + goToProblem caret
# navigation acceptance (Win32; requires an interactive window station).
if(WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/tests/win32/g52_problems_acceptance.cpp")
    add_executable(g52_problems_acceptance
        tests/win32/g52_problems_acceptance.cpp)
    target_include_directories(g52_problems_acceptance PRIVATE
        ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(g52_problems_acceptance PRIVATE cxx_std_17)
    target_link_libraries(g52_problems_acceptance PRIVATE comctl32 user32 gdi32)
    if(MSVC)
        target_compile_options(g52_problems_acceptance PRIVATE /EHsc)
    endif()
    set_target_properties(g52_problems_acceptance PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
    enable_testing()
    add_test(NAME g52_problems_acceptance COMMAND g52_problems_acceptance)
endif()

# G51: inline-completion state machine (appear/accept/dismiss/cancel) acceptance.
if(WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/tests/win32/g51_inline_completion_acceptance.cpp")
    add_executable(g51_inline_completion_acceptance
        tests/win32/g51_inline_completion_acceptance.cpp
        src/win32app/Win32IDE_InlineCompletion.cpp)
    target_include_directories(g51_inline_completion_acceptance PRIVATE
        ${CMAKE_SOURCE_DIR}/src/win32app)
    target_compile_features(g51_inline_completion_acceptance PRIVATE cxx_std_17)
    target_link_libraries(g51_inline_completion_acceptance PRIVATE user32 gdi32)
    if(MSVC)
        target_compile_options(g51_inline_completion_acceptance PRIVATE /EHsc)
    endif()
    set_target_properties(g51_inline_completion_acceptance PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
    enable_testing()
    add_test(NAME g51_inline_completion_acceptance COMMAND g51_inline_completion_acceptance)
endif()

# REAP tools: full tensor inventory + canonical IR / dtype / storage verifier.
# Standalone (header-only GGUFLoader); take a checkpoint path as argv[1].
if(WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/src/reap/reap_tensor_enum.cpp")
    add_executable(reap_tensor_enum src/reap/reap_tensor_enum.cpp)
    target_include_directories(reap_tensor_enum PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(reap_tensor_enum PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(reap_tensor_enum PRIVATE /EHsc)
    endif()
    set_target_properties(reap_tensor_enum PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
endif()
if(WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/src/reap/reap_verify_canonical.cpp")
    add_executable(reap_verify_canonical src/reap/reap_verify_canonical.cpp)
    target_include_directories(reap_verify_canonical PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(reap_verify_canonical PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(reap_verify_canonical PRIVATE /EHsc)
    endif()
    set_target_properties(reap_verify_canonical PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
endif()

# Gap 7+10: AgentEditHistory undo byte restore + AgentSession/TaskLedger disk RT.
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/agentic/agent_ledger_undo_smoke.cpp")
    add_executable(agent_ledger_undo_smoke
        tests/agentic/agent_ledger_undo_smoke.cpp)
    target_link_libraries(agent_ledger_undo_smoke PRIVATE rawrxd_agentic_backend)
    target_include_directories(agent_ledger_undo_smoke PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(agent_ledger_undo_smoke PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(agent_ledger_undo_smoke PRIVATE /EHsc /W4)
        target_compile_definitions(agent_ledger_undo_smoke PRIVATE
            NOMINMAX _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
    else()
        target_compile_options(agent_ledger_undo_smoke PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    set_target_properties(agent_ledger_undo_smoke PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    enable_testing()
    add_test(NAME agent_ledger_undo_smoke COMMAND agent_ledger_undo_smoke)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/agentic/native_tool_protocol_smoke.cpp")
    add_executable(native_tool_protocol_smoke
        tests/agentic/native_tool_protocol_smoke.cpp
    )
    target_include_directories(native_tool_protocol_smoke PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}
    )
    if(MSVC)
        target_compile_options(native_tool_protocol_smoke PRIVATE /EHsc /std:c++20)
    else()
        target_compile_options(native_tool_protocol_smoke PRIVATE -std=c++20)
    endif()
    set_target_properties(native_tool_protocol_smoke PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
    )
    add_test(NAME native_tool_protocol_smoke
        COMMAND native_tool_protocol_smoke
    )
endif()

# Cursor-parity registry smoke test.  This is intentionally dependency-light:
# it exercises the same native workspace registry and mode authority used by
# the IDE/agent, without pulling in Qt, Deep2, or a network backend.  Keeping
# it as a first-class target prevents the parity aliases from becoming
# source-only claims.
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/agentic/cursor_parity_registry_smoke.cpp" AND
   EXISTS "${CMAKE_SOURCE_DIR}/src/agentic/AgentMode.cpp")
    add_executable(cursor_parity_registry_smoke
        tests/agentic/cursor_parity_registry_smoke.cpp
        src/agentic/AgentMode.cpp)
    target_include_directories(cursor_parity_registry_smoke PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(cursor_parity_registry_smoke PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(cursor_parity_registry_smoke PRIVATE /EHsc /W4)
        target_compile_definitions(cursor_parity_registry_smoke PRIVATE
            NOMINMAX _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
    else()
        target_compile_options(cursor_parity_registry_smoke PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    set_target_properties(cursor_parity_registry_smoke PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
    enable_testing()
    add_test(NAME cursor_parity_registry_smoke COMMAND cursor_parity_registry_smoke)
endif()

# ============================================================================
# Q8_K activation parity harness
# ============================================================================
# Proves that Deep2's Q8_K activation preparation is byte-identical to the
# authoritative ggml reference (3rdparty/ggml/src/ggml-quants.c:2555)
# across zero blocks, signed extrema, rounding ties, saturation and partial
# super-blocks. This is the gate for the DeepSeek 67-position parity run.
if(EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/Q8KParity.cpp")
    add_executable(q8k_parity_tool src/deep2/q8k_parity_tool.cpp
                                 src/deep2/Q8KParity.cpp)
    add_executable(q8k_edge_tests src/deep2/q8k_parity_edge_tests.cpp
                               src/deep2/Q8KParity.cpp)
    foreach(tgt q8k_parity_tool q8k_edge_tests)
        target_include_directories(${tgt} PRIVATE
            ${CMAKE_SOURCE_DIR}/src
            ${CMAKE_SOURCE_DIR}/src/deep2
            ${CMAKE_SOURCE_DIR}/include)
        target_compile_features(${tgt} PRIVATE cxx_std_20)
        target_compile_options(${tgt} PRIVATE /EHsc $<$<CONFIG:Release>:/O2>)
        target_compile_definitions(${tgt} PRIVATE
            NOMINMAX _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
    endforeach()
    set_target_properties(q8k_parity_tool q8k_edge_tests PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")

    # Model Genie capability admission + parity certification.
    add_executable(quant_parity_cert src/deep2/quant_parity_cert.cpp
                                  src/deep2/QuantParityRegistry.cpp
                                  src/deep2/Q8KParity.cpp)
    target_include_directories(quant_parity_cert PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(quant_parity_cert PRIVATE cxx_std_20)
    target_compile_options(quant_parity_cert PRIVATE /EHsc $<$<CONFIG:Release>:/O2>)
    target_compile_definitions(quant_parity_cert PRIVATE
        NOMINMAX _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
    set_target_properties(quant_parity_cert PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")

    # K-quant dot-product parity gate (Q8_K packing + Q4_K/Q6_K x Q8_K dots).
    # Compares Deep2's kernels against the vendored ggml reference in this
    # repository, so drift on either side fails the build.
    add_executable(kquant_dot_parity src/deep2/test_kquant_dot_parity.cpp)
    target_include_directories(kquant_dot_parity PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie
        ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(kquant_dot_parity PRIVATE cxx_std_20)
    target_compile_options(kquant_dot_parity PRIVATE /EHsc $<$<CONFIG:Release>:/O2>)
    target_compile_definitions(kquant_dot_parity PRIVATE
        NOMINMAX _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
    set_target_properties(kquant_dot_parity PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")

    enable_testing()
    add_test(NAME q8k_edge_tests COMMAND q8k_edge_tests)
    add_test(NAME q8k_byte_parity COMMAND q8k_parity_tool --blocks 8 --seed 12345)
    add_test(NAME quant_parity_cert COMMAND quant_parity_cert --blocks 8 --seed 12345)
    add_test(NAME kquant_dot_parity COMMAND kquant_dot_parity)
    # LTT proof gate: reuse the production Q4_K/Q8_K reference and kernel
    # path rather than maintaining a second platform-specific Vulkan harness.
    add_test(NAME ltt_q4k_gemv_proof COMMAND kquant_dot_parity)
    set_tests_properties(ltt_q4k_gemv_proof PROPERTIES TIMEOUT 30)
    # Gate 2 (MODEL_GENIE_NATIVE_FORWARD_001): manifest consistency. Cross-checks
    # the authoritative registry emitter (quant_parity_cert --json) against the
    # CLI manifest (rawr capabilities --json), rejecting stale or contradictory
    # claims: revision must equal HEAD, primitive binding statuses must agree,
    # "verified" quants must be backed by an executed gate, and every cited
    # parity artifact must exist and record PASS.
    add_test(NAME gate2_manifest_consistency
             COMMAND ${CMAKE_COMMAND} -E env POWERSHELL_TELEMETRY_OPTOUT=1
             powershell -ExecutionPolicy Bypass -NoProfile -File
             "${CMAKE_SOURCE_DIR}/tools/gate2_manifest_consistency.ps1"
             -BuildDir "${CMAKE_BINARY_DIR}"
             -CliExe "$<TARGET_FILE:RawrXD-CLI-V2>"
             -RepoRoot "${CMAKE_SOURCE_DIR}"
             -EvidenceDir "${CMAKE_BINARY_DIR}/gate2_manifest_evidence")
    message(STATUS "q8k parity harness: Q8_K byte-level verification targets enabled")
endif()

# ============================================================================
# Unified RawrXD CLI (first-class CLI replacing rawrxd_cli.cpp)
# ============================================================================
# Exposes all RawrXD capabilities via CLI: model management, chat, agent,
# build, test, parity, git, and autonomous development. No Qt dependency.
#
# Authoritative rawr.exe target. Prefer src/rawr_cli.cpp (Ollama/Deep2 backend
# routing SOURCE_FIXED) when present; otherwise fall back to rawrxd_cli_v2.cpp.
#
if(EXISTS "${CMAKE_SOURCE_DIR}/src/rawr_cli.cpp")
    add_executable(RawrXD-CLI-V2
        src/rawr_cli.cpp
        src/cli/rawr_cli_lsp.cpp
        src/cli/rawr_cli_top25_gaps.cpp
        src/cli/rawr_cli_extensions.cpp
        src/lsp/RawrXD_LSPServer.cpp
        src/marketplace/extension_package_local.cpp
        src/collab/crdt_buffer.cpp
        src/collab/websocket_hub.cpp
        src/rawr_core.cpp
        src/agent/agent_controller.cpp
        # Strata execution (StrataChatSession -> RuntimeGraphExecutor + Universal
        # ingest). These TUs are not part of deep2_engine_lib, so the CLI compiles
        # them directly, exactly as the deep2_strata_chat target does.
        src/deep2/runtime_graph_executor.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/moe_timing.cpp
        src/deep2/moe_timing_graph.cpp
        src/deep2/moe_timing_graph.cpp
        src/core/project_rag_lite.cpp
        src/core/vram_kv_controls.cpp
        src/core/crash_minidump.cpp
        src/win32app/context/context_mention_parser.cpp
        src/win32app/Win32NativeDebugBackend.cpp
        # C43 product ExtensionHost runtime â?" same TUs as Native GUI
        src/win32app/ProductExtensionRuntime.hpp
        src/win32app/ProductExtensionRuntime_Internal.hpp
        src/win32app/ProductExtensionRuntime_State.cpp
        src/win32app/ProductExtensionRuntime_Util.cpp
        src/win32app/ProductExtensionRuntime_Scan.cpp
        src/win32app/ProductExtensionRuntime_Manifest.cpp
        src/win32app/ProductExtensionRuntime_Host.cpp
        src/win32app/ProductExtensionRuntime_Activate.cpp
        src/win32app/ProductExtensionRuntime_Toggles.cpp
        src/win32app/ProductExtensionRuntime_Api.cpp
        src/win32app/ProductExtensionRuntime_Probe.cpp
        src/win32app/ProductExtensionRuntime_MasmProbe.cpp
        src/lsp/MasmLspSession.cpp
    )
    target_link_libraries(RawrXD-CLI-V2 PRIVATE psapi)
    target_link_libraries(RawrXD-CLI-V2 PRIVATE
        nlohmann_json::nlohmann_json
        ws2_32
        winmm
        winhttp
        dxgi
        dbghelp
        advapi32
        gdi32
        user32
    )
    # Strata execution (deep2/strata_chat.hpp -> universal_gguf.hpp) lives under
    # src/deep2/modelgenie; the CLI needs it on the include path to wire the
    # authoritative router to StrataChatSession.
    target_include_directories(RawrXD-CLI-V2 PRIVATE
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie)
    if(TARGET rawrxd_computer_use)
        target_link_libraries(RawrXD-CLI-V2 PRIVATE rawrxd_computer_use)
        target_include_directories(RawrXD-CLI-V2 PRIVATE
            ${CMAKE_SOURCE_DIR}/src/computer_use)
        target_compile_definitions(RawrXD-CLI-V2 PRIVATE RAWRXD_HAS_COMPUTER_USE=1)
        message(STATUS "RawrXD-CLI-V2: linked rawrxd_computer_use (C45)")
    endif()
    target_compile_definitions(RawrXD-CLI-V2 PRIVATE
        RAWRXD_LSP_NO_MAIN=1
        RAWRXD_LSP_EMBEDDED=1
    )
    # The Deep2 static archive is emitted in the configuration archive
    # directory on MSVC.  Keep that directory on the CLI link line explicitly;
    # otherwise Visual Studio receives only the bare library name and fails
    # with LNK1181 even after deep2_engine_lib has built successfully.
    if(TARGET deep2_engine_lib)
        target_link_libraries(RawrXD-CLI-V2 PRIVATE deep2_engine_lib)
        target_compile_definitions(RawrXD-CLI-V2 PRIVATE RAWRXD_HAS_DEEP2_ENGINE=1)
        target_link_directories(RawrXD-CLI-V2 PRIVATE
            "${CMAKE_BINARY_DIR}/Release"
            "${CMAKE_BINARY_DIR}/Debug"
            "${CMAKE_BINARY_DIR}/RelWithDebInfo"
            "${CMAKE_BINARY_DIR}/MinSizeRel"
        )
    elseif(RAWRXD_REQUIRE_PRODUCT_DEPS)
        message(FATAL_ERROR "RawrXD-CLI-V2 requires deep2_engine_lib but it is not configured (RAWRXD_BUILD_DEEP2_ENGINE=OFF). Set RAWRXD_REQUIRE_PRODUCT_DEPS=OFF only for a deliberate engine-less build.")
    else()
        message(STATUS "RawrXD-CLI-V2: Deep2 engine target unavailable; building Ollama/native HTTP route without Deep2 archive")
    endif()
    if(Vulkan_FOUND)
        target_link_libraries(RawrXD-CLI-V2 PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml_interface)
        target_link_libraries(RawrXD-CLI-V2 PRIVATE ggml_interface)
    endif()
    if(TARGET rawrxd_gpu_compute)
        target_link_libraries(RawrXD-CLI-V2 PRIVATE rawrxd_gpu_compute)
    endif()
    target_include_directories(RawrXD-CLI-V2 PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/core
        ${CMAKE_SOURCE_DIR}/src/win32app
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
        ${CMAKE_SOURCE_DIR}/src/deep2
    )
    target_compile_options(RawrXD-CLI-V2 PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    target_link_options(RawrXD-CLI-V2 PRIVATE /LTCG:OFF)
    target_compile_definitions(RawrXD-CLI-V2 PRIVATE NOMINMAX _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
    set_target_properties(RawrXD-CLI-V2 PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}"
        OUTPUT_NAME "rawr"
    )
    if(TARGET RawrXD-ExtensionHost)
        add_dependencies(RawrXD-CLI-V2 RawrXD-ExtensionHost)
        add_custom_command(TARGET RawrXD-CLI-V2 POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE:RawrXD-ExtensionHost>"
                "$<TARGET_FILE_DIR:RawrXD-CLI-V2>/RawrXD-ExtensionHost.exe"
            COMMENT "Side-by-side RawrXD-ExtensionHost.exe for CLI ProductExtensionRuntime"
        )
    endif()
    message(STATUS "RawrXD-CLI-V2: entry=src/rawr_cli.cpp + ProductExtensionRuntime (C43 product API)")
elseif(EXISTS "${CMAKE_SOURCE_DIR}/src/rawrxd_cli_v2.cpp")
    add_executable(RawrXD-CLI-V2 src/rawrxd_cli_v2.cpp
        src/reap_cli_contract.cpp
        src/reap_pipeline.cpp
        src/reap_inventory.cpp
        src/deep2/ReapMoETransformer.cpp
        src/deep2/QuantParityRegistry.cpp
        src/core/qt_elimination.cpp
        src/project_wizard/project_spec.cpp
        src/project_wizard/project_state_manager.cpp
        src/project_wizard/project_wizard.cpp
        src/project_wizard/project_workflow.cpp
    )
    target_link_libraries(RawrXD-CLI-V2 PRIVATE
        rawrxd_agentic_backend
        rawrxd_gpu_compute
        deep2_snap
        rawrxd_agent_esp
        snap_process_guard
        nlohmann_json::nlohmann_json
        ws2_32
        winmm
    )
    # The Deep2 static archive is emitted in the configuration archive
    # directory on MSVC.  Keep that directory on the CLI link line explicitly;
    # otherwise Visual Studio receives only the bare library name and fails
    # with LNK1181 even after deep2_engine_lib has built successfully.
    if(TARGET deep2_engine_lib)
        target_link_libraries(RawrXD-CLI-V2 PRIVATE deep2_engine_lib)
        target_link_directories(RawrXD-CLI-V2 PRIVATE
            "${CMAKE_BINARY_DIR}/Release"
            "${CMAKE_BINARY_DIR}/Debug"
            "${CMAKE_BINARY_DIR}/RelWithDebInfo"
            "${CMAKE_BINARY_DIR}/MinSizeRel"
        )
    elseif(RAWRXD_REQUIRE_PRODUCT_DEPS)
        message(FATAL_ERROR "RawrXD-CLI-V2 requires deep2_engine_lib but it is not configured (RAWRXD_BUILD_DEEP2_ENGINE=OFF). Set RAWRXD_REQUIRE_PRODUCT_DEPS=OFF only for a deliberate engine-less build.")
    else()
        message(STATUS "RawrXD-CLI-V2: Deep2 engine target unavailable; Deep2 route remains disabled")
    endif()
    if(Vulkan_FOUND)
        target_link_libraries(RawrXD-CLI-V2 PRIVATE Vulkan::Vulkan)
    endif()
    if(TARGET ggml_interface)
        target_link_libraries(RawrXD-CLI-V2 PRIVATE ggml_interface)
    endif()
    target_include_directories(RawrXD-CLI-V2 PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/src/core
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
        ${CMAKE_SOURCE_DIR}/src/deep2
    )
    target_compile_options(RawrXD-CLI-V2 PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    target_link_options(RawrXD-CLI-V2 PRIVATE /LTCG:OFF)
    target_compile_definitions(RawrXD-CLI-V2 PRIVATE NOMINMAX _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
    set_target_properties(RawrXD-CLI-V2 PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}"
        OUTPUT_NAME "rawr"
    )
    if(TARGET rawrxd_computer_use)
        target_link_libraries(RawrXD-CLI-V2 PRIVATE rawrxd_computer_use)
        target_include_directories(RawrXD-CLI-V2 PRIVATE
            ${CMAKE_SOURCE_DIR}/src/computer_use)
        target_compile_definitions(RawrXD-CLI-V2 PRIVATE RAWRXD_HAS_COMPUTER_USE=1)
        message(STATUS "RawrXD-CLI-V2: linked rawrxd_computer_use")
    endif()
    message(STATUS "RawrXD-CLI-V2: Unified CLI enabled (output: rawr.exe)")
else()
    list(APPEND RAWRXD_QT_TARGETS RawrXD-CLI-V2)
    message(STATUS "RawrXD-CLI-V2 EXCLUDED: src/rawrxd_cli_v2.cpp not present in this tree")
endif()

# Pure contract/admission tests for the guarded REAP CLI surface.  These tests
# exercise real parsing, semantic validation, and the mandatory fail-closed
# admission result without inventing model/calibration evidence.
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/reap_cli_contract_test.cpp" AND
   EXISTS "${CMAKE_SOURCE_DIR}/src/reap_cli_contract.cpp")
    add_executable(rawr-reap-cli-contract-test
        tests/reap_cli_contract_test.cpp
        src/reap_cli_contract.cpp)
    target_include_directories(rawr-reap-cli-contract-test PRIVATE
        ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(rawr-reap-cli-contract-test PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(rawr-reap-cli-contract-test PRIVATE /EHsc /std:c++20)
    endif()
    enable_testing()
    add_test(NAME rawr_reap_cli_contract COMMAND rawr-reap-cli-contract-test)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/reap_expert_layout_test.cpp" AND
   EXISTS "${CMAKE_SOURCE_DIR}/src/reap_expert_layout.hpp")
    add_executable(rawr-reap-expert-layout-test tests/reap_expert_layout_test.cpp)
    target_include_directories(rawr-reap-expert-layout-test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(rawr-reap-expert-layout-test PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(rawr-reap-expert-layout-test PRIVATE /EHsc /std:c++20)
    endif()
    enable_testing()
    add_test(NAME rawr_reap_expert_layout COMMAND rawr-reap-expert-layout-test)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/reap_execution_seal_test.cpp")
    add_executable(rawr-reap-execution-seal-test
        tests/reap_execution_seal_test.cpp
        src/deep2/MlaCertAuthority.cpp)
    target_include_directories(rawr-reap-execution-seal-test PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/deep2)
    target_compile_features(rawr-reap-execution-seal-test PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(rawr-reap-execution-seal-test PRIVATE /EHsc /std:c++20)
    endif()
    enable_testing()
    add_test(NAME rawr_reap_execution_seal COMMAND rawr-reap-execution-seal-test)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/reap_runtime_plan_test.cpp" AND
   TARGET deep2_engine_lib)
    add_executable(rawr-reap-runtime-plan-test
        tests/reap_runtime_plan_test.cpp)
    target_include_directories(rawr-reap-runtime-plan-test PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/include)
    target_link_libraries(rawr-reap-runtime-plan-test PRIVATE deep2_engine_lib)
    target_compile_features(rawr-reap-runtime-plan-test PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(rawr-reap-runtime-plan-test PRIVATE /EHsc /std:c++20)
    endif()
    enable_testing()
    add_test(NAME rawr_reap_runtime_plan COMMAND rawr-reap-runtime-plan-test)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/reap_autofit_policy_test.cpp")
    add_executable(rawr-reap-autofit-policy-test
        tests/reap_autofit_policy_test.cpp)
    target_include_directories(rawr-reap-autofit-policy-test PRIVATE
        ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(rawr-reap-autofit-policy-test PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(rawr-reap-autofit-policy-test PRIVATE /EHsc /W4 /std:c++20)
    else()
        target_compile_options(rawr-reap-autofit-policy-test PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME rawr_reap_autofit_policy COMMAND rawr-reap-autofit-policy-test)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/reap_autofit_ir_test.cpp")
    add_executable(rawr-reap-autofit-ir-test tests/reap_autofit_ir_test.cpp)
    target_include_directories(rawr-reap-autofit-ir-test PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(rawr-reap-autofit-ir-test PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(rawr-reap-autofit-ir-test PRIVATE /EHsc /W4 /std:c++20)
    else()
        target_compile_options(rawr-reap-autofit-ir-test PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME rawr_reap_autofit_ir COMMAND rawr-reap-autofit-ir-test)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/provider_acceptance_contract_test.cpp")
    add_executable(rawr-provider-acceptance-contract-test
        tests/provider_acceptance_contract_test.cpp)
    target_include_directories(rawr-provider-acceptance-contract-test PRIVATE
        ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(rawr-provider-acceptance-contract-test PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(rawr-provider-acceptance-contract-test PRIVATE /EHsc /W4 /std:c++20)
    else()
        target_compile_options(rawr-provider-acceptance-contract-test PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME rawr_provider_acceptance_contract
        COMMAND rawr-provider-acceptance-contract-test)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/tensor_residency_budget_test.cpp")
    add_executable(rawr-tensor-residency-budget-test
        tests/tensor_residency_budget_test.cpp)
    target_include_directories(rawr-tensor-residency-budget-test PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(rawr-tensor-residency-budget-test PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(rawr-tensor-residency-budget-test PRIVATE /EHsc /std:c++17)
    endif()
    enable_testing()
    add_test(NAME rawr_tensor_residency_budget
             COMMAND rawr-tensor-residency-budget-test)
endif()

# REAP inventory/planning and guarded candidate-rewrite surface.  The writer
# remains fail-closed behind the independent evidence gates and explicit
# authorization; source shards are never overwritten.
if(EXISTS "${CMAKE_SOURCE_DIR}/src/reap_cli.cpp")
    add_executable(rawr-reap src/reap_cli.cpp src/reap_cli_contract.cpp
        src/deep2/ReapMoETransformer.cpp)
    if(TARGET deep2_engine_lib)
        target_sources(rawr-reap PRIVATE src/reap/ReapRuntime.cpp)
        target_link_libraries(rawr-reap PRIVATE deep2_engine_lib)
        target_compile_definitions(rawr-reap PRIVATE RAWR_REAP_RUNTIME_AVAILABLE=1)
    else()
        # CPU-only REAP remains a real structural planner/transform executable.
        # CPU-only REAP remains a real structural planner/transform executable.
        # Runtime inference is intentionally absent unless the Vulkan-backed
        # Deep2 engine is built; the CLI reports that capability explicitly.
        target_compile_definitions(rawr-reap PRIVATE RAWR_REAP_RUNTIME_AVAILABLE=0)
    endif()
    target_include_directories(rawr-reap PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/tools)
    set_target_properties(rawr-reap PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
endif()

# REAP calibration is a source-backed prerequisite for any physical export.
# Keep it separate from the writer so calibration can be resumed and audited
# without granting the calibration process write access to source shards.
# Isolated operator replay: independent dequantize+dot reference vs captured
# GPU/CPU tensors, to separate kernel error from inherited input error.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/deep2_kernel_replay.cpp" AND TARGET deep2_engine_lib)
    add_executable(deep2_kernel_replay tools/deep2_kernel_replay.cpp)
    target_link_libraries(deep2_kernel_replay PRIVATE deep2_engine_lib)
    target_include_directories(deep2_kernel_replay PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include ${CMAKE_SOURCE_DIR}/3rdparty/ggml/src)
    set_target_properties(deep2_kernel_replay PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
endif()

# LTT direct tensor invocation: production Universal ingest + RuntimeGraph,
# deliberately serverless and dependency-free.  Keep this next to the other
# Deep2 acceptance probes so request admission/cancellation/resource cleanup
# exercise the same executor used by the product.
if(TARGET deep2_engine_lib)
    add_executable(ltt_tensor_invoke tools/ltt_tensor_invoke.cpp)
    # The direct LTT adapter owns the runtime-graph invocation boundary.  These
    # translation units are intentionally private to this probe because the
    # legacy engine library predates the request-scoped graph executor.
    target_sources(ltt_tensor_invoke PRIVATE
        src/deep2/runtime_graph_executor.cpp
        src/deep2/modelgenie/universal_gguf.cpp
        src/deep2/generic_vulkan_matmul.cpp
        src/deep2/op_linear.cpp
        src/deep2/quant_dot_dispatch.cpp
        src/vulkan_compute.cpp
        src/vulkan_compute_attn.cpp)
    target_link_libraries(ltt_tensor_invoke PRIVATE deep2_engine_lib)
    target_include_directories(ltt_tensor_invoke PRIVATE
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/src)
    set_target_properties(ltt_tensor_invoke PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
endif()
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/reap_calibrate_cli.cpp" AND
   TARGET deep2_engine_lib)
    add_executable(reap-calibrate tools/reap_calibrate_cli.cpp)
    target_link_libraries(reap-calibrate PRIVATE deep2_engine_lib bcrypt)
    target_include_directories(reap-calibrate PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/src/deep2)
    set_target_properties(reap-calibrate PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
endif()

# P2 lossless tile-reconstruction probe: streamed, block-aligned Q4_0 reads into
# a bounded scratch buffer, compared bitwise against whole-tensor dequantization.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/reap_tile_probe.cpp" AND TARGET deep2_engine_lib)
    add_executable(reap-tile-probe tools/reap_tile_probe.cpp)
    target_link_libraries(reap-tile-probe PRIVATE deep2_engine_lib)
    target_include_directories(reap-tile-probe PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/src)
    set_target_properties(reap-tile-probe PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
endif()

# P2-C expert FFN probe: reproduces one MoE expert with the engine's own GEMV
# kernels + SwiGLU, from mapped vs block-streamed Q4_0 slices, bitwise compared.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/reap_expert_probe.cpp" AND TARGET deep2_engine_lib)
    add_executable(reap-expert-probe tools/reap_expert_probe.cpp)
    target_link_libraries(reap-expert-probe PRIVATE deep2_engine_lib)
    target_include_directories(reap-expert-probe PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/src)
    set_target_properties(reap-expert-probe PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
endif()

# HEXMag live bridge: browser-style HTTPS retrieval is admitted through the
# existing REAP runtime plan and charges retained evidence through the same
# TensorResidencyCache byte budget.  This target is deliberately separate from
# the frozen product executable and never invokes the GGUF writer.
if(WIN32 AND EXISTS "${CMAKE_SOURCE_DIR}/src/hexmag/HexMagReapBridge.cpp" AND
   TARGET deep2_engine_lib)
    add_executable(hexmag-reap-live
        src/hexmag/hexmag_reap_live_cli.cpp
        src/hexmag/HexMagReapBridge.cpp)
    target_include_directories(hexmag-reap-live PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/src/deep2)
    target_link_libraries(hexmag-reap-live PRIVATE deep2_engine_lib winhttp bcrypt)
    target_compile_features(hexmag-reap-live PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(hexmag-reap-live PRIVATE /W4 /EHsc /std:c++20)
    endif()
    set_target_properties(hexmag-reap-live PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
    if(EXISTS "${CMAKE_SOURCE_DIR}/tests/hexmag_reap_live_test.cpp")
        add_executable(hexmag-reap-live-test
            tests/hexmag_reap_live_test.cpp
            src/hexmag/HexMagReapBridge.cpp)
        target_include_directories(hexmag-reap-live-test PRIVATE
            ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/include
            ${CMAKE_SOURCE_DIR}/src/deep2)
        target_link_libraries(hexmag-reap-live-test PRIVATE deep2_engine_lib winhttp bcrypt)
        target_compile_features(hexmag-reap-live-test PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(hexmag-reap-live-test PRIVATE /W4 /EHsc /std:c++20)
        endif()
        enable_testing()
        add_test(NAME hexmag_reap_live_fail_closed COMMAND hexmag-reap-live-test)
    endif()
endif()
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/reap_moe_transform_test.cpp")
    add_executable(reap-moe-transform-test
        tests/reap_moe_transform_test.cpp
        src/deep2/ReapMoETransformer.cpp)
    target_include_directories(reap-moe-transform-test PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/tools)
    target_compile_features(reap-moe-transform-test PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(reap-moe-transform-test PRIVATE /W4 /EHsc /std:c++20)
    endif()
    enable_testing()
    add_test(NAME reap_moe_transform COMMAND reap-moe-transform-test)
endif()
if(EXISTS "${CMAKE_SOURCE_DIR}/src/reap_corpus_cli.cpp")
    add_executable(rawr-reap-corpus src/reap_corpus_cli.cpp)
    # Corpus generation is intentionally isolated from the monolithic inference
    # library.  CanonicalTokenizer and the metadata-only GGUF loader are header
    # implemented; linking deep2_engine_lib here creates unnecessary rebuild
    # contention and can accidentally pull GPU execution into a read-only tool.
    target_link_libraries(rawr-reap-corpus PRIVATE bcrypt)
    target_include_directories(rawr-reap-corpus PRIVATE ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src/deep2)
    set_target_properties(rawr-reap-corpus PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/mla_lifecycle_test.cpp")
    add_executable(deep2_mla_lifecycle_test
        src/deep2/mla_lifecycle_test.cpp
        src/deep2/Deep2MlaLifecycleAdapter.cpp)
    target_include_directories(deep2_mla_lifecycle_test PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/deep2)
    target_compile_features(deep2_mla_lifecycle_test PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(deep2_mla_lifecycle_test PRIVATE /EHsc /std:c++20)
    endif()
    enable_testing()
    add_test(NAME deep2_mla_lifecycle_test COMMAND deep2_mla_lifecycle_test)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/src/reap_writer_cli.cpp" AND EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/ReapWriter.cpp")
    add_executable(rawr-reap-writer src/reap_writer_cli.cpp src/deep2/ReapWriter.cpp
        src/deep2/ReapMoETransformer.cpp)
    target_include_directories(rawr-reap-writer PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/tools)
    target_compile_features(rawr-reap-writer PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(rawr-reap-writer PRIVATE /EHsc /std:c++20)
    endif()
    set_target_properties(rawr-reap-writer PROPERTIES RUNTIME_OUTPUT_DIRECTORY
        "${CMAKE_BINARY_DIR}/bin-msvc")
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tools/reap_gguf_independent_reader_test.cpp")
    add_executable(reap_gguf_independent_reader_test
        tools/reap_gguf_independent_reader_test.cpp)
    target_include_directories(reap_gguf_independent_reader_test PRIVATE
        ${CMAKE_SOURCE_DIR}/tools)
    target_compile_features(reap_gguf_independent_reader_test PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(reap_gguf_independent_reader_test PRIVATE /EHsc /std:c++20)
    endif()
    add_test(NAME reap_gguf_independent_reader_test
        COMMAND reap_gguf_independent_reader_test)
endif()
if(EXISTS "${CMAKE_SOURCE_DIR}/src/reap_mask_cli.cpp")
  add_executable(rawr-reap-mask src/reap_mask_cli.cpp)
  target_link_libraries(rawr-reap-mask PRIVATE bcrypt)
  set_target_properties(rawr-reap-mask PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-msvc")
endif()
if(EXISTS "${CMAKE_SOURCE_DIR}/src/reap_replay_cli.cpp" AND TARGET deep2_engine_lib)
  add_executable(rawr-reap-replay src/reap_replay_cli.cpp)
  target_link_libraries(rawr-reap-replay PRIVATE deep2_engine_lib)
  target_include_directories(rawr-reap-replay PRIVATE ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/src/deep2 ${CMAKE_SOURCE_DIR}/include)
  set_target_properties(rawr-reap-replay PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
endif()

# REAP structural floor auditor â?" standalone C++20, no third-party dependencies.
# Reads a TSV tensor inventory (exported from existing GGUFLoader) and computes
# structural size bounds. Fail-closed: never authorizes a rewrite.
if(EXISTS "${CMAKE_SOURCE_DIR}/src/reap/reap_floor.cpp")
    add_executable(reap-floor-audit src/reap/reap_floor.cpp)
    target_compile_features(reap-floor-audit PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(reap-floor-audit PRIVATE /W4 /EHsc /std:c++20)
    else()
        target_compile_options(reap-floor-audit PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    set_target_properties(reap-floor-audit PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-msvc")
    enable_testing()
    add_test(NAME reap-floor-audit-smoke COMMAND reap-floor-audit "${CMAKE_SOURCE_DIR}/tests/reap_floor_synthetic.tsv" 30 8)
endif()

# Fail-closed admission publisher: only writes EvaluateAdmission schema files
# when source calibration/selection receipts already carry true gates.
if(EXISTS "${CMAKE_SOURCE_DIR}/src/reap/reap_publish_admission.cpp")
    add_executable(reap-publish-admission src/reap/reap_publish_admission.cpp)
    target_compile_features(reap-publish-admission PRIVATE cxx_std_20)
    target_include_directories(reap-publish-admission PRIVATE
        ${CMAKE_SOURCE_DIR}/src/reap ${CMAKE_SOURCE_DIR}/include)
    if(TARGET nlohmann_json)
        target_link_libraries(reap-publish-admission PRIVATE nlohmann_json)
    endif()
    if(MSVC)
        target_compile_options(reap-publish-admission PRIVATE /W4 /EHsc /std:c++20)
    endif()
    set_target_properties(reap-publish-admission PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-msvc")
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/src/reap/reap_reference_receipt.cpp")
    add_executable(reap-reference-receipt src/reap/reap_reference_receipt.cpp)
    target_compile_features(reap-reference-receipt PRIVATE cxx_std_20)
    target_link_libraries(reap-reference-receipt PRIVATE bcrypt)
    if(MSVC)
        target_compile_options(reap-reference-receipt PRIVATE /W4 /EHsc /std:c++20)
    endif()
    set_target_properties(reap-reference-receipt PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-msvc")
endif()

# REAP independent reference extractor â?" standalone C++20, no GGUFLoader dependency.
# Parses GGUF v3 shard manually and extracts packed expert slices using an
# independently implemented stride calculation. Used to certify the production
# writer byte-for-byte.
if(EXISTS "${CMAKE_SOURCE_DIR}/src/reap/reap_ref_extract.cpp")
    add_executable(reap-ref-extract src/reap/reap_ref_extract.cpp)
    target_compile_features(reap-ref-extract PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(reap-ref-extract PRIVATE /W4 /EHsc /std:c++20)
    else()
        target_compile_options(reap-ref-extract PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    set_target_properties(reap-ref-extract PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-msvc")
endif()

# REAP tensor name enumerator â?" uses existing GGUFLoader to list tensor names
# and geometry from a shard. Metadata-only: no tensor payloads read.
if(EXISTS "${CMAKE_SOURCE_DIR}/src/reap/reap_tensor_enum.cpp")
    add_executable(reap-tensor-enum src/reap/reap_tensor_enum.cpp)
    target_link_libraries(reap-tensor-enum PRIVATE deep2_engine_lib)
    target_include_directories(reap-tensor-enum PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src/deep2)
    target_compile_features(reap-tensor-enum PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(reap-tensor-enum PRIVATE /W4 /EHsc /std:c++20)
    else()
        target_compile_options(reap-tensor-enum PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    set_target_properties(reap-tensor-enum PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-msvc")
endif()

# REAP writer/reference byte-parity certification test.
if(EXISTS "${CMAKE_SOURCE_DIR}/src/reap/reap_cert_parity.cpp")
    add_executable(reap-cert-parity src/reap/reap_cert_parity.cpp)
    target_link_libraries(reap-cert-parity PRIVATE deep2_engine_lib)
    target_include_directories(reap-cert-parity PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src/deep2)
    target_compile_features(reap-cert-parity PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(reap-cert-parity PRIVATE /W4 /EHsc /std:c++20)
    else()
        target_compile_options(reap-cert-parity PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    set_target_properties(reap-cert-parity PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-msvc")
endif()

# REAP tokenizer metadata inspector â?" uses existing GGUFLoader to read
# tokenizer metadata keys from a GGUF shard.
if(EXISTS "${CMAKE_SOURCE_DIR}/src/reap/reap_tok_inspect.cpp")
    add_executable(reap-tok-inspect src/reap/reap_tok_inspect.cpp)
    target_link_libraries(reap-tok-inspect PRIVATE deep2_engine_lib)
    target_include_directories(reap-tok-inspect PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src/deep2)
    target_compile_features(reap-tok-inspect PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(reap-tok-inspect PRIVATE /W4 /EHsc /std:c++20)
    else()
        target_compile_options(reap-tok-inspect PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    set_target_properties(reap-tok-inspect PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-msvc")
endif()

# CPU engine E2E test â?" links against all required GGML components via deep2_engine_lib
if(EXISTS "${CMAKE_SOURCE_DIR}/build_ide/cpu_engine_e2e.cpp")
    add_executable(cpu_engine_e2e
        build_ide/cpu_engine_e2e.cpp
        # The test constructs the concrete engine directly.  Keep its
        # implementation in this target instead of relying on the abstract
        # interface being pulled in by deep2_engine_lib.
        src/cpu_inference_engine_impl.cpp
    )
    target_link_libraries(cpu_engine_e2e PRIVATE deep2_engine_lib ggml-base ggml-cpu advapi32)
    target_include_directories(cpu_engine_e2e PRIVATE
        ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/3rdparty/ggml/include)
    target_compile_features(cpu_engine_e2e PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(cpu_engine_e2e PRIVATE /W4 /EHsc /std:c++20)
    else()
        target_compile_options(cpu_engine_e2e PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    set_target_properties(cpu_engine_e2e PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-msvc")
endif()

# ============================================================================
# Final Project Summary
# ============================================================================
# ============================================================================
message(STATUS "========================================")
message(STATUS "RawrXD Project Configuration Summary")
message(STATUS "========================================")
# ... (summary messages)


# ============================================================
# Qt availability summary (RAWRXD_GITHUB_CONTROL_LOOP_001)
# Qt-dependent targets excluded from a native build are REPORTED here.
# They are never silently claimed as configured, built, or tested.
# ============================================================

# ============================================================
# PRODUCTION HARDENING - RawrXD Security Library
# ============================================================
# Dependency-free (C++20 standard library only, NO Qt) so that every target in
# this tree - including the native, Qt-free engines - can link it, and so the
# security guarantees are testable in the narrowest possible toolchain.
#
#   rawrxd_security: input validation boundary, secure memory, crash containment
#
# These components are the executable form of PRODUCTION_HARDENING.md.
option(RAWRXD_BUILD_SECURITY_LIB "Build the rawrxd_security hardening library" ON)

if(RAWRXD_BUILD_SECURITY_LIB)
    set(RAWRXD_SECURITY_SOURCES
        src/utils/input_sanitizer.cpp
        src/utils/secure_buffer.cpp
        src/utils/crash_handler.cpp
    )
    set(RAWRXD_SECURITY_HEADERS
        include/input_sanitizer.h
        include/secure_buffer.h
        include/crash_handler.h
    )

    # Every source is verified to exist: a missing hardening component must fail
    # configure loudly rather than silently producing an incomplete lib.
    foreach(_src IN LISTS RAWRXD_SECURITY_SOURCES RAWRXD_SECURITY_HEADERS)
        if(NOT EXISTS "${CMAKE_SOURCE_DIR}/${_src}")
            message(FATAL_ERROR
                "rawrxd_security requires '${_src}', which is missing. "
                "The hardening library must not be built partially.")
        endif()
    endforeach()

    add_library(rawrxd_security STATIC ${RAWRXD_SECURITY_SOURCES} ${RAWRXD_SECURITY_HEADERS})
    add_library(RawrXD::security ALIAS rawrxd_security)

    target_include_directories(rawrxd_security PUBLIC ${CMAKE_SOURCE_DIR}/include)
    # Also expose src/_utils for internal headers that may live beside sources.
    target_include_directories(rawrxd_security PRIVATE ${CMAKE_SOURCE_DIR}/src/utils)

    set_target_properties(rawrxd_security PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        POSITION_INDEPENDENT_CODE ON
        DEBUG_POSTFIX ""
    )

    if(MSVC)
        # /W4 is the floor for the security library, and warnings are errors:
        # hardening code that cannot be audited cleanly is not hardened.
        target_compile_options(rawrxd_security PRIVATE /W4 /WX /permissive- /EHsc)
        target_link_libraries(rawrxd_security PUBLIC dbghelp bcrypt)
    else()
        target_compile_options(rawrxd_security PRIVATE -Wall -Wextra -Wpedantic -Werror)
        if(WIN32)
            target_link_libraries(rawrxd_security PUBLIC dbghelp bcrypt)
        endif()
    endif()

    list(LENGTH RAWRXD_SECURITY_SOURCES _sec_src_count)
    message(STATUS "rawrxd_security: hardening library ENABLED (${_sec_src_count} sources)")

    # ---- Hardening test suite (dependency-free: no Qt required) -----------
    if(RAWRXD_BUILD_TESTS)
        set(RAWRXD_HARDENING_TEST_SOURCES
            tests/test_harness.h
            tests/test_input_sanitizer.cpp
            tests/test_crash_resilience.cpp
            tests/main_hardening_tests.cpp
        )
        foreach(_t IN LISTS RAWRXD_HARDENING_TEST_SOURCES)
            if(NOT EXISTS "${CMAKE_SOURCE_DIR}/${_t}")
                message(FATAL_ERROR "Hardening test suite requires '${_t}'")
            endif()
        endforeach()

        add_executable(rawrxd_hardening_tests ${RAWRXD_HARDENING_TEST_SOURCES})
        target_link_libraries(rawrxd_hardening_tests PRIVATE rawrxd_security)

        set_target_properties(rawrxd_hardening_tests PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
            CXX_STANDARD 20
            CXX_STANDARD_REQUIRED ON
        )

        # Enable CTest so `ctest` discovers the hardening suite.
        enable_testing()
        add_test(NAME hardening_security COMMAND rawrxd_hardening_tests)
        set_tests_properties(hardening_security PROPERTIES
            LABELS "security;hardening"
            TIMEOUT 300
        )
        message(STATUS "rawrxd_hardening_tests: registered with CTest (run: ctest -L security)")
    endif()

    # ---- Loader integration tests (needs the Vulkan SDK) ----------------
    # Separate from the suite above on purpose: the security suite is
    # dependency-free and CI-runnable anywhere, while these tests link the real
    # GGUFLoader + vocab resolver + Vulkan headers to prove the validation
    # boundary actually changes runtime behaviour at the model-load call site.
    if(RAWRXD_BUILD_TESTS AND ENABLE_VULKAN
       AND EXISTS "${CMAKE_SOURCE_DIR}/src/gguf_loader.cpp"
       AND EXISTS "${CMAKE_SOURCE_DIR}/src/gguf_vocab_resolver.cpp"
       AND EXISTS "${CMAKE_SOURCE_DIR}/tests/test_gguf_loader_hardening.cpp")
        add_executable(rawrxd_loader_hardening_tests
            tests/test_harness.h
            tests/test_input_sanitizer.cpp
            tests/test_gguf_loader_hardening.cpp
            tests/test_crash_resilience.cpp
            tests/main_hardening_tests.cpp
            src/gguf_loader.cpp
            src/gguf_vocab_resolver.cpp
            src/codec/compression_core.cpp
        )
        target_include_directories(rawrxd_loader_hardening_tests PRIVATE
            ${CMAKE_SOURCE_DIR}/include
            ${CMAKE_SOURCE_DIR}/src
            ${CMAKE_SOURCE_DIR}/src/utils)
        # Reuse the hardening library's own sources rather than guessing at
        # which of them gguf_loader.cpp needs.
        target_link_libraries(rawrxd_loader_hardening_tests PRIVATE rawrxd_security)
        if(Vulkan_FOUND)
            target_link_libraries(rawrxd_loader_hardening_tests PRIVATE Vulkan::Vulkan)
        endif()
        set_target_properties(rawrxd_loader_hardening_tests PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests"
            CXX_STANDARD 20
            CXX_STANDARD_REQUIRED ON
        )
        add_test(NAME hardening_model_loader COMMAND rawrxd_loader_hardening_tests)
        set_tests_properties(hardening_model_loader PROPERTIES
            LABELS "security;hardening;models"
            TIMEOUT 300
        )
        message(STATUS "rawrxd_loader_hardening_tests: loader integration tests registered with CTest")
    endif()
else()
    add_compile_definitions(RAWRXD_SECURITY_DISABLED=1)
    message(WARNING "rawrxd_security DISABLED: input validation and crash containment "
                    "will NOT be linked. Do not ship this configuration.")
endif()

# ============================================================
# HEADLESS DEEP2 INFERENCE TEST
# ============================================================
if(EXISTS "${CMAKE_SOURCE_DIR}/test_deep2_inference.cpp" AND TARGET deep2_engine_lib)
    add_executable(test_deep2_inference test_deep2_inference.cpp)
    target_include_directories(test_deep2_inference PRIVATE
        "${CMAKE_SOURCE_DIR}/include"
        "${CMAKE_SOURCE_DIR}/src"
        "${CMAKE_SOURCE_DIR}/src/deep2")
    target_link_libraries(test_deep2_inference PRIVATE deep2_engine_lib ggml_interface rawrxd_agentic_backend rawrxd_security snap_process_guard)
    target_compile_options(test_deep2_inference PRIVATE /EHsc /std:c++20 $<$<CONFIG:Release>:/O2>)
    set_target_properties(test_deep2_inference PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    message(STATUS "test_deep2_inference enabled (headless Deep2 inference harness)")
else()
    message(STATUS "test_deep2_inference EXCLUDED: source or deep2_engine_lib unavailable")
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2_attention_geometry_nan_regression.cpp" AND TARGET deep2_engine_lib)
    add_executable(deep2_attention_geometry_nan_regression
        tests/deep2_attention_geometry_nan_regression.cpp)
    target_include_directories(deep2_attention_geometry_nan_regression PRIVATE
        ${CMAKE_SOURCE_DIR}/src/deep2 ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(deep2_attention_geometry_nan_regression PRIVATE deep2_engine_lib)
    target_compile_features(deep2_attention_geometry_nan_regression PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(deep2_attention_geometry_nan_regression PRIVATE /EHsc)
        target_compile_definitions(deep2_attention_geometry_nan_regression PRIVATE
            NOMINMAX _CRT_SECURE_NO_WARNINGS)
    endif()
    set_target_properties(deep2_attention_geometry_nan_regression PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests/$<CONFIG>")
    add_test(NAME deep2_attention_geometry_nan_regression
        COMMAND deep2_attention_geometry_nan_regression)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2_persistent_kv_smoke.cpp" AND TARGET deep2_engine_lib)
    add_executable(deep2_persistent_kv_smoke
        tests/deep2_persistent_kv_smoke.cpp)
    target_include_directories(deep2_persistent_kv_smoke PRIVATE
        ${CMAKE_SOURCE_DIR}/src/deep2 ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(deep2_persistent_kv_smoke PRIVATE deep2_engine_lib)
    target_compile_features(deep2_persistent_kv_smoke PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(deep2_persistent_kv_smoke PRIVATE /EHsc)
        target_compile_definitions(deep2_persistent_kv_smoke PRIVATE
            NOMINMAX _CRT_SECURE_NO_WARNINGS)
    endif()
    set_target_properties(deep2_persistent_kv_smoke PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests/$<CONFIG>")
    add_test(NAME deep2_persistent_kv_smoke
        COMMAND deep2_persistent_kv_smoke)
    set_tests_properties(deep2_persistent_kv_smoke PROPERTIES
        TIMEOUT 60
        SKIP_RETURN_CODE 77)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2_multitoken_decode_parity.cpp" AND TARGET deep2_engine_lib)
    add_executable(deep2_multitoken_decode_parity
        tests/deep2_multitoken_decode_parity.cpp)
    target_include_directories(deep2_multitoken_decode_parity PRIVATE
        ${CMAKE_SOURCE_DIR}/src/deep2 ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(deep2_multitoken_decode_parity PRIVATE deep2_engine_lib)
    target_compile_features(deep2_multitoken_decode_parity PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(deep2_multitoken_decode_parity PRIVATE /EHsc)
        target_compile_definitions(deep2_multitoken_decode_parity PRIVATE
            NOMINMAX _CRT_SECURE_NO_WARNINGS)
    endif()
    set_target_properties(deep2_multitoken_decode_parity PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests/$<CONFIG>")
    add_test(NAME deep2_multitoken_decode_parity
        COMMAND deep2_multitoken_decode_parity)
    set_tests_properties(deep2_multitoken_decode_parity PROPERTIES
        SKIP_RETURN_CODE 77
        TIMEOUT 300)
endif()

# N02 numerical correctness (tip Deep2Engine + real GGUF; CERTIFIED=0).
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2_n02_numerical_correctness.cpp" AND TARGET deep2_engine_lib)
    add_executable(deep2_n02_numerical_correctness
        tests/deep2_n02_numerical_correctness.cpp)
    target_include_directories(deep2_n02_numerical_correctness PRIVATE
        ${CMAKE_SOURCE_DIR}/src/deep2 ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(deep2_n02_numerical_correctness PRIVATE deep2_engine_lib)
    target_compile_features(deep2_n02_numerical_correctness PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(deep2_n02_numerical_correctness PRIVATE /EHsc)
        target_compile_definitions(deep2_n02_numerical_correctness PRIVATE
            NOMINMAX _CRT_SECURE_NO_WARNINGS)
    endif()
    set_target_properties(deep2_n02_numerical_correctness PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests/$<CONFIG>")
endif()

# N03 session isolation (â?¥2 Deep2Engine instances; CERTIFIED=0).
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2_n03_session_isolation.cpp" AND TARGET deep2_engine_lib)
    add_executable(deep2_n03_session_isolation
        tests/deep2_n03_session_isolation.cpp)
    target_include_directories(deep2_n03_session_isolation PRIVATE
        ${CMAKE_SOURCE_DIR}/src/deep2 ${CMAKE_SOURCE_DIR}/src)
    target_link_libraries(deep2_n03_session_isolation PRIVATE deep2_engine_lib)
    target_compile_features(deep2_n03_session_isolation PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(deep2_n03_session_isolation PRIVATE /EHsc)
        target_compile_definitions(deep2_n03_session_isolation PRIVATE
            NOMINMAX _CRT_SECURE_NO_WARNINGS)
    endif()
    set_target_properties(deep2_n03_session_isolation PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests/$<CONFIG>")
endif()

# ============================================================
# DEEP2 ASYNC WEIGHT STREAMER CONTRACT TEST
# ============================================================
# This target exercises the scheduler and its fail-closed ticket/lifetime
# contract without requiring a Vulkan device.  The production adapter still
# has to provide the real queue submission and timeline wait callbacks.
option(DEEP2_BUILD_STREAMER_TEST
       "Build the fail-closed asynchronous weight streamer contract test" OFF)
if(DEEP2_BUILD_STREAMER_TEST)
    enable_testing()
    add_executable(deep2_weight_streamer_test
        tests/deep2_weight_streamer_test.cpp
        tests/stream_transfer_emit_compile.cpp
        src/deep2/VulkanWeightStreamer.cpp)
    target_include_directories(deep2_weight_streamer_test PRIVATE
        "${CMAKE_SOURCE_DIR}/src")
    set_target_properties(deep2_weight_streamer_test PROPERTIES
        CXX_STANDARD 20
        CXX_STANDARD_REQUIRED ON
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    add_test(NAME deep2_weight_streamer_contract
             COMMAND deep2_weight_streamer_test)
    set_tests_properties(deep2_weight_streamer_contract PROPERTIES
        LABELS "deep2;streaming;contract"
        TIMEOUT 60)
endif()

# ============================================================
# CPACK - PACKAGE GENERATION
# ============================================================
option(RAWRXD_ENABLE_PACKAGING "Enable CPack packaging (ZIP, NSIS, etc.)" OFF)

if(RAWRXD_ENABLE_PACKAGING)
    # Package metadata
    set(CPACK_PACKAGE_NAME "RawrXD")
    set(CPACK_PACKAGE_VERSION ${PROJECT_VERSION})
    set(CPACK_PACKAGE_VERSION_MAJOR ${PROJECT_VERSION_MAJOR})
    set(CPACK_PACKAGE_VERSION_MINOR ${PROJECT_VERSION_MINOR})
    set(CPACK_PACKAGE_VERSION_PATCH ${PROJECT_VERSION_PATCH})
    set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "RawrXD - AI-Native Autonomous IDE")
    set(CPACK_PACKAGE_VENDOR "RawrXD Project")
    set(CPACK_PACKAGE_CONTACT "https://github.com/ItsMehRAWRXD/RawrXD")
    set(CPACK_PACKAGE_DESCRIPTION_FILE "${CMAKE_SOURCE_DIR}/README.md")
    set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_SOURCE_DIR}/LICENSE")
    set(CPACK_RESOURCE_FILE_README "${CMAKE_SOURCE_DIR}/README.md")

    # Windows ZIP package
    set(CPACK_GENERATOR "ZIP")
    set(CPACK_ZIP_COMPRESSION "ZSTD")

    # NSIS installer (if NSIS is available)
    find_program(MAKENSIS_EXE makensis)
    if(MAKENSIS_EXE)
        list(APPEND CPACK_GENERATOR "NSIS")
        set(CPACK_NSIS_INSTALL_ROOT "$PROGRAMFILES64/RawrXD")
        set(CPACK_NSIS_MODIFY_PATH ON)
        set(CPACK_NSIS_DISPLAY_NAME "RawrXD ${PROJECT_VERSION}")
        set(CPACK_NSIS_HELP_LINK "https://github.com/ItsMehRAWRXD/RawrXD")
        set(CPACK_NSIS_URL_INFO_ABOUT "https://github.com/ItsMehRAWRXD/RawrXD")
        set(CPACK_NSIS_CONTACT "RawrXD Project")
        set(CPACK_NSIS_INSTALLED_ICON_NAME "bin/RawrXD-Chromatic.exe")
        set(CPACK_NSIS_MUI_ICON "${CMAKE_SOURCE_DIR}/assets/icon.ico")
        set(CPACK_NSIS_MUI_UNIICON "${CMAKE_SOURCE_DIR}/assets/icon.ico")
    endif()

    # Package components
    set(CPACK_COMPONENTS_ALL "Runtime;Development;Documentation")
    set(CPACK_COMPONENT_RUNTIME_DISPLAY_NAME "Runtime")
    set(CPACK_COMPONENT_RUNTIME_DESCRIPTION "RawrXD runtime binaries")
    set(CPACK_COMPONENT_DEVELOPMENT_DISPLAY_NAME "Development")
    set(CPACK_COMPONENT_DEVELOPMENT_DESCRIPTION "Headers and libraries for development")
    set(CPACK_COMPONENT_DOCUMENTATION_DISPLAY_NAME "Documentation")
    set(CPACK_COMPONENT_DOCUMENTATION_DESCRIPTION "Documentation and examples")

    # Include files for packaging
    install(DIRECTORY "${CMAKE_BINARY_DIR}/bin/" DESTINATION "bin" COMPONENT Runtime)
    install(DIRECTORY "${CMAKE_SOURCE_DIR}/include/" DESTINATION "include" COMPONENT Development)
    install(FILES "${CMAKE_SOURCE_DIR}/README.md" "${CMAKE_SOURCE_DIR}/LICENSE" DESTINATION "." COMPONENT Documentation)

    include(CPack)
    message(STATUS "CPack packaging enabled: ${CPACK_GENERATOR}")
endif()

# ============================================================================
# RawrXD Sovereign Toolchain - Cross-platform binary emitters and Phase 2 linker
# ============================================================================

# ---- sovereign_emit_formats: PE64 / ELF64 / Mach-O 64 minimal image composers ----
add_library(sovereign_emit_formats STATIC
  src/sovereign/sovereign_emit_formats.cpp
)
target_include_directories(sovereign_emit_formats PRIVATE
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/include/rawrxd
)
target_compile_features(sovereign_emit_formats PRIVATE cxx_std_20)

# ---- sovereign_lab_blob_io: COFF/ELF64 section extraction ----
add_library(sovereign_lab_blob_io STATIC
  src/sovereign/sovereign_lab_blob_io.cpp
)
target_include_directories(sovereign_lab_blob_io PRIVATE
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/include/rawrxd
)
target_compile_features(sovereign_lab_blob_io PRIVATE cxx_std_20)

# ---- rawrxd_link: Phase 2 PE/COFF linker (from scratch) ----
add_executable(rawrxd_link
  src/toolchain/linker/main.c
  src/toolchain/linker/coff_reader.c
  src/toolchain/linker/section_merge.c
  src/toolchain/linker/reloc_resolver.c
  src/toolchain/linker/pe_writer.c
  src/toolchain/linker/entry_stub.c
)
target_include_directories(rawrxd_link PRIVATE
  ${CMAKE_SOURCE_DIR}/src/toolchain/linker
)
if(WIN32)
  target_link_libraries(rawrxd_link PRIVATE kernel32)
endif()

# ---- rawrxd_check: COFF/PE diagnostic utility ----
add_executable(rawrxd_check
  src/toolchain/linker/rawrxd_check.c
  src/toolchain/linker/coff_reader.c
  src/toolchain/linker/elf_reader.c
  src/toolchain/linker/mach_o_reader.c
)
target_include_directories(rawrxd_check PRIVATE
  ${CMAKE_SOURCE_DIR}/src/toolchain/linker
)
if(WIN32)
  target_link_libraries(rawrxd_check PRIVATE kernel32)
endif()

# ---- test_sovereign_compose_lab: tri-format compose validation ----
add_executable(test_sovereign_compose_lab
  tests/sovereign_compose/test_sovereign_compose_lab.cpp
)
target_include_directories(test_sovereign_compose_lab PRIVATE
  ${CMAKE_SOURCE_DIR}/include
  ${CMAKE_SOURCE_DIR}/include/rawrxd
)
target_compile_features(test_sovereign_compose_lab PRIVATE cxx_std_20)
target_link_libraries(test_sovereign_compose_lab PRIVATE sovereign_emit_formats)

  # Q4_0 GPU Parity Test - standalone validation of GGML type 2 (Q4_0) format
  # through the active Deep2 Vulkan backend. Tests dequantization reference
  # accuracy and GPU GEMV dispatch across column counts 32, 64, 96, 2048.
  if(EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/q4_0_gpu_parity_test.cpp")
      add_executable(q4_0_gpu_parity_test
          src/deep2/q4_0_gpu_parity_test.cpp
      )
      target_include_directories(q4_0_gpu_parity_test PRIVATE
          ${CMAKE_SOURCE_DIR}/src
          ${CMAKE_SOURCE_DIR}
      )
      target_link_libraries(q4_0_gpu_parity_test PRIVATE
            rawrxd_gpu_compute
            deep2_engine_lib
          Vulkan::Vulkan
      )
      target_compile_features(q4_0_gpu_parity_test PRIVATE cxx_std_20)
      if(MSVC)
          target_compile_options(q4_0_gpu_parity_test PRIVATE /EHsc $<$<CONFIG:Release>:/O2>)
      else()
          target_compile_options(q4_0_gpu_parity_test PRIVATE -fexceptions $<$<CONFIG:Release>:-O2>)
      endif()
      set_target_properties(q4_0_gpu_parity_test PROPERTIES
          RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
      add_test(NAME q4_0_gpu_parity_test
          COMMAND q4_0_gpu_parity_test)
      message(STATUS "q4_0_gpu_parity_test enabled (Q4_0 GPU parity validation)")
  endif()

  # Production-path Q5_K stress harness. It calls the same Deep2 Vulkan
  # DispatchGemvQuant(type=13) entry used by Kimi, and compares each result
  # against ggml's independent Q5_K dequantizer before repeating dispatches.
  if(EXISTS "${CMAKE_SOURCE_DIR}/src/deep2/q5k_gpu_stress.cpp")
      add_executable(deep2_q5k_gpu_stress
          src/deep2/q5k_gpu_stress.cpp
          # DispatchGemvQuant shares the production VulkanCompute object,
          # which has real GenericVulkan router/expert references.
          src/deep2/generic_vulkan_matmul.cpp
          # VulkanCompute references Deep2::MoEPlaceLive(); provide the real
          # definition instead of leaving an unresolved external.
          src/deep2/MoEPlaceLiveCounters.cpp)
      target_include_directories(deep2_q5k_gpu_stress PRIVATE
          ${CMAKE_SOURCE_DIR}/src
          ${CMAKE_SOURCE_DIR}
          ${CMAKE_SOURCE_DIR}/3rdparty/ggml/src)
      target_link_libraries(deep2_q5k_gpu_stress PRIVATE
          rawrxd_gpu_compute
          Vulkan::Vulkan)
      target_compile_features(deep2_q5k_gpu_stress PRIVATE cxx_std_20)
      if(MSVC)
          target_compile_options(deep2_q5k_gpu_stress PRIVATE /EHsc $<$<CONFIG:Release>:/O2>)
      endif()
      set_target_properties(deep2_q5k_gpu_stress PROPERTIES
          RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
      add_test(NAME deep2_q5k_gpu_stress COMMAND deep2_q5k_gpu_stress 1)
      message(STATUS "deep2_q5k_gpu_stress enabled (production Q5_K DispatchGemvQuant)")
  endif()

# ============================================================================

# ============================================================================
# Qt-free native agent acceptance smoke (Sprint 5/7)
# ============================================================================
add_executable(agent_acceptance_smoke tools/agent_acceptance_smoke.cpp)
target_include_directories(agent_acceptance_smoke PRIVATE
    ${CMAKE_SOURCE_DIR}/src
    ${CMAKE_SOURCE_DIR}/include)
set_target_properties(agent_acceptance_smoke PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
add_test(NAME agent_acceptance_smoke_negative COMMAND agent_acceptance_smoke)
add_test(NAME agent_acceptance_smoke_positive COMMAND agent_acceptance_smoke --positive)
message(STATUS "agent_acceptance_smoke enabled (Qt-free native acceptance)")

# LogicalArena100x: content-addressed 100:1 logical-to-physical arena with
# A/B ping-pong metadata persistence. Dependency-free C++20, no Qt/Vulkan.
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/logical_arena_100x_test.cpp")
    add_executable(logical_arena_100x_test tests/logical_arena_100x_test.cpp)
    target_include_directories(logical_arena_100x_test PRIVATE
        ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(logical_arena_100x_test PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(logical_arena_100x_test PRIVATE /EHsc /std:c++20 /W4 /WX)
    else()
        # Root CMakeLists passes several GCC-only warning flags globally (e.g.
        # -fstack-clash-protection, -Wstringop-overflow, -Walloc-zero, etc.).
        # Clang/LLVM-MinGW does not recognize them; suppress unknown-warning-option
        # diagnostics so -Werror doesn't turn them into hard errors on this target.
        target_compile_options(logical_arena_100x_test PRIVATE
            -std=c++20 -Wall -Wextra -Wpedantic -Werror
            -Wno-unknown-warning-option
            -Wno-unused-command-line-argument
        )
    endif()
    target_compile_definitions(logical_arena_100x_test PRIVATE NOMINMAX _CRT_SECURE_NO_WARNINGS)
    set_target_properties(logical_arena_100x_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    enable_testing()
    add_test(NAME logical_arena_100x COMMAND logical_arena_100x_test)
    set_tests_properties(logical_arena_100x PROPERTIES TIMEOUT 120)
    message(STATUS "logical_arena_100x_test enabled (content-addressed 100:1 arena)")
endif()

# FG071/FG072: Integrated Swarm Coordinator -> RAMF certification.
# Exercises mirror failover, A/B commit, iterative DFS, residency budget,
# and end-to-end integration. Dependency-free C++17, no Qt/Vulkan.
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/fg071_integration_test.cpp")
    add_executable(fg071_integration_test tests/fg071_integration_test.cpp)
    target_include_directories(fg071_integration_test PRIVATE
        ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(fg071_integration_test PRIVATE cxx_std_17)
    if(MSVC)
        target_compile_options(fg071_integration_test PRIVATE /EHsc /std:c++17 /W4 /WX)
    else()
        target_compile_options(fg071_integration_test PRIVATE
            -std=c++17 -Wall -Wextra -Wpedantic -Werror
            -Wno-unknown-warning-option
            -Wno-unused-command-line-argument
        )
    endif()
    target_compile_definitions(fg071_integration_test PRIVATE NOMINMAX _CRT_SECURE_NO_WARNINGS)
    set_target_properties(fg071_integration_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/tests")
    add_test(NAME fg071_integration COMMAND fg071_integration_test)
    set_tests_properties(fg071_integration PROPERTIES TIMEOUT 120)
    message(STATUS "fg071_integration_test enabled (Swarm Coordinator -> RAMF certification)")
endif()

# Real Ollama tool-execution acceptance: drives the production OllamaBackend
# against a live server, executes the model-emitted tool through the production
# workspace registry, and resumes inference with the real observation.
if(TARGET rawrxd_agentic_backend AND EXISTS "${CMAKE_SOURCE_DIR}/tools/agent_tool_exec_smoke.cpp")
    add_executable(agent_tool_exec_smoke tools/agent_tool_exec_smoke.cpp)
    target_link_libraries(agent_tool_exec_smoke PRIVATE rawrxd_agentic_backend)
    target_include_directories(agent_tool_exec_smoke PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include)
    target_compile_features(agent_tool_exec_smoke PRIVATE cxx_std_20)
    if(MSVC)
        target_compile_options(agent_tool_exec_smoke PRIVATE /EHsc /std:c++20 /utf-8)
        target_compile_definitions(agent_tool_exec_smoke PRIVATE
            NOMINMAX _WIN32_WINNT=0x0A00 _CRT_SECURE_NO_WARNINGS)
    else()
        target_compile_options(agent_tool_exec_smoke PRIVATE -std=c++20 -fexceptions)
    endif()
    set_target_properties(agent_tool_exec_smoke PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
    # Ollama-gated: skips (does not fake-pass) when no live server is present.
    add_test(NAME agent_tool_exec_smoke
             COMMAND agent_tool_exec_smoke qwen3:8b . http://127.0.0.1:11434)
    set_tests_properties(agent_tool_exec_smoke PROPERTIES
        LABELS "ollama;agentic"
        ENVIRONMENT "RAWRXD_TOOL_EXEC_SKIP_IF_UNREACHABLE=1;RAWRXD_OLLAMA_KEEP_ALIVE=10m")
    message(STATUS "agent_tool_exec_smoke enabled (real Ollama tool execution)")
endif()

# Native full-vocabulary logit capture and fail-closed parity certification.
# These targets are CPU/reference utilities and do not initialize Vulkan.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/rawr_logit_certify.cpp")
    add_executable(rawr_logit_certify tools/rawr_logit_certify.cpp)
    target_include_directories(rawr_logit_certify PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(rawr_logit_certify PRIVATE cxx_std_17)
    set_target_properties(rawr_logit_certify PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tools/rawr_logit_capture.cpp")
    add_executable(rawr_logit_capture tools/rawr_logit_capture.cpp)
    target_include_directories(rawr_logit_capture PRIVATE ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(rawr_logit_capture PRIVATE cxx_std_17)
    set_target_properties(rawr_logit_capture PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2/native_logit_parity_test.cpp")
    add_executable(native_logit_parity_test tests/deep2/native_logit_parity_test.cpp)
    target_include_directories(native_logit_parity_test PRIVATE ${CMAKE_SOURCE_DIR}/src/deep2)
    target_compile_features(native_logit_parity_test PRIVATE cxx_std_17)
    set_target_properties(native_logit_parity_test PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
    add_test(NAME native_logit_parity_test COMMAND native_logit_parity_test)
    message(STATUS "Native logit parity/capture tools enabled")
endif()

# Portable install / package rules (M-CFG-01 / M-CFG-07).
if(EXISTS "${CMAKE_SOURCE_DIR}/src/debug/DapService_test.cpp")
    add_executable(DapService_test src/debug/DapService_test.cpp src/debug/DapService.cpp)
    target_include_directories(DapService_test PRIVATE
        "${CMAKE_SOURCE_DIR}/src" "${CMAKE_SOURCE_DIR}/include")
    target_link_libraries(DapService_test PRIVATE ole32)
    add_test(NAME DapService_test COMMAND DapService_test)
endif()
if(EXISTS "${CMAKE_SOURCE_DIR}/src/ui/CallStackIntegration_test.cpp")
    add_executable(CallStackIntegration_test
        src/ui/CallStackIntegration_test.cpp
        src/ui/CallStackIntegration.cpp
        src/debug/DapService.cpp)
    target_include_directories(CallStackIntegration_test PRIVATE
        "${CMAKE_SOURCE_DIR}/src" "${CMAKE_SOURCE_DIR}/src/ui")
    target_link_libraries(CallStackIntegration_test PRIVATE ole32)
    add_test(NAME CallStackIntegration_test COMMAND CallStackIntegration_test)
endif()

include(${CMAKE_SOURCE_DIR}/cmake/Install.cmake OPTIONAL)

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/ui/markdown_rtf_test.cpp")
    add_executable(markdown_rtf_test tests/ui/markdown_rtf_test.cpp src/ui/MarkdownRtf.cpp)
    target_include_directories(markdown_rtf_test PRIVATE
        "${CMAKE_SOURCE_DIR}/src" "${CMAKE_SOURCE_DIR}/include")
    target_compile_features(markdown_rtf_test PRIVATE cxx_std_17)
    add_test(NAME markdown_rtf_test COMMAND markdown_rtf_test)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2/strata_chat_smoke.cpp")
    add_executable(strata_chat_smoke tests/deep2/strata_chat_smoke.cpp src/deep2/modelgenie/universal_gguf.cpp src/deep2/runtime_graph_executor.cpp)
    target_include_directories(strata_chat_smoke PRIVATE
        "${CMAKE_SOURCE_DIR}/src" "${CMAKE_SOURCE_DIR}/src/deep2"
        "${CMAKE_SOURCE_DIR}/src/deep2/modelgenie" "${CMAKE_SOURCE_DIR}/include")
    target_link_libraries(strata_chat_smoke PRIVATE deep2_engine_lib)
    target_compile_features(strata_chat_smoke PRIVATE cxx_std_17)
    # The executable returns 77 when no GGUF model is supplied (argc < 2). Treat
    # that as a CTest SKIP, not a failure, so a missing model is never mistaken
    # for a runtime defect. Any other non-zero exit still fails the test.
    add_test(NAME strata_chat_smoke COMMAND strata_chat_smoke)
    set_tests_properties(strata_chat_smoke PROPERTIES SKIP_RETURN_CODE 77)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/deep2/q8k_dispatch_smoke.cpp")
    add_executable(q8k_dispatch_smoke tests/deep2/q8k_dispatch_smoke.cpp)
    target_include_directories(q8k_dispatch_smoke PRIVATE
        "${CMAKE_SOURCE_DIR}/src" "${CMAKE_SOURCE_DIR}/include")
    target_link_libraries(q8k_dispatch_smoke PRIVATE deep2_engine_lib)
    target_compile_features(q8k_dispatch_smoke PRIVATE cxx_std_17)
    add_test(NAME q8k_dispatch_smoke COMMAND q8k_dispatch_smoke)
endif()

# Authoritative native configuration subsystem (M-CFG-02 / M-CFG-03 / M-CFG-04).
if(EXISTS "${CMAKE_SOURCE_DIR}/src/config/AppPaths.cpp")
    add_library(rawrxd_config STATIC
        src/config/AppPaths.cpp
        src/config/ConfigStore.cpp
        src/config/ModelDiscovery.cpp
        src/tts/TtsEngine.cpp
        src/stt/SttEngine.cpp)
    target_include_directories(rawrxd_config PUBLIC
        "${CMAKE_SOURCE_DIR}/include"
        "${CMAKE_SOURCE_DIR}/src")
    target_compile_features(rawrxd_config PUBLIC cxx_std_17)
    if(WIN32)
        target_link_libraries(rawrxd_config PUBLIC crypt32 ole32)
    endif()
    if(TARGET RawrXD-Win32IDE-Native)
        target_link_libraries(RawrXD-Win32IDE-Native PRIVATE rawrxd_config)
    endif()
    if(TARGET RawrXD-CLI-V2)
        target_link_libraries(RawrXD-CLI-V2 PRIVATE rawrxd_config)
    endif()
    if(EXISTS "${CMAKE_SOURCE_DIR}/tests/config/config_core_test.cpp")
        add_executable(config_core_test tests/config/config_core_test.cpp)
        target_link_libraries(config_core_test PRIVATE rawrxd_config)
        target_compile_features(config_core_test PRIVATE cxx_std_17)
        set_target_properties(config_core_test PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
        add_test(NAME config_core_test COMMAND config_core_test)
    endif()
    if(EXISTS "${CMAKE_SOURCE_DIR}/tests/tts/tts_engine_test.cpp")
        add_executable(tts_engine_test tests/tts/tts_engine_test.cpp)
        target_link_libraries(tts_engine_test PRIVATE rawrxd_config)
        target_compile_features(tts_engine_test PRIVATE cxx_std_17)
        set_target_properties(tts_engine_test PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
        add_test(NAME tts_engine_test COMMAND tts_engine_test)
    endif()
    if(EXISTS "${CMAKE_SOURCE_DIR}/tests/stt/stt_engine_test.cpp")
        add_executable(stt_engine_test tests/stt/stt_engine_test.cpp)
        target_link_libraries(stt_engine_test PRIVATE rawrxd_config)
        target_compile_features(stt_engine_test PRIVATE cxx_std_17)
        set_target_properties(stt_engine_test PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
        add_test(NAME stt_engine_test COMMAND stt_engine_test)
    endif()
    message(STATUS "RawrXD configuration subsystem enabled (rawrxd_config + config_core_test)")
endif()

# ===========================================================================
# rawrxd_tts â?" native Windows SAPI text-to-speech (no external deps, no Qt)
# ===========================================================================
if(EXISTS "${CMAKE_SOURCE_DIR}/src/win32app/tts/tts_sapi.cpp")
    add_library(rawrxd_tts STATIC src/win32app/tts/tts_sapi.cpp)
    target_include_directories(rawrxd_tts PUBLIC ${CMAKE_SOURCE_DIR}/src)
    target_compile_features(rawrxd_tts PUBLIC cxx_std_17)
    if(WIN32)
        target_link_libraries(rawrxd_tts PUBLIC sapi ole32 advapi32)
    endif()
    if(EXISTS "${CMAKE_SOURCE_DIR}/tools/tts_smoke.cpp")
        add_executable(tts_smoke tools/tts_smoke.cpp)
        target_link_libraries(tts_smoke PRIVATE rawrxd_tts)
        target_compile_features(tts_smoke PRIVATE cxx_std_17)
        set_target_properties(tts_smoke PROPERTIES
            RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-${COMPILER_SUFFIX}")
        if(RAWRXD_BUILD_TESTS)
            add_test(NAME tts_smoke COMMAND tts_smoke)
        endif()
    endif()
    message(STATUS "rawrxd_tts: native SAPI TTS enabled (rawrxd_tts + tts_smoke)")
endif()
# Production ModelGenie mapped/provider parity witness.  This exercises the
# actual Universal::Ingest path twice; it is not a standalone provider clone.
if(EXISTS "${CMAKE_SOURCE_DIR}/tests/modelgenie_provider_parity.cpp")
    add_executable(modelgenie_provider_parity
        tests/modelgenie_provider_parity.cpp
        src/deep2/modelgenie/universal_gguf.cpp)
    target_include_directories(modelgenie_provider_parity PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie)
    if(TARGET ggml_interface)
        target_link_libraries(modelgenie_provider_parity PRIVATE ggml_interface)
    endif()
    if(MSVC)
        target_compile_options(modelgenie_provider_parity PRIVATE /EHsc /std:c++20)
    else()
        target_compile_options(modelgenie_provider_parity PRIVATE -std=c++20 -fexceptions)
    endif()
    add_test(NAME modelgenie_provider_parity COMMAND modelgenie_provider_parity)
    set_tests_properties(modelgenie_provider_parity PROPERTIES SKIP_RETURN_CODE 77)
endif()

if(EXISTS "${CMAKE_SOURCE_DIR}/tests/physical_backend_tensor_provider.cpp")
    add_executable(physical_backend_tensor_provider
        tests/physical_backend_tensor_provider.cpp)
    target_include_directories(physical_backend_tensor_provider PRIVATE
        ${CMAKE_SOURCE_DIR}/src
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_SOURCE_DIR}/src/deep2
        ${CMAKE_SOURCE_DIR}/src/deep2/modelgenie)
    if(TARGET ggml_interface)
        target_link_libraries(physical_backend_tensor_provider PRIVATE ggml_interface)
    endif()
    if(MSVC)
        target_compile_options(physical_backend_tensor_provider PRIVATE /EHsc /std:c++20)
    else()
        target_compile_options(physical_backend_tensor_provider PRIVATE -std=c++20 -fexceptions)
    endif()
    add_test(NAME physical_backend_tensor_provider COMMAND physical_backend_tensor_provider)
endif()


# REAP Batch 1 package tools. Each takes a .reapsc package on the command line.
if(TARGET deep2_engine_lib)
    add_custom_target(reap_batch1_tools)
    foreach(_reap_tool IN ITEMS
            reap_package_inventory reap_tensor_metadata_validate reap_entropy_decode
            reap_byte_exact_reconstruct reap_quantization_preserve reap_retain_all
            reap_compress_reconstruct reap_multi_shard reap_memoryless reap_memoryless_test
            reap_bounded_memory reap_bounded_memory_test reap_standalone_reconstruct
            reap_corruption_test reap_model_load_test reap_coherent_inference_test
            reap_production_cert reap_package_diag)
        add_executable(${_reap_tool} src/reap/${_reap_tool}.cpp)
        target_link_libraries(${_reap_tool} PRIVATE deep2_engine_lib)
        target_include_directories(${_reap_tool} PRIVATE
            ${CMAKE_SOURCE_DIR}/src ${CMAKE_SOURCE_DIR}/include ${CMAKE_SOURCE_DIR}/src/deep2)
        target_compile_features(${_reap_tool} PRIVATE cxx_std_20)
        if(MSVC)
            target_compile_options(${_reap_tool} PRIVATE /EHsc /std:c++20 /utf-8)
            target_compile_definitions(${_reap_tool} PRIVATE NOMINMAX _CRT_SECURE_NO_WARNINGS)
        endif()
        set_target_properties(${_reap_tool} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin-msvc")
        add_dependencies(reap_batch1_tools ${_reap_tool})
    endforeach()
endif()

# REAP-only build and CTest selection:
#   cmake --build <dir> --config Release --target reap_tests
#   ctest --test-dir <dir> -C Release -L reap
set(_reap_suite_targets
    fabric_core_test fabric_f1_lifecycle_test fabric_phys_accept_test fabric_residency_test
    fabric_e2e_demo gguf_3200g_header_dump deep2_fabric_bridge_test fabric_boundary_test fabric_quant_test fabric_ops_test fabric_model_test fabric_runtime_test fabric_pool_test nu_combiner_run
    reap_activation_score reap_activation_score_fixture reap_selection_plan reap_logit_quality
    reap_tensor_bounds_test quant_scalar_smoke
    CompactPostingTest RidxPostingStoreTest RwalJournalTest RampReconTest
    reap_production_contracts reap_q4k_to_q2k_test reap_quant_range_test
    reap_general_encoder_test reap_writer_general_convert_test reap_q3k_codec_test
    reap_mixed_precision_plan_test reap_activation_optimizer_test reap_export_budget_test
    reap_saliency_accumulator_test reap_calibration_state_test reap_resume_integration_test
    reap_capture_policy_test reap_bank_contract_test reap_transfer_failure_injection_test
    reap_moe_routing_core_test reap_moerouter_link_test reap_cpu_capture_test
    reap_visit_schedule_test reap_partial_loop_graph_test reap_canonical_ir_test
    reap_graph_compile_test
    rawr-reap-cli-contract-test rawr-reap-expert-layout-test rawr-reap-execution-seal-test
    rawr-reap-runtime-plan-test rawr-reap-autofit-policy-test rawr-reap-autofit-ir-test
    rawr-provider-acceptance-contract-test rawr-tensor-residency-budget-test
    hexmag-reap-live-test reap-moe-transform-test reap_gguf_independent_reader_test
    reap-floor-audit logical_arena_100x_test fg071_integration_test)
add_custom_target(reap_tests)
foreach(_reap_target IN LISTS _reap_suite_targets)
    if(TARGET ${_reap_target})
        add_dependencies(reap_tests ${_reap_target})
    endif()
endforeach()
get_property(_reap_all_tests DIRECTORY PROPERTY TESTS)
foreach(_reap_case IN LISTS _reap_all_tests)
    if(_reap_case MATCHES "^(reap|rawr_reap|hexmag_reap|fabric_)" OR
       _reap_case MATCHES "^(quant_scalar_smoke|CompactPostingTest|RidxPostingStoreTest|RwalJournalTest|RampReconTest|rawr_provider_acceptance_contract|rawr_tensor_residency_budget|logical_arena_100x|fg071_integration)$")
        set_property(TEST ${_reap_case} APPEND PROPERTY LABELS reap)
    endif()
endforeach()

# Native Win32 IDE acceptance. Each case launches the IDE built from this tree.
if(TARGET RawrXD-Win32IDE-Native AND TARGET deep2_bridge_lifecycle_test)
    find_program(RAWRXD_IDE_POWERSHELL NAMES pwsh powershell REQUIRED)
    set(RAWRXD_IDE_TEST_MODEL "${CMAKE_SOURCE_DIR}/models/tinyllama.gguf" CACHE FILEPATH "GGUF model for IDE acceptance")
    set(_ide_work "${CMAKE_BINARY_DIR}/ide_tests")
    file(MAKE_DIRECTORY "${_ide_work}")
    set(_ide_ps ${RAWRXD_IDE_POWERSHELL} -NoProfile -ExecutionPolicy Bypass -File)
    function(_ide_case name)
        add_test(NAME ide_${name} COMMAND ${_ide_ps} ${CMAKE_SOURCE_DIR}/tests/ide_smoke.ps1
            -Exe $<TARGET_FILE:RawrXD-Win32IDE-Native> -WorkDir ${_ide_work} -Case ${name} ${ARGN})
        set_tests_properties(ide_${name} PROPERTIES LABELS ide TIMEOUT 600 SKIP_RETURN_CODE 77 RESOURCE_LOCK ide_gui)
    endfunction()
    add_test(NAME ide_lifecycle COMMAND ${_ide_ps} ${CMAKE_SOURCE_DIR}/tests/ide_lifecycle.ps1
        -Exe $<TARGET_FILE:RawrXD-Win32IDE-Native> -WorkDir ${_ide_work} -Model ${RAWRXD_IDE_TEST_MODEL})
    set_tests_properties(ide_lifecycle PROPERTIES LABELS ide TIMEOUT 300 RESOURCE_LOCK ide_gui)
    add_test(NAME ide_editing COMMAND ${_ide_ps} ${CMAKE_SOURCE_DIR}/tests/ide_editing.ps1
        -Exe $<TARGET_FILE:RawrXD-Win32IDE-Native> -WorkDir ${_ide_work})
    set_tests_properties(ide_editing PROPERTIES LABELS ide TIMEOUT 300 RESOURCE_LOCK ide_gui)
    if(TARGET genesis)
        add_test(NAME ide_genesis COMMAND ${_ide_ps} ${CMAKE_SOURCE_DIR}/tests/ide_genesis.ps1
            -Exe $<TARGET_FILE:RawrXD-Win32IDE-Native> -WorkDir ${_ide_work})
        set_tests_properties(ide_genesis PROPERTIES LABELS ide TIMEOUT 300 RESOURCE_LOCK ide_gui)
    endif()
    _ide_case(ollama -Backend ollama -Model tinyllama:latest -RequireOllama)
    _ide_case(deep2 -Backend deep2 -Model ${RAWRXD_IDE_TEST_MODEL})
    _ide_case(fabric -Backend fabric -Model ${RAWRXD_IDE_TEST_MODEL} -FabricBudgetMb 2048)
    _ide_case(features -Backend fabric -Model ${RAWRXD_IDE_TEST_MODEL} -FabricBudgetMb 2048 -Features -TimeoutS 400)
    _ide_case(unavailable_backend -Backend ollama -Model tinyllama:latest -OllamaUrl http://127.0.0.1:1 -Expect fail -TimeoutS 60 -ExpectDetail CHAT_OLLAMA)
    _ide_case(invalid_model -Backend deep2 -Model ${_ide_work}/missing.gguf -Expect fail -TimeoutS 60)
    _ide_case(invalid_budget -Backend fabric -Model ${RAWRXD_IDE_TEST_MODEL} -FabricBudgetMb abc -Expect fail -TimeoutS 60 -ExpectDetail "Invalid Fabric budget")
    _ide_case(under_budget -Backend fabric -Model ${RAWRXD_IDE_TEST_MODEL} -FabricBudgetMb 64 -Expect fail -TimeoutS 60)
    _ide_case(unknown_backend -Backend bogus -Model tinyllama:latest -Expect fail -TimeoutS 60)
    _ide_case(timeout -Backend deep2 -Model ${RAWRXD_IDE_TEST_MODEL} -MaxTokens 4096 -ChatTimeoutS 1 -Expect fail -TimeoutS 120
              -ExpectDetail "CHAT_TRANSCRIPT=.*Inference completion timeout")
    add_test(NAME ide_bridge_concurrent COMMAND ${RAWRXD_IDE_POWERSHELL} -NoProfile -Command
        "if (-not (Test-Path '${RAWRXD_IDE_TEST_MODEL}')) { exit 77 }; $env:RAWRXD_FABRIC_BUDGET_MB='2048'; & '$<TARGET_FILE:deep2_bridge_lifecycle_test>' '${RAWRXD_IDE_TEST_MODEL}' --concurrent; exit $LASTEXITCODE")
    set_tests_properties(ide_bridge_concurrent PROPERTIES LABELS ide TIMEOUT 600 SKIP_RETURN_CODE 77 WORKING_DIRECTORY ${_ide_work} RESOURCE_LOCK ide_gui)
    add_test(NAME ide_bridge_chat COMMAND ${RAWRXD_IDE_POWERSHELL} -NoProfile -Command
        "if (-not (Test-Path '${RAWRXD_IDE_TEST_MODEL}')) { exit 77 }; & '$<TARGET_FILE:deep2_bridge_lifecycle_test>' '${RAWRXD_IDE_TEST_MODEL}' --chat; exit $LASTEXITCODE")
    set_tests_properties(ide_bridge_chat PROPERTIES LABELS ide TIMEOUT 600 SKIP_RETURN_CODE 77 WORKING_DIRECTORY ${_ide_work} RESOURCE_LOCK ide_gui)
    add_custom_target(ide_tests DEPENDS RawrXD-Win32IDE-Native deep2_bridge_lifecycle_test)
    if(TARGET rawrxd_repair AND EXISTS "${CMAKE_SOURCE_DIR}/tests/ide_repair.ps1")
        add_dependencies(ide_tests rawrxd_repair)
        add_test(NAME ide_repair COMMAND ${_ide_ps} ${CMAKE_SOURCE_DIR}/tests/ide_repair.ps1
            -Exe $<TARGET_FILE:RawrXD-Win32IDE-Native> -WorkDir ${_ide_work}
            -Endpoint ${RAWRXD_FG178_ENDPOINT} -Model ${RAWRXD_FG178_MODEL})
        set_tests_properties(ide_repair PROPERTIES LABELS ide TIMEOUT 900 SKIP_RETURN_CODE 77 RESOURCE_LOCK ide_gui)
    endif()
    if(TEST autonomy_gates)
        add_test(NAME autonomy_parity COMMAND ${_ide_ps} ${CMAKE_SOURCE_DIR}/tests/ide_autonomy.ps1
            -Exe $<TARGET_FILE:RawrXD-Win32IDE-Native> -WorkDir ${_ide_work} -HostExe $<TARGET_FILE:rawrxd_repair>
            -Genesis $<TARGET_FILE:genesis> -Assembler ${_gv3_tools}/ml64.exe -Python ${Python3_EXECUTABLE})
        set_tests_properties(autonomy_parity PROPERTIES LABELS autonomy TIMEOUT 400 RESOURCE_LOCK ide_gui)
    endif()
    if(TARGET source_debug_test)
        add_dependencies(ide_tests source_debug_test)
        add_test(NAME ide_source_debug COMMAND ${_ide_ps} ${CMAKE_SOURCE_DIR}/tests/ide_source_debug.ps1
            -Exe $<TARGET_FILE:RawrXD-Win32IDE-Native> -WorkDir ${_ide_work}
            -Debuggee $<TARGET_FILE:source_debuggee> -Source ${CMAKE_SOURCE_DIR}/tests/debugger/source_debuggee.cpp)
        set_tests_properties(ide_source_debug PROPERTIES LABELS "ide;source_debug" TIMEOUT 300 RESOURCE_LOCK ide_gui)
    endif()
    if(TARGET RawrXD-CLI-V2 AND TARGET quant_parity_cert)
        add_custom_target(gate2_manifest_deps DEPENDS RawrXD-CLI-V2 quant_parity_cert)
        add_dependencies(ide_tests gate2_manifest_deps)
    endif()
endif()

# FG067 model integrity and FG068 model metadata.
if(TARGET deep2_engine_lib)
    if(NOT DEFINED RAWRXD_IDE_TEST_MODEL)
        set(RAWRXD_IDE_TEST_MODEL "${CMAKE_SOURCE_DIR}/models/tinyllama.gguf" CACHE FILEPATH "GGUF model for IDE acceptance")
    endif()
    add_executable(deep2_model_gates_test tests/deep2_model_gates_test.cpp)
    target_link_libraries(deep2_model_gates_test PRIVATE deep2_engine_lib)
    target_compile_options(deep2_model_gates_test PRIVATE /EHsc /std:c++20)
    target_compile_definitions(deep2_model_gates_test PRIVATE NOMINMAX _CRT_SECURE_NO_WARNINGS)
    file(MAKE_DIRECTORY "${CMAKE_BINARY_DIR}/model_gates")
    add_test(NAME fg067_model_integrity COMMAND deep2_model_gates_test integrity "${CMAKE_BINARY_DIR}/model_gates" "${RAWRXD_IDE_TEST_MODEL}")
    add_test(NAME fg068_model_metadata COMMAND deep2_model_gates_test metadata "${CMAKE_BINARY_DIR}/model_gates" "${RAWRXD_IDE_TEST_MODEL}")
    set_tests_properties(fg067_model_integrity fg068_model_metadata PROPERTIES LABELS model_gates TIMEOUT 600
        SKIP_RETURN_CODE 77 WORKING_DIRECTORY "${CMAKE_BINARY_DIR}/model_gates")
endif()

# Deep2 direct-source linkage closure. Apply after all root-directory targets
# have been declared so every executable compiling vulkan_compute.cpp is audited.
include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/Deep2DirectVulkanLinkage.cmake")
rawrxd_close_deep2_direct_vulkan_linkage("${CMAKE_CURRENT_SOURCE_DIR}")

# Regression coverage for automatic owner-TU attachment and helper ordering.
if(RAWRXD_BUILD_TESTS)
    add_test(NAME deep2_direct_vulkan_linkage_contract
        COMMAND "${CMAKE_COMMAND}"
            "-DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/deep2_linkage_fixture"
            "-DBINARY_DIR=${CMAKE_BINARY_DIR}/deep2_linkage_fixture"
            "-DLINKAGE_MODULE=${CMAKE_CURRENT_SOURCE_DIR}/cmake/Deep2DirectVulkanLinkage.cmake"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/run_deep2_linkage_fixture.cmake")
    set_tests_properties(deep2_direct_vulkan_linkage_contract PROPERTIES TIMEOUT 120)

    add_test(NAME deep2_linkage_registration_audit
        COMMAND "${CMAKE_COMMAND}"
            "-DRAWRXD_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/verify_deep2_linkage_registration.cmake")
    set_tests_properties(deep2_linkage_registration_audit PROPERTIES TIMEOUT 30)
endif()

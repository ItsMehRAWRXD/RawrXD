cmake_minimum_required(VERSION 3.20)
project(RawrXDClosureWave LANGUAGES CXX)
enable_testing()

set(RAWRXD_REPO_ROOT "${CMAKE_CURRENT_LIST_DIR}/../..")
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

foreach(test_name IN ITEMS
    deep2_utf8_scalar_regression
    deep2_tokenizer_audit_regression
    deep2_logits_audit_regression
    deep2_generation_state_regression
    deep2_adapter_identity_regression
    beaconism_capacity_regression
    reap_tensor_bounds_test
    reap_selfcontained_codec_test
    reap_shard_identity_regression
)
    add_executable(${test_name} "${RAWRXD_REPO_ROOT}/tests/${test_name}.cpp")
    target_include_directories(${test_name} PRIVATE "${RAWRXD_REPO_ROOT}/src")
    if(MSVC)
        target_compile_options(${test_name} PRIVATE /W4 /EHsc)
    else()
        target_compile_options(${test_name} PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME ${test_name} COMMAND ${test_name})
endforeach()

find_package(Threads REQUIRED)
target_link_libraries(reap_selfcontained_codec_test PRIVATE Threads::Threads)
# REAPSELF range reads take a std::stop_token (reap-standalone-completion K2),
# so every target that includes ReapSelfContainedCodec.hpp needs C++20.
set_target_properties(reap_selfcontained_codec_test PROPERTIES CXX_STANDARD 20)

add_executable(arch_witness_regression
    arch_witness_regression.cpp
    "${RAWRXD_REPO_ROOT}/src/deep2/ArchCertAuthority.cpp"
    "${RAWRXD_REPO_ROOT}/src/deep2/MlaCertAuthority.cpp")
target_include_directories(arch_witness_regression PRIVATE "${RAWRXD_REPO_ROOT}/src")
# Thread-local architecture/MLA witnesses must not leak across workers.
target_link_libraries(arch_witness_regression PRIVATE Threads::Threads)
add_test(NAME arch_witness_regression COMMAND arch_witness_regression)
# Per-worker architecture/MLA isolation regression uses real C++ threads.
target_link_libraries(arch_witness_regression PRIVATE Threads::Threads)

foreach(test_name IN ITEMS model_fit_reservation_regression beaconism_completion_regression beaconism_prediction_regression)
    add_executable(${test_name} "${CMAKE_CURRENT_LIST_DIR}/${test_name}.cpp")
    target_include_directories(${test_name} PRIVATE "${RAWRXD_REPO_ROOT}/src")
    add_test(NAME ${test_name} COMMAND ${test_name})
endforeach()

# Validate GQA geometry before device allocation, independent of GPU availability.
add_executable(gqa_geometry_regression gqa_geometry_regression.cpp)
target_include_directories(gqa_geometry_regression PRIVATE "${RAWRXD_REPO_ROOT}/src")
target_compile_features(gqa_geometry_regression PRIVATE cxx_std_20)
add_test(NAME gqa_geometry_regression COMMAND gqa_geometry_regression)

# Exercise real storage-backed patch replay and streamed logit capture.
# CPU-only planner invariants: no phantom GPU coverage, no overlapping ranges,
# no over-VRAM recuts, and truthful CPU/GPU slot ownership.
add_executable(deep2_multi_gpu_plan_invariants
    "${RAWRXD_REPO_ROOT}/tests/deep2_multi_gpu_plan_invariants.cpp"
    "${RAWRXD_REPO_ROOT}/src/deep2/Deep2MultiGpuLayerPlan.cpp"
    "${RAWRXD_REPO_ROOT}/src/deep2/Deep2MultiGpu_CostCut.cpp")
target_include_directories(deep2_multi_gpu_plan_invariants PRIVATE "${RAWRXD_REPO_ROOT}/src")
add_test(NAME deep2_multi_gpu_plan_invariants COMMAND deep2_multi_gpu_plan_invariants)

add_executable(outofcore_restore_regression outofcore_restore_regression.cpp
    "${RAWRXD_REPO_ROOT}/src/deep2/OutOfCoreRuntime.cpp")
target_include_directories(outofcore_restore_regression PRIVATE "${RAWRXD_REPO_ROOT}/src")
add_test(NAME outofcore_restore_regression COMMAND outofcore_restore_regression)
add_executable(native_logit_parity_test "${RAWRXD_REPO_ROOT}/tests/deep2/native_logit_parity_test.cpp")
target_include_directories(native_logit_parity_test PRIVATE "${RAWRXD_REPO_ROOT}/src/deep2")
add_test(NAME native_logit_parity_test COMMAND native_logit_parity_test)
# Independent, executable CPU/native logit comparison probe.
add_executable(deep2_capture_parity_cli deep2_capture_parity_cli.cpp)
target_include_directories(deep2_capture_parity_cli PRIVATE "${RAWRXD_REPO_ROOT}/src")
add_test(NAME deep2_capture_parity_cli_selftest
    COMMAND deep2_capture_parity_cli --selftest)


# Real residency manager lifecycle, coalescing, and concurrent lease contracts.
find_package(Threads REQUIRED)
target_link_libraries(beaconism_completion_regression PRIVATE Threads::Threads)
set_tests_properties(beaconism_completion_regression PROPERTIES TIMEOUT 60)
add_executable(deep2_residency_manager_regression
    "${RAWRXD_REPO_ROOT}/tests/deep2/residency_manager_regression.cpp"
    "${RAWRXD_REPO_ROOT}/src/deep2/ResidencyManager.cpp")
target_include_directories(deep2_residency_manager_regression PRIVATE "${RAWRXD_REPO_ROOT}/src")
target_link_libraries(deep2_residency_manager_regression PRIVATE Threads::Threads)
if(MSVC)
    target_compile_options(deep2_residency_manager_regression PRIVATE /EHsc)
endif()
add_test(NAME deep2_residency_manager_regression COMMAND deep2_residency_manager_regression)
set_tests_properties(deep2_residency_manager_regression PROPERTIES TIMEOUT 60)

# Exercise the new bounded, epoch-qualified asynchronous lease API.
add_executable(residency_async_regression residency_async_regression.cpp
    "${RAWRXD_REPO_ROOT}/src/deep2/ResidencyManager.cpp")
target_include_directories(residency_async_regression PRIVATE "${RAWRXD_REPO_ROOT}/src")
target_link_libraries(residency_async_regression PRIVATE Threads::Threads)
if(MSVC)
    target_compile_options(residency_async_regression PRIVATE /EHsc)
endif()
add_test(NAME residency_async_regression COMMAND residency_async_regression)
set_tests_properties(residency_async_regression PROPERTIES TIMEOUT 30)

# Stream terminal-state and exact tokenizer contracts (CPU-only, C++17).
add_executable(deep2_stream_completion_regression deep2_stream_completion_regression.cpp)
target_include_directories(deep2_stream_completion_regression PRIVATE "${RAWRXD_REPO_ROOT}/src")
add_test(NAME deep2_stream_completion_regression COMMAND deep2_stream_completion_regression)
add_executable(tokenizer_roundtrip_regression tokenizer_roundtrip_regression.cpp)
target_include_directories(tokenizer_roundtrip_regression PRIVATE "${RAWRXD_REPO_ROOT}/src")
add_test(NAME tokenizer_roundtrip_regression COMMAND tokenizer_roundtrip_regression)

# Fail closed on absent primary and unhealthy fallback, never fabricate failover.
add_executable(backend_auto_route_regression backend_auto_route_regression.cpp)
target_include_directories(backend_auto_route_regression PRIVATE "${RAWRXD_REPO_ROOT}/src")
add_test(NAME backend_auto_route_regression COMMAND backend_auto_route_regression)

# Persist explicit user backend choice without duplicate flags or Strata bypass.
add_executable(backend_registry_persistence_regression backend_registry_persistence_regression.cpp)
target_include_directories(backend_registry_persistence_regression PRIVATE "${RAWRXD_REPO_ROOT}/src")
add_test(NAME backend_registry_persistence_regression COMMAND backend_registry_persistence_regression)

# Native debugger exception policy is portable; Win32 continues faults as NOT_HANDLED.
add_executable(win32_command_line_regression win32_command_line_regression.cpp)
target_include_directories(win32_command_line_regression PRIVATE "${RAWRXD_REPO_ROOT}/src")
add_test(NAME win32_command_line_regression COMMAND win32_command_line_regression)

add_executable(pending_source_breakpoints_regression pending_source_breakpoints_regression.cpp)
target_include_directories(pending_source_breakpoints_regression PRIVATE "${RAWRXD_REPO_ROOT}/src")
add_test(NAME pending_source_breakpoints_regression COMMAND pending_source_breakpoints_regression)

add_executable(dap_breakpoint_validation_regression dap_breakpoint_validation_regression.cpp)
target_include_directories(dap_breakpoint_validation_regression PRIVATE "${RAWRXD_REPO_ROOT}/src")
add_test(NAME dap_breakpoint_validation_regression COMMAND dap_breakpoint_validation_regression)

add_executable(debug_exception_policy_regression debug_exception_policy_regression.cpp)
target_include_directories(debug_exception_policy_regression PRIVATE "${RAWRXD_REPO_ROOT}/src")
add_test(NAME debug_exception_policy_regression COMMAND debug_exception_policy_regression)

# SSM certification evidence must fail visibly rather than silently truncate.
add_executable(ssm_probe_overflow_regression
    ssm_probe_overflow_regression.cpp
    "${RAWRXD_REPO_ROOT}/src/deep2/SsmCertProbe.cpp")
target_include_directories(ssm_probe_overflow_regression PRIVATE "${RAWRXD_REPO_ROOT}/src")
add_test(NAME ssm_probe_overflow_regression COMMAND ssm_probe_overflow_regression)

# Compile/ODR guard: no competing inline AcquireAsync implementation.
add_test(NAME residency_one_definition
    COMMAND "${CMAKE_COMMAND}" "-DRAWRXD_ROOT=${RAWRXD_REPO_ROOT}"
        -P "${CMAKE_CURRENT_LIST_DIR}/check_residency_one_definition.cmake")

# Verify the real REAPSC package reader uses a bound nonzero Beaconism key,
# including after close/reopen in memoryless reconstruction mode.
add_executable(reap_package_beaconism_scope_regression
    reap_package_beaconism_scope_regression.cpp)
target_include_directories(reap_package_beaconism_scope_regression
    PRIVATE "${RAWRXD_REPO_ROOT}/src")
target_link_libraries(reap_package_beaconism_scope_regression PRIVATE Threads::Threads)
set_target_properties(reap_package_beaconism_scope_regression PROPERTIES CXX_STANDARD 20)
add_test(NAME reap_package_beaconism_scope_regression
    COMMAND reap_package_beaconism_scope_regression)
set_tests_properties(reap_package_beaconism_scope_regression PROPERTIES TIMEOUT 60)

# Consolidated exact-tokenizer/model-provenance regressions from #179/#181.
add_executable(model_provenance_regression model_provenance_regression.cpp)
target_include_directories(model_provenance_regression PRIVATE "${RAWRXD_REPO_ROOT}/src")
add_test(NAME model_provenance_regression COMMAND model_provenance_regression)
# Tokenizer audit must compare all bytes, not accept nonempty/prefix matches.
add_executable(deep2_tokenizer_audit_regression
    "${RAWRXD_REPO_ROOT}/tests/deep2_tokenizer_audit_regression.cpp")
target_include_directories(deep2_tokenizer_audit_regression PRIVATE "${RAWRXD_REPO_ROOT}/src")
add_test(NAME deep2_tokenizer_audit_regression COMMAND deep2_tokenizer_audit_regression)

# Isolated Wave 13 extraction from the conflicted six-ledger PR #151.
# The portable test must compile the actual planner/cost-cut translation units.
add_executable(deep2_multi_gpu_plan_invariants
    "${RAWRXD_REPO_ROOT}/tests/deep2_multi_gpu_plan_invariants.cpp"
    "${RAWRXD_REPO_ROOT}/src/deep2/Deep2MultiGpuLayerPlan.cpp"
    "${RAWRXD_REPO_ROOT}/src/deep2/Deep2MultiGpu_CostCut.cpp")
target_include_directories(deep2_multi_gpu_plan_invariants PRIVATE "${RAWRXD_REPO_ROOT}/src")
add_test(NAME deep2_multi_gpu_plan_invariants COMMAND deep2_multi_gpu_plan_invariants)

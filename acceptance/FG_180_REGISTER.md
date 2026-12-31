# FG180 register

- Branch: `codex/genesis-native-push`
- Commit: `5003fa33337d8816d46c533f40caaa55711715ed`
- Uncommitted changes: 8 tracked files, diff SHA-256 `57e63d8e564585ae00b0424d2c58b3f160336c10740c06a28ea969bfda14a803`
- Untracked dependencies: 0 files (SHA-256 in FG_180_LEDGER.json)
- Gate definitions: `acceptance/FG_180_ACCEPTANCE_GATES.md` SHA-256 `8a28b738c0f94d599e6ab819e0b0cbeed2d8642cfba55ac0a7b73c0e9dea967c`
- CTest: 198 passed, 0 failed, 5 skipped of 203
- Release: PROMOTE=0 CERTIFIED=0 RELEASE=HELD

No gate is certified. `PARTIAL_RUNTIME_EVIDENCE` means at least one mapped test or runtime run exercised part of the gate; it does not mean the full acceptance criterion was met.

| Status | Gates |
|---|---|
| NO_SOURCE_FOUND | 54 |
| PARTIAL_RUNTIME_EVIDENCE | 85 |
| SOURCE_IN_ROOT_BUILD | 22 |
| SOURCE_PRESENT | 19 |

| Gate | Title | Status | Tests / evidence | Missing sources |
|---|---|---|---|---|
| FG001 | Process startup and graceful shutdown | PARTIAL_RUNTIME_EVIDENCE | ide_lifecycle=PASSED | src/rawrxd.h, src/rawrxd_cli_main.c |
| FG002 | Component initialization order and dependency resolution | SOURCE_IN_ROOT_BUILD |  |  |
| FG003 | Single-instance enforcement | NO_SOURCE_FOUND |  | src/rawrxd_core.c |
| FG004 | Crash handling and minidump capture | PARTIAL_RUNTIME_EVIDENCE | flight_recorder_smoke_test=PASSED | src/watchdog_service.cpp |
| FG005 | Update/version reporting | NO_SOURCE_FOUND |  | src/rawrxd_version.cpp |
| FG006 | Portable path handling (no developer-specific paths) | PARTIAL_RUNTIME_EVIDENCE | config_core_test=PASSED | src/rawrxd_core.c, src/settings_persistence.cpp |
| FG007 | Offline operation | SOURCE_IN_ROOT_BUILD |  |  |
| FG008 | Recover interrupted work | SOURCE_IN_ROOT_BUILD |  | src/rawrxd_state_mmf.cpp |
| FG009 | Resource leak absence over a workday simulation | NO_SOURCE_FOUND |  | src/sentinel_watchdog.cpp, src/thread_pool.cpp |
| FG010 | Installer / clean-install acceptance | NO_SOURCE_FOUND |  |  |
| FG011 | Open an unfamiliar large source file without freezing | PARTIAL_RUNTIME_EVIDENCE | ide_features=PASSED | src/RichEditEditorEngine.cpp, src/webview2/WebView2Container.cpp |
| FG012 | Edit and render correctly (syntax-aware) | SOURCE_PRESENT |  | src/RichEditEditorEngine.cpp |
| FG013 | Navigation: go-to-definition / find-references | NO_SOURCE_FOUND |  | src/semantic_search_impl.cpp, src/symbol_index_impl.cpp, src/symbol_table.cpp |
| FG014 | Multiple open files / tabs | SOURCE_PRESENT |  | src/view_state.hpp, src/workspace_model.cpp |
| FG015 | Undo/redo | PARTIAL_RUNTIME_EVIDENCE | ide_features=PASSED | src/transaction_journal.cpp |
| FG016 | Find/replace across buffer | SOURCE_PRESENT |  | src/semantic_search_impl.cpp |
| FG017 | Large file scroll performance | NO_SOURCE_FOUND |  | src/RichEditEditorEngine.cpp |
| FG018 | Editor theming / fonts | SOURCE_PRESENT |  |  |
| FG019 | IME / Unicode input | NO_SOURCE_FOUND |  | src/RichEditEditorEngine.cpp |
| FG020 | Print / export to PDF | NO_SOURCE_FOUND |  |  |
| FG021 | Open a workspace (folder) and index contents | PARTIAL_RUNTIME_EVIDENCE | ide_features=PASSED | src/symbol_index_impl.cpp, src/workspace_model.cpp |
| FG022 | Workspace switch without restart | NO_SOURCE_FOUND |  | src/UnifiedSessionState.cpp, src/workspace_model.cpp |
| FG023 | Recent-workspace list | NO_SOURCE_FOUND |  | src/settings_persistence.cpp |
| FG024 | File watcher / external change detection | PARTIAL_RUNTIME_EVIDENCE | ide_features=PASSED | src/file_manager.cpp |
| FG025 | Project / build configuration per workspace | SOURCE_PRESENT |  | src/settings_persistence.cpp |
| FG026 | Workspace search (symbol + text) | NO_SOURCE_FOUND |  | src/semantic_search_impl.cpp, src/vector_index.cpp |
| FG027 | Exclude / ignore files (.rawrxdignore) | SOURCE_PRESENT |  | src/symbol_index_impl.cpp |
| FG028 | Workspace save / open session | PARTIAL_RUNTIME_EVIDENCE | ide_lifecycle=PASSED, ide_features=PASSED | src/UnifiedSessionState.cpp, src/view_state.hpp |
| FG029 | Workspace permissions / read-only mode | PARTIAL_RUNTIME_EVIDENCE | workspace_path_policy_smoke=PASSED | src/workspace_model.cpp |
| FG030 | Workspace close releases all handles | SOURCE_IN_ROOT_BUILD |  | src/workspace_model.cpp |
| FG031 | Main window creates and shows | PARTIAL_RUNTIME_EVIDENCE | ide_lifecycle=PASSED |  |
| FG032 | Menu bar and command dispatch | SOURCE_PRESENT |  | src/slash_command_dag.cpp, src/unified_command_dispatch.cpp |
| FG033 | Sidebar / tool panels | SOURCE_PRESENT |  |  |
| FG034 | Status bar (readiness, model, GPU) | SOURCE_PRESENT |  |  |
| FG035 | Notifications / toast | SOURCE_PRESENT |  | src/sentinel_watchdog.cpp |
| FG036 | High DPI / scaling | NO_SOURCE_FOUND |  |  |
| FG037 | Accessibility (keyboard navigation) | SOURCE_PRESENT |  |  |
| FG038 | Theme toggle (dark/light) | SOURCE_PRESENT |  |  |
| FG039 | Window state persistence (size/position/maximized) | NO_SOURCE_FOUND |  | src/settings_persistence.cpp, src/view_state.hpp |
| FG040 | About / license dialog | NO_SOURCE_FOUND |  | src/rawrxd_version.cpp |
| FG041 | Code completion (LSP or native) | PARTIAL_RUNTIME_EVIDENCE | g51_inline_completion_acceptance=PASSED, ide_features=PASSED | src/rawrxd_LSPServer.cpp, src/semantic_code_intelligence.cpp |
| FG042 | Diagnostics (errors/warnings inline) | PARTIAL_RUNTIME_EVIDENCE | g52_problems_acceptance=PASSED, ide_features=PASSED | src/problem_panel_bridge.cpp, src/static_analysis_engine.cpp |
| FG043 | Hover / symbol info | NO_SOURCE_FOUND |  | src/semantic_code_intelligence.cpp, src/symbol_table.cpp |
| FG044 | Signature help | NO_SOURCE_FOUND |  | src/semantic_code_intelligence.cpp |
| FG045 | Rename symbol | NO_SOURCE_FOUND |  | src/semantic_delta_tracker.cpp, src/symbol_index_impl.cpp |
| FG046 | Code action / quick fix | NO_SOURCE_FOUND |  | src/safe_refactor_engine.cpp, src/static_analysis_engine.cpp |
| FG047 | Refactor: extract method | NO_SOURCE_FOUND |  | src/refactor_preview.cpp, src/safe_refactor_engine.cpp |
| FG048 | Formatting | NO_SOURCE_FOUND |  |  |
| FG049 | Inlay hints (type / parameter names) | NO_SOURCE_FOUND |  | src/semantic_code_intelligence.cpp |
| FG050 | Multi-cursor editing | NO_SOURCE_FOUND |  | src/RichEditEditorEngine.cpp |
| FG051 | All mandatory executables build | NO_SOURCE_FOUND |  |  |
| FG052 | No missing mandatory test executables | SOURCE_IN_ROOT_BUILD |  |  |
| FG053 | Conditional target audit | NO_SOURCE_FOUND |  |  |
| FG054 | C++ standard consistent (C++20 per README) | NO_SOURCE_FOUND |  |  |
| FG055 | MASM assembly builds and links | PARTIAL_RUNTIME_EVIDENCE | fabric_core_test=PASSED, genesis_conversation_accept=PASSED, genesis_abi_check=PASSED, fabric_ops_test=PASSED, fabric_model_test=PASSED, fabric_runtime_test=PASSED, fabric_pool_test=PASSED, fabric_nu_combiner=PASSED | src/asm/*.asm, src/asm/genesis/*.asm |
| FG056 | Zero-CRT native core builds | PARTIAL_RUNTIME_EVIDENCE | genesis_dependency_check=PASSED, genesis_conversation_accept=PASSED | src/SimpleCRT.asm |
| FG057 | Build reproducibility (same source → same binary) | NO_SOURCE_FOUND |  |  |
| FG058 | Incremental build correctness | NO_SOURCE_FOUND |  |  |
| FG059 | Clean build from scratch | NO_SOURCE_FOUND |  |  |
| FG060 | Build performance acceptable | NO_SOURCE_FOUND |  |  |
| FG061 | GGUF model loading and parsing | PARTIAL_RUNTIME_EVIDENCE | reap_gguf_independent_reader_test=PASSED, reap_tensor_bounds_test=PASSED, fabric_nu3200_layout=PASSED, ide_invalid_model=PASSED, fabric_model_test=PASSED, fabric_nu_combiner=PASSED | src/gguf2rom.cpp |
| FG062 | Model inventory and registry | SOURCE_PRESENT |  | src/model_registry_test.cpp |
| FG063 | Model quantization support (Q4_K, Q8_0, Q2_K) | PARTIAL_RUNTIME_EVIDENCE | q8k_byte_parity=PASSED, kquant_dot_parity=PASSED, quant_parity_cert=PASSED, reap_quant_range_test=PASSED, fabric_quant_test=PASSED, fabric_ops_test=PASSED | src/deep2/Deep2B41PackedDot.cpp, src/quant_ops.c, src/quant_ops.h |
| FG064 | Model stream / memory-mapped load | PARTIAL_RUNTIME_EVIDENCE | fabric_residency_test=PASSED, fabric_deep2_bridge=PASSED, fabric_boundary=PASSED, rawr_tensor_residency_budget=PASSED, ide_fabric=PASSED, ide_invalid_budget=PASSED, ide_under_budget=PASSED | src/rawrxd_model_stream.c, src/streaming_loader.cpp, src/streaming_loader.hpp |
| FG065 | Model hot-swap / reload without restart | PARTIAL_RUNTIME_EVIDENCE | ide_bridge_concurrent=PASSED | src/universal_model_hotpatcher.cpp, src/universal_model_hotpatcher.h |
| FG066 | Model unload releases memory | PARTIAL_RUNTIME_EVIDENCE | fabric_f1_lifecycle_test=PASSED, ide_bridge_concurrent=PASSED |  |
| FG067 | Model integrity / hash verification | PARTIAL_RUNTIME_EVIDENCE | fg067_model_integrity=PASSED |  |
| FG068 | Model metadata reporting (context, vocab, architecture) | PARTIAL_RUNTIME_EVIDENCE | fg068_model_metadata=PASSED, ide_features=PASSED |  |
| FG069 | Multiple models resident simultaneously | PARTIAL_RUNTIME_EVIDENCE | ide_bridge_concurrent=PASSED; DeepSeek R1 and Kimi K2 ran concurrently in one FabricSpace |  |
| FG070 | Model provenance recording | NO_SOURCE_FOUND |  | src/Deep2FleetContract.cpp |
| FG071 | Single-token generation (CPU) | PARTIAL_RUNTIME_EVIDENCE | deep2_multitoken_decode_parity=PASSED, ide_deep2=PASSED, fabric_runtime_test=PASSED; DeepSeek R1 and Kimi K2 each generated a first token on CPU through Fabric | tests/test_generate_one_token.cpp, tests/test_llama_decode.cpp |
| FG072 | Multi-token decode loop (CPU) | PARTIAL_RUNTIME_EVIDENCE | deep2_multitoken_decode_parity=PASSED, ide_deep2=PASSED, fabric_runtime_test=PASSED; DeepSeek R1 and Kimi K2 each generated four tokens on CPU through Fabric | src/deep2/Sampler.cpp, tests/test_llama_decode.cpp |
| FG073 | KV-cache correctness | PARTIAL_RUNTIME_EVIDENCE | deep2_persistent_kv_smoke=SKIPPED, fabric_runtime_test=PASSED | src/deep2/sovereign_kv_cache.cpp |
| FG074 | 24-layer forward pass complete (GPT-OSS) | SOURCE_IN_ROOT_BUILD |  | src/deep2/transformer_layers_avx512.asm |
| FG075 | Token delivery (actual generated tokens returned) | PARTIAL_RUNTIME_EVIDENCE | rawrxd_deep2_engine returned the generated tokens |  |
| FG076 | Numerical parity vs independent reference | PARTIAL_RUNTIME_EVIDENCE | native_logit_parity_test=PASSED, fabric_runtime_test=PASSED; Tokens match llama.cpp; late FFN layers and output head match NumPy within 1e-5 |  |
| FG077 | Deterministic generation (same seed → same output) | PARTIAL_RUNTIME_EVIDENCE | ide_bridge_concurrent=PASSED, fabric_pool_test=PASSED; MASM runtime output is bit-identical at 1/2/4/8 threads for DeepSeek R1 and Kimi K2 | src/deep2/Sampler.cpp |
| FG078 | Sampling strategies (top-p, top-k, temperature, greedy) | PARTIAL_RUNTIME_EVIDENCE | deep2_argmax_fixtures=PASSED | src/deep2/Sampler.cpp |
| FG079 | Prompt tokenization correctness | PARTIAL_RUNTIME_EVIDENCE | fabric_model_test=PASSED; Prompt token ids match llama.cpp for both models | src/deep2/Tokenizer.cpp, tests/test_chat_template.cpp |
| FG080 | Inference cancellation | PARTIAL_RUNTIME_EVIDENCE | ide_timeout=PASSED, ide_bridge_concurrent=PASSED, fabric_pool_test=PASSED, fabric_runtime_test=PASSED; MASM runtime cancellation released every lease at 1/2/4/8 threads for both models |  |
| FG081 | GPU device enumeration | PARTIAL_RUNTIME_EVIDENCE | deep2_gpu_code31_pnp_probe=PASSED | src/deep2/Deep2PeerDeviceGroup.hpp |
| FG082 | Single-GPU inference | SOURCE_IN_ROOT_BUILD |  | src/deep2/VulkanDevice.cpp |
| FG083 | Multi-GPU layer split (dual GPU) | SOURCE_IN_ROOT_BUILD |  | src/deep2/Deep2DualGpuRowSplit.cpp, src/deep2/Deep2PeerDeviceGroup.hpp |
| FG084 | Token delivery on GPU | SOURCE_IN_ROOT_BUILD |  |  |
| FG085 | GPU memory residency measurement | SOURCE_IN_ROOT_BUILD |  |  |
| FG086 | GPU device lost / reset recovery | PARTIAL_RUNTIME_EVIDENCE | deep2_lostseq_failure_injection=PASSED, quarantine_registry_test=PASSED |  |
| FG087 | No GPU memory leaks | SOURCE_IN_ROOT_BUILD |  | src/deep2/VulkanDeviceAllocator.cpp |
| FG088 | Vulkan compute shader execution | PARTIAL_RUNTIME_EVIDENCE | q4_0_gpu_parity_test=PASSED, deep2_q5k_gpu_stress=PASSED, deep2_vulkan_gdn_dispatch=PASSED |  |
| FG089 | GPU-CPU synchronization / fence | PARTIAL_RUNTIME_EVIDENCE | deep2_submission_completion_test=PASSED, deep2_submission_lifecycle=PASSED | src/deep2/VulkanDevice.cpp |
| FG090 | Multi-GPU heterogeneous scheduling | SOURCE_IN_ROOT_BUILD |  | Deep2DualGpuBalancer.cpp |
| FG091 | Integrated terminal launches | PARTIAL_RUNTIME_EVIDENCE | ide_lifecycle=PASSED | src/pty_terminal.hpp, src/sandboxed_terminal_test.cpp |
| FG092 | Terminal command execution | PARTIAL_RUNTIME_EVIDENCE | ide_lifecycle=PASSED | src/pty_terminal.hpp |
| FG093 | Debugger attach and launch | PARTIAL_RUNTIME_EVIDENCE | native_debug_session=PASSED, DapService_test=PASSED | src/debug_logger.cpp, src/win32_kernel_bridge_nomasm.cpp |
| FG094 | Breakpoints set/hit | PARTIAL_RUNTIME_EVIDENCE | source_debug_breakpoints=PASSED, ide_source_debug=PASSED |  |
| FG095 | Registers and memory inspection | PARTIAL_RUNTIME_EVIDENCE | source_debug_memory=PASSED, ide_source_debug=PASSED |  |
| FG096 | Step over / into / out of | PARTIAL_RUNTIME_EVIDENCE | source_debug_stepping=PASSED, ide_source_debug=PASSED |  |
| FG097 | Call stack view | PARTIAL_RUNTIME_EVIDENCE | source_debug_stack=PASSED, ide_source_debug=PASSED, CallStackIntegration_test=PASSED |  |
| FG098 | Watch / variable inspection | PARTIAL_RUNTIME_EVIDENCE | source_debug_watches=PASSED, ide_source_debug=PASSED |  |
| FG099 | Exception notification | PARTIAL_RUNTIME_EVIDENCE | source_debug_exceptions=PASSED, ide_source_debug=PASSED |  |
| FG100 | Terminate debug session cleanly | PARTIAL_RUNTIME_EVIDENCE | source_debug_terminate=PASSED, ide_source_debug=PASSED |  |
| FG101 | Git status / diff in IDE | NO_SOURCE_FOUND |  |  |
| FG102 | Git commit from IDE | NO_SOURCE_FOUND |  |  |
| FG103 | Git push/pull | NO_SOURCE_FOUND |  |  |
| FG104 | Branch create/switch | NO_SOURCE_FOUND |  |  |
| FG105 | Merge / conflict detection | NO_SOURCE_FOUND |  |  |
| FG106 | Stash | NO_SOURCE_FOUND |  |  |
| FG107 | Gitignore honored | NO_SOURCE_FOUND |  |  |
| FG108 | Remote repository browse | NO_SOURCE_FOUND |  |  |
| FG109 | Commit history view | NO_SOURCE_FOUND |  |  |
| FG110 | Collaborative session (live share) | NO_SOURCE_FOUND |  | src/remote_cluster, src/webrtc_signaling.cpp |
| FG111 | Agent task planning | PARTIAL_RUNTIME_EVIDENCE | agent_planner_controller=PASSED, agent_planner_live=PASSED |  |
| FG112 | Agent file edit (apply patch) | PARTIAL_RUNTIME_EVIDENCE | ide_features=PASSED |  |
| FG113 | Agent build/test invocation | PARTIAL_RUNTIME_EVIDENCE | agent_tool_exec_smoke=PASSED |  |
| FG114 | Agent self-test gate | PARTIAL_RUNTIME_EVIDENCE | agent_acceptance_smoke_negative=PASSED, agent_acceptance_smoke_positive=PASSED |  |
| FG115 | Agent rollback on failure | PARTIAL_RUNTIME_EVIDENCE | agent_ledger_undo_smoke=PASSED |  |
| FG116 | Agent bounded repair loop | PARTIAL_RUNTIME_EVIDENCE | agent_repair_loop_controller=PASSED, agent_repair_loop_live=PASSED |  |
| FG117 | Agent tool authority (sandbox) | PARTIAL_RUNTIME_EVIDENCE | native_tool_protocol_smoke=PASSED, workspace_path_policy_smoke=PASSED, computer_use_policy_smoke=PASSED, ide_features=PASSED | src/deep2/AgentToolAuthority.cpp, src/deep2/AgentToolRegistry.hpp |
| FG118 | Agent output reviewable | PARTIAL_RUNTIME_EVIDENCE | ide_features=PASSED | src/refactor_preview.cpp |
| FG119 | Agent session persistence | NO_SOURCE_FOUND |  | src/agent/agentic_loop_state.cpp |
| FG120 | Agent ↔ IDE integration (commands executed in IDE) | PARTIAL_RUNTIME_EVIDENCE | ide_features=PASSED |  |
| FG121 | Copilot chat panel | PARTIAL_RUNTIME_EVIDENCE | ide_ollama=PASSED, ide_deep2=PASSED, ide_fabric=PASSED, ide_unknown_backend=PASSED |  |
| FG122 | Copilot context awareness (open file as context) | SOURCE_PRESENT |  | src/CodebaseContextAnalyzer.h |
| FG123 | Copilot code suggestion (apply to editor) | PARTIAL_RUNTIME_EVIDENCE | ide_features=PASSED |  |
| FG124 | Model selection (switch models without restart) | SOURCE_PRESENT |  |  |
| FG125 | Copilot history / conversation restore | NO_SOURCE_FOUND |  | src/settings_persistence.cpp |
| FG126 | Copilot rate-limit / quota handling | SOURCE_IN_ROOT_BUILD |  | src/rate_limiting_engine.cpp |
| FG127 | Copilot streaming response | PARTIAL_RUNTIME_EVIDENCE | ide_ollama=PASSED, ide_deep2=PASSED |  |
| FG128 | Copilot safety filter | SOURCE_PRESENT |  |  |
| FG129 | Copilot usage telemetry | SOURCE_PRESENT |  | src/telemetry_collector.cpp |
| FG130 | Copilot offline mode (local model only) | PARTIAL_RUNTIME_EVIDENCE | ide_deep2=PASSED, ide_unavailable_backend=PASSED |  |
| FG131 | Failure detection (crash / exception / hang) | PARTIAL_RUNTIME_EVIDENCE | snap_process_guard_test=PASSED | src/sentinel_watchdog.cpp, src/watchdog_service.cpp |
| FG132 | Failure classification | SOURCE_PRESENT |  |  |
| FG133 | Bounded repair (REAP loop) | SOURCE_IN_ROOT_BUILD |  |  |
| FG134 | Rollback on failed repair | SOURCE_IN_ROOT_BUILD |  |  |
| FG135 | Transactional recovery | SOURCE_IN_ROOT_BUILD |  | src/transaction_journal.cpp |
| FG136 | Failure evidence capture | PARTIAL_RUNTIME_EVIDENCE | flight_recorder_smoke_test=PASSED | src/system_integrity_audit_trail.cpp, src/watchdog_service.cpp |
| FG137 | Recovery to last known good | SOURCE_IN_ROOT_BUILD |  |  |
| FG138 | Failure suppression of noise | SOURCE_PRESENT |  |  |
| FG139 | Genesis expression dispatch crash (blocker) | PARTIAL_RUNTIME_EVIDENCE | genesis_v3_expr=PASSED, genesis_v3_engines=PASSED |  |
| FG140 | Repository-scale ingestion (blocker) | PARTIAL_RUNTIME_EVIDENCE | genesis_v3_ingest=PASSED, genesis_v3_repo=PASSED |  |
| FG141 | Genesis cold start / restoration | PARTIAL_RUNTIME_EVIDENCE | genesis_restart_writer=PASSED, genesis_restart_reader=PASSED, genesis_generation_persistence_acceptance=PASSED |  |
| FG142 | Genesis knowledge acquisition (new subject) | PARTIAL_RUNTIME_EVIDENCE | genesis_conversation_accept=PASSED, genesis_sg002_acceptance=PASSED, genesis_curriculum_acceptance=PASSED |  |
| FG143 | Genesis unknown-subject abstention | PARTIAL_RUNTIME_EVIDENCE | genesis_conversation_accept=PASSED, genesis_sg002_acceptance=PASSED, genesis_query_response_acceptance=PASSED, genesis_sg002_oracle=PASSED |  |
| FG144 | Genesis bounded compositional reasoning | PARTIAL_RUNTIME_EVIDENCE | genesis_conversation_accept=PASSED, genesis_sg002_acceptance=PASSED, genesis_cli=PASSED, genesis_sg002_oracle=PASSED |  |
| FG145 | Genesis native code synthesis | PARTIAL_RUNTIME_EVIDENCE | genesis_v3_synth=PASSED, test_revision=PASSED, genesis_v3_e2e=PASSED |  |
| FG146 | Genesis generated-code correctness | PARTIAL_RUNTIME_EVIDENCE | genesis_v3_synth=PASSED |  |
| FG147 | Genesis general expression execution (blocker) | PARTIAL_RUNTIME_EVIDENCE | genesis_v3_expr=PASSED |  |
| FG148 | Genesis repository-scale ingestion (blocker) | PARTIAL_RUNTIME_EVIDENCE | genesis_v3_ingest=PASSED, genesis_v3_repo=PASSED, genesis_v3_session=PASSED |  |
| FG149 | Genesis synthesis snapshot export (blocker) | PARTIAL_RUNTIME_EVIDENCE | genesis_v3_snapshot=PASSED |  |
| FG150 | Genesis synthesis snapshot replay (blocker) | PARTIAL_RUNTIME_EVIDENCE | genesis_v3_snapshot=PASSED, genesis_v3_e2e=PASSED |  |
| FG151 | RAMF transactional write | PARTIAL_RUNTIME_EVIDENCE | genesis_v3_durable=PASSED, fg071_integration=PASSED, RwalJournalTest=PASSED, genesis_projection_transaction_acceptance=PASSED |  |
| FG152 | RAMF read consistency | PARTIAL_RUNTIME_EVIDENCE | genesis_v3_durable=PASSED, fg071_integration=PASSED, RampReconTest=PASSED, genesis_projection_acceptance=PASSED |  |
| FG153 | RAMF persistence across restart | PARTIAL_RUNTIME_EVIDENCE | genesis_v3_durable=PASSED, RidxPostingStoreTest=PASSED, genesis_restart_reader=PASSED |  |
| FG154 | RAMF expert registry (for HexMag/Genesis) | PARTIAL_RUNTIME_EVIDENCE | genesis_v3_ramf=PASSED, genesis_v3_engines=PASSED |  |
| FG155 | RAMF skill persistence (Genesis learned skills) | PARTIAL_RUNTIME_EVIDENCE | genesis_v3_durable=PASSED, genesis_v3_session=PASSED, genesis_v3_snapshot=PASSED |  |
| FG156 | RAMF rollback / versioning | PARTIAL_RUNTIME_EVIDENCE | genesis_v3_ramf=PASSED, genesis_v3_engines=PASSED |  |
| FG157 | RAMF size bound / eviction | PARTIAL_RUNTIME_EVIDENCE | genesis_v3_durable=PASSED, logical_arena_100x=PASSED |  |
| FG158 | RAMF concurrent access safety | PARTIAL_RUNTIME_EVIDENCE | genesis_v3_ramf=PASSED, genesis_v3_engines=PASSED |  |
| FG159 | RAMF corruption recovery | PARTIAL_RUNTIME_EVIDENCE | genesis_v3_durable=PASSED, genesis_v3_session=PASSED, fg071_integration=PASSED, genesis_sg002_acceptance=PASSED |  |
| FG160 | RAMF audit trail | PARTIAL_RUNTIME_EVIDENCE | genesis_v3_ramf=PASSED |  |
| FG161 | Image input loading | NO_SOURCE_FOUND |  | src/vision_encoder.cpp, src/vision_token_gate.cpp |
| FG162 | Vision encoder forward | NO_SOURCE_FOUND |  | src/vision_encoder.cpp, src/vision_quantized_encoder.cpp |
| FG163 | Image-to-text (caption) generation | SOURCE_IN_ROOT_BUILD |  | src/vision_encoder.cpp |
| FG164 | Image generation (Sunshine) | NO_SOURCE_FOUND |  |  |
| FG165 | Video generation | NO_SOURCE_FOUND |  |  |
| FG166 | Multimodal input fusion | NO_SOURCE_FOUND |  | src/vision_kv_isolation.cpp, src/vision_token_gate.cpp |
| FG167 | Audio input | PARTIAL_RUNTIME_EVIDENCE | stt_engine_test=PASSED | src/voice_assistant_manager.cpp, src/voice_chat.cpp |
| FG168 | Audio output (TTS) | PARTIAL_RUNTIME_EVIDENCE | tts_engine_test=PASSED | src/voice_assistant_manager.cpp, src/voice_chat.cpp |
| FG169 | Cross-modal retrieval (image ↔ text) | NO_SOURCE_FOUND |  | src/semantic_search_impl.cpp, src/vector_index.cpp |
| FG170 | Multimodal performance (TPS) | NO_SOURCE_FOUND |  | src/bench |
| FG171 | Full CTest campaign: zero unexplained failures | NO_SOURCE_FOUND |  |  |
| FG172 | Missing test executables resolved | SOURCE_IN_ROOT_BUILD |  |  |
| FG173 | All mandatory production executables build | NO_SOURCE_FOUND |  |  |
| FG174 | Release artifact package | NO_SOURCE_FOUND |  |  |
| FG175 | Daily-use workflows pass | NO_SOURCE_FOUND |  |  |
| FG176 | Deep2 end-to-end inference (all 24 layers + tokens) | SOURCE_IN_ROOT_BUILD |  |  |
| FG177 | Multi-GPU execution and teardown | SOURCE_IN_ROOT_BUILD |  | Deep2DualGpuBalancer.cpp |
| FG178 | Agentic engineering acceptance (bounded repair) | PARTIAL_RUNTIME_EVIDENCE | agentic_bugfix_controller=PASSED, agentic_bugfix_live=PASSED |  |
| FG179 | REAP bounded recovery passes | SOURCE_IN_ROOT_BUILD |  |  |
| FG180 | Production release certified | NO_SOURCE_FOUND |  |  |

## CTests not mapped to a gate

CompactPostingTest, adaptive_throughput_lock_smoke_test, agent_acceptance_propagation_smoke, agent_esp_test, autonomy_gates, autonomy_parity, backend_modifiers_smoke, compression_roundtrip_test, computer_use_ide_verify, cursor_parity_registry_smoke, deep2_attention_geometry_nan_regression, deep2_download_ownership_test, deep2_gdn_reference_contract, deep2_h11_prefill_parity, deep2_mla_geometry_test, deep2_mla_lifecycle_test, deep2_oneshot_ownership_test, deep2_qwen4exp_operator_contract, deep2_ring_ownership_test, deep2_snap_test, deep2_transfer_preflight_test, fabric_e2e_demo, fabric_phys_accept_test, gate2_manifest_consistency, genesis_beaconism_bridge_test, genesis_cert_harness, genesis_closure_test, genesis_creative_codec_test, genesis_epistemic_persist_harness, genesis_frontier_b01_test, genesis_frontier_b02_test, genesis_frontier_b03_test, genesis_frontier_b04_test, genesis_gcf_accept, genesis_rawr, genesis_side_tables_harness, genesis_unified_sync_acceptance, genesis_v3_engine, hexmag_reap_live_fail_closed, ide_bridge_chat, ide_editing, ide_genesis, ide_repair, ltt_q4k_gemv_proof, markdown_rtf_test, modelgenie_provider_parity, physical_backend_tensor_provider, q8k_dispatch_smoke, q8k_edge_tests, quant_scalar_smoke, rawr_fuzz_parsers, rawr_provider_acceptance_contract, rawr_reap_autofit_ir, rawr_reap_autofit_policy, rawr_reap_cli_contract, rawr_reap_execution_seal, rawr_reap_expert_layout, rawr_reap_runtime_plan, rawr_run_self_test, rawrxd_dual_agent_acceptance, rawrxd_native_action_executor_test, rawrxd_production_hardening, reap-floor-audit-smoke, reap_activation_optimizer_test, reap_activation_score_regression, reap_bank_contract_test, reap_budget_selection_regression, reap_calibration_state_test, reap_canonical_ir_test, reap_capture_policy_test, reap_cpu_capture_test, reap_export_budget_test, reap_general_encoder, reap_graph_compile_test, reap_logit_quality_regression, reap_mixed_precision_plan_test, reap_moe_routing_core_test, reap_moe_transform, reap_moerouter_link_test, reap_partial_loop_graph_test, reap_production_contracts, reap_q3k_codec_test, reap_q4k_to_q2k_test, reap_quant_profile_regression, reap_resume_integration_test, reap_saliency_accumulator_test, reap_selection_pipeline_regression, reap_selection_plan_regression, reap_transfer_failure_injection_test, reap_visit_schedule_test, reap_writer_general_convert, repair_host_cli, strata_chat_smoke, x1111_bridge_cpu_test, x1111_bridge_test, x1111_hotpatch_test, x1111_kernel_test, x1111_real_model_test

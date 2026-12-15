# Configuration Completeness Audit — 2026-11-28

HEAD: 2f8f323306
Scope: what remains to configure the project so it is "fully finished".
Posture: CERTIFIED=0 RELEASE=HELD PROMOTE=0 PUSHED=0.

## 1. Build configuration

Present:
- CMakePresets.json v3: ninja-release, linux-ninja-release, darwin-ninja-release,
  android-ndk-release, ios-xcode-release.
- Options: RAWRXD_ENABLE_HARDENING=ON, RAWRXD_ENABLE_LTO=ON,
  RAWRXD_ENABLE_CLANG_TIDY=OFF, RAWRXD_ENABLE_COVERAGE=OFF,
  RAWRXD_BUILD_WIN32IDE=ON, RAWRXD_BUILD_BENCHMARKS=OFF,
  RAWRXD_BUILD_TESTS=OFF, ENABLE_VULKAN=ON, ENABLE_CUDA=ON, ENABLE_HIP=ON,
  RAWRXD_BUILD_DEEP2_ENGINE, RAWRXD_REQUIRE_PRODUCT_DEPS.
- Verified: full all build GREEN (369 targets) with -DRAWRXD_BUILD_TESTS=ON.

Missing:
- CFG-01 No test preset. Tests are only built by manually adding
  -DRAWRXD_BUILD_TESTS=ON; ninja-release alone yields 0 tests.
- CFG-02 No preset pins the product configuration (Vulkan ON, hardening ON,
  LTO ON, Deep2 ON, tests ON) in one reproducible command.
- CFG-03 No clean/CI preset that matches ci.yml (which builds with
  -DENABLE_VULKAN=OFF -DGGML_VULKAN=OFF).
- CFG-04 No install/package preset or CPack configuration in the presets file.
- CFG-05 No toolchain presets for MSVC version pinning or Windows SDK selection.

## 2. Runtime configuration (rawrxd.config.json)

Present: editor, theme, inference, ollama, modelServer, agent, terminal,
debugger, reverseEngineering, performance, logging, features, voiceAutomation.

Missing / wrong:
- CFG-06 Hardcoded D:\rawrxd paths:
  modelServer.configPath, tiinyAI.command, gguf.command, pyre.command.
  The repo is at F:\rawrxd; these entries cannot resolve.
- CFG-07 features.vulkanCompute=false while Vulkan is the product GPU path.
- CFG-08 ollama.model="llama2" is stale; no model is pinned to an on-disk GGUF.
- CFG-09 No config version field and no schema; no migration/validation on load.
- CFG-10 No config search-path precedence (cwd vs exe dir vs user profile).
- CFG-11 No secrets/credential configuration (tokens, proxy auth) and no
  redaction policy.
- CFG-12 No per-backend selection config (CPU/Vulkan/CUDA/HIP) or fallback order.

## 3. Model configuration

Present: models/registry.json v14.0.0 with 5 entries; 20 GGUF files on disk
(including tinyllama, qwen2.5-coder, deepseek, nemotron, gemma3, gpt-oss).

Missing / wrong:
- CFG-13 Registry paths do not exist on disk: phi4.gguf, codellama-7b.gguf,
  deepseek-coder-6.7b.gguf, qwen3-8b.gguf.
- CFG-14 Registry omits every model actually present (tinyllama, qwen2.5,
  nemotron, gemma3, gpt-oss, kiminoto, ornith, starcoder2).
- CFG-15 No checksum/size validation in registry; no download/provenance fields.
- CFG-16 No model acquisition config for the blocked 671B and 1M-context gates.
- CFG-17 No default-model selection config that matches a present file.

## 4. Environment variable surface

- 643 distinct RAWRXD_* names found in src/include/tools.
- CFG-18 No curated, documented subset; no single config reference.
- CFG-19 No validation of unknown/typo env names; no conflict detection.
- CFG-20 Runtime flags (RAWRXD_MOE_TIMING, RAWRXD_AGENTIC_*, RAWRXD_ALLOW_GPU,
  RAWRXD_ALLOW_CLOUD, etc.) are not represented in rawrxd.config.json.

## 5. CI configuration

Present: 30 workflow files (ci, build, tests, quality, security-suite,
performance, resilience, hardening, release, fuzz, diagnostics, etc.).

Missing / wrong:
- CFG-21 ci.yml builds with Vulkan OFF, so the shipping GPU path is not gated.
- CFG-22 No required-check list / branch protection documented.
- CFG-23 No workflow that runs the 89-test ctest suite on the product preset.
- CFG-24 No model-asset staging step; model-gated tests skip silently.
- CFG-25 No release provenance workflow tied to G20.

## 6. Path and deployment configuration

- CFG-26 Hardcoded F:\rawrxd and C:\RawrXD_IDE.log in native code
  (main_win32.cpp:17-39,309).
- CFG-27 No portable root resolution (exe-relative or env override).
- CFG-28 No install layout / data directory / log directory configuration.
- CFG-29 No update/version manifest consumed at runtime.

## 7. Configuration milestones

| ID | Milestone | State |
|---|---|---|
| M-CFG-01 | Reproducible build presets (product + test + CI) | OPEN |
| M-CFG-02 | Portable runtime config (no D:\ paths) | OPEN |
| M-CFG-03 | Config schema + version + validation | OPEN |
| M-CFG-04 | Model registry reconciled to disk | OPEN |
| M-CFG-05 | Env var surface curated/documented | OPEN |
| M-CFG-06 | CI gates the product preset incl. Vulkan | OPEN |
| M-CFG-07 | Path/deployment configuration portable | OPEN |
| M-CFG-08 | Model acquisition + provenance config | OPEN |

## 8. Minimum path to "fully configured"

1. Add a `product` preset (Vulkan ON, hardening ON, LTO ON, Deep2 ON) and a
   `product-tests` preset (adds RAWRXD_BUILD_TESTS=ON).
2. Fix rawrxd.config.json to relative paths, vulkanCompute=true, and a real
   default model (tinyllama Q4_K_M).
3. Regenerate models/registry.json from on-disk GGUF metadata with checksums.
4. Add config version + schema validation and a documented search path.
5. Replace hardcoded F:\ paths with config/env resolution.
6. Add a CI job that configures the product-tests preset and runs ctest.
7. Publish a curated env-var reference (start with the ~20 runtime flags).
8. Add install/package configuration and a runtime version manifest.

## 9. Posture

Configuration gaps do not change certification. BUILD=GREEN, CTEST=86/89+2SKIP+1FAIL.
CERTIFIED=0 RELEASE=HELD PROMOTE=0 PUSHED=0.
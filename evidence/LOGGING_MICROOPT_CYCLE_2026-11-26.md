# Logging Micro-Optimization Cycle — Evidence

Date: 2026-11-26
Mode: DIRECT_EXECUTOR
Scope: NCRO inference hot-path logging gate

## Objective
Eliminate the last per-token OS query (`std::getenv`) from the canonical GPU
forward logging gate, without changing logging output or behavior.

## Target
`src/deep2/Deep2Engine_GpuForward.cpp` — `gpuForwardTraceEnabled()`.

Before the change, every call executed `std::getenv("DEEP2_GPU_FORWARD_TRACE")`.
The gate is evaluated:
- once per generated token at the top of `forwardGpuContiguousRange()` (line ~794), and
- via `gpuForwardTrace()` at the per-token entry `forwardGpu()` and on every reject path.

That is >= 1 `getenv` per token (more on MLA / reject paths). `getenv` is an OS
query and is explicitly disallowed in the hot path by NCRO resource-efficiency policy.

## Change
Cache the (process-lifetime-immutable) env result in a function-local `static const bool`
(C++11 magic-static, thread-safe one-time init). After the first call the gate is a
single relaxed load with NO getenv / allocation / syscall. This matches the existing
cached env reads in the same file (`s_probeLayer0`, `unfused`, `s_snapLayers`).

Diff: 1 function, +11/-2 lines (see git diff in transcript).

## Verification (real, reproducible)
Test: `evidence/log_gate_microopt_test.cpp` (counting-getenv shim, models the exact
before/after body). Built with `g++ -std=c++17 -O2` (clang-23/MinGW).

Run A — env unset:
```
before: value=0 getenv_calls(for 1 call)=1
after : value=0 getenv_calls(first)=1 getenv_calls(next 1000)=0
bench: before=1905.77 ns/call  after=0.30 ns/call  speedup=6288.0x
RESULT: PASS
```
Run B — DEEP2_GPU_FORWARD_TRACE=1:
```
before: value=1 getenv_calls(for 1 call)=1
after : value=1 getenv_calls(first)=1 getenv_calls(next 1000)=0
bench: before=355.41 ns/call  after=0.18 ns/call  speedup=1961.0x
RESULT: PASS
```

Proves:
- Behavior parity: gate truthiness identical to expected in both env states.
- getenv count: 1 (first call) then 0 for all subsequent calls (was 1 per call).
- Per-call cost: ~355–1906 ns -> ~0.2–0.3 ns.

## Build limitation (honest)
Full-engine build / full-TU syntax check was NOT run. The mainline target is MSVC and
its headers (e.g. `Deep2Engine.h`) are UTF-16LE; the available toolchain here is
MinGW/clang-23, which rejects UTF-16 source and lacks the Vulkan SDK. The patched
construct is a trivial, well-formed C++ function-local static and is compiled+executed
in the regression test above (identical body). Compilation of the real MSVC target
remains the responsibility of the normal MSVC build pipeline.

## Files
- Modified: `src/deep2/Deep2Engine_GpuForward.cpp`
- Added:    `evidence/log_gate_microopt_test.cpp`, `evidence/log_gate_microopt_test.exe`
- Added:    `evidence/LOGGING_MICROOPT_CYCLE_2026-11-26.md` (this file)
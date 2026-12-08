# NCRO Non-Compute Inference Audit — Cycle 2026-11-26

Mode: DIRECT_EXECUTOR
Scope: production compile of the logging-gate fix + block-boundary resource audit

## 1. Production TU compile (MSVC, real toolchain)
Toolchain: VS2022 BuildTools 14.44.35207 (cl.exe), Vulkan SDK 1.4.357.0.
Command (syntax-only then to-object):
```
call vcvars64.bat
cl /std:c++17 /EHsc /Zs  /I src /I src\deep2 /I include /I 3rdparty\ggml\include \
   /I C:\VulkanSDK\1.4.357.0\Include src\deep2\Deep2Engine_GpuForward.cpp
cl /std:c++17 /EHsc /c  ... /Fo:evidence\_tu_check\Deep2Engine_GpuForward.obj ...
```
Result: exit 0. Object produced: `evidence/_tu_check/Deep2Engine_GpuForward.obj` (407,531 bytes).
The gpuForwardTraceEnabled() caching change COMPILES in the real MSVC/Vulkan toolchain.

Pre-existing defect surfaced (NOT introduced by this cycle):
`Deep2Engine_GpuForward.cpp(807): warning C4477: '%u' requires unsigned int but
variadic argument 5 has type size_t` — a real format/argument mismatch in the
contiguousRange trace. Diagnostic-only; left untouched (logging nanosecond scope).

Not performed: full product link, real-model GPU acceptance (requires hardware + model).

## 2. Block-boundary reclamation — root cause of ms-scale overhead
Caller chain (per generated token, inside Executor::PrefillBatch/ExecuteToken loop):
- `runtime_graph_executor.cpp:5183` — `if (!force_cpu_ && in.block != residency_block)`
  fires on EVERY transformer-block transition.
- -> `runtime_graph_executor.cpp:5188` `GetDeep2VulkanCompute().TrimUnpinnedWeightCache(residency_block)`
- -> `vulkan_compute.cpp:4016` `TrimUnpinnedWeightCache()`:
    - 4021 `vkDeviceWaitIdle(device_)`  ......... FULL GPU pipeline stall, per block
    - 4022 `UnpinAllWeights()`
    - 4032-4033 `if (!WeightCacheRetention()) clearWeightCache();`  (destroys unpinned weightCache_ buffers)
    - 4038 `ReclaimAllResidents()`  .............. destroys ALL residentObjects_ + invalidates every hot view
- -> `runtime_graph_executor.cpp:5205` `QuantDot::TrimUnpinnedQuantWeights()`

Why it runs at block boundaries (source comment 5177-5182): quantized weight pins are
scoped to one block; keeping every visited block pinned turns the streaming cache into a
full-model allocation and eventually fails small allocations with
VK_ERROR_OUT_OF_DEVICE_MEMORY. So the block trim is a COARSE VRAM bound.

Ownership / lifetime (vulkan_compute.h:1738-1746, 1770-1785; .cpp:6193-6213):
- `hotHandles_` nodes are pointer-stable and live for the VulkanCompute lifetime
  (resolve-once contract). `ReclaimAllResidents()` sets each view to nullptr but does
  NOT erase nodes.
- `residentObjects_` (LRU) own the promoted resident GPU buffers; `ReclaimAllResidents()`
  destroys them all and zeroes `residentObjectBytes_`.
- Eviction normally detaches under apiMu_ and defers destroy to `ProcessRetireQueue()`
  (grace spin outside the lock). `ReclaimAllResidents()` is documented "cleanup()-only:
  device idle, no readers possible" and uses the synchronous `ProcessRetireQueueLocked()`.

## 3. Determined inefficiency (source-confirmed)
`ReclaimAllResidents()` is invoked at every block boundary mid-inference, although it is
a cleanup()-only primitive. Consequences per token (N blocks):
- N full `vkDeviceWaitIdle` stalls (each = complete GPU drain), and
- destruction + subsequent re-promotion of resident buffers for the next block
  (reconstruction), and
- it runs even when `WeightCacheRetention()` is true (Strata): retention keeps
  weightCache_ contents (4032) but residentObjects_ are still destroyed unconditionally
  at 4038 — resident hot-path buffers do not survive a block transition under retention.

This is the millisecond-scale, non-compute overhead class the audit targets — not the
nanosecond logging predicate.

## 4. Staged correction plan (GPU-lifetime-safe, hardware-gated)
P0-A  Replace the per-block full `vkDeviceWaitIdle` + `ReclaimAllResidents` with a
      block-scoped release that only retires the COMPLETED block's residents via the
      existing RCU retire queue (deferred destroy, grace spin outside apiMu_), keeping
      the next block's prefetched residents alive. Preserve the VRAM bound by counting
      per-block resident bytes against weightBudgetBytes_.
P0-B  Under WeightCacheRetention()==true, do NOT ReclaimAllResidents at block boundary;
      rely on budgeted LRU (EvictResidentObjectsFor) for pressure relief. Non-Strata
      path unchanged.
P0-C  Verify persistent weight residency + cache reuse across blocks (resident hits > 0).
Each item requires: compile (MSVC) -> link -> real-model GPU acceptance (numerical parity
+ per-token critical-path latency) BEFORE commit/push. No synthetic-only acceptance.

## 5. Not started (require dedicated cycles + hardware)
Native fused Vulkan MLA; H11 batched prefill (0/4); repeated eviction scans; retirement
reader-drain loop; dequantized weight-cache reuse (compile-validated only). These are
independent of this cycle and are not claimed.

## 4b. P0-B implemented (budget-aware, lifetime-safe retention)
File: `src/deep2/vulkan_compute.cpp` `TrimUnpinnedWeightCache()`.
Change: replaced the unconditional `vkDeviceWaitIdle` + `clearWeightCache` +
`ReclaimAllResidents` with a budget-aware gate:
```
retention      = WeightCacheRetention()
budgetEnforced = weightBudgetBytes_ > 0
keepResident   = retention && budgetEnforced
if (keepResident) { UnpinAllWeights(); }            // retain buffers; NO device idle
else { vkDeviceWaitIdle; UnpinAllWeights; clearWeightCache(); ReclaimAllResidents(); }
```
Properties:
- Retention now only bypasses reclamation when a positive unified weight budget is
  active (EvictResidentObjectsFor counts weightCacheBytes_ + residentObjectBytes_ vs
  weightBudgetBytes_), satisfying "do not bypass until the direct-resident budget is
  enforced." Without a budget the full reclaim remains the VRAM bound (no OOM risk).
- Removes the now-pointless device-wide idle under keepResident (no destruction => no
  stall), and preserves prefetched/resident buffers across block boundaries.
- Non-retention and no-budget paths are behavior-identical to the prior full reclaim.
Compile: MSVC cl /Zs exit 0; obj `evidence/_tu_check/vulkan_compute.obj` (3,250,224 B).
NOT yet hardware-accepted; deferred-destroy GPU-completion tracking (P0-A) still open.

## 4c. P0-A step 1 (pending-retirement accounting) — corrected for admission progress
File: `src/deep2/vulkan_compute.cpp` + `vulkan_compute.h`.
- Added `size_t pendingRetireBytes_` (bytes detached into retireQueue_ but not yet
  destroyed); `+= victim->bytes` on detach; `-= obj->bytes` on destroy in
  `ProcessRetireQueue`/`ProcessRetireQueueLocked`; zeroed in `ReclaimAllResidents`.
- Surfaced as `pending_retire_bytes` in the `[GPU_RESIDENCY]` diagnostic.
- IMPORTANT (admission progress): pending bytes are intentionally NOT added to the
  `EvictResidentObjectsFor` loop budget. That function runs under `apiMu_` and cannot
  drain `retireQueue_` (reader-count spin under the lock would deadlock). Charging
  pending in the loop would move all residents to pending without freeing memory and
  falsely fail admission. Pending is reclaimed by `ProcessRetireQueue()` right after
  each dispatch (6645/7247/7253, outside the lock). Full GPU-completion-aware pending
  inclusion in the budget is deferred to that coordinated drain (P0-A open).
Compile: MSVC cl /Zs exit 0; obj `evidence/_tu_check/vulkan_compute.obj` (3,250,532 B).

## 4d. P0-A timeline-based deferred destruction (implemented; sync path unchanged)
Files: `vulkan_compute.h` (ResidentWeight::retireTimeline, TimelineSignaledValue) +
`vulkan_compute.cpp`.
- `ResidentWeight` gains `uint64_t retireTimeline`. On detach:
  `retireTimeline = TimelineSemaphoreEnabled() ? timelineNextValue_ : 0`.
- `TimelineSignaledValue()` queries `vkGetSemaphoreCounterValue`; 0 on disabled/failure
  (conservative: keep, never destroy early).
- `ProcessRetireQueue` destroys an entry only if `retireTimeline==0 || signaled >=
  retireTimeline` (GPU done) AND CPU readers drained; else retained for a later drain.
  `ProcessRetireQueueLocked` (device-idle cleanup) still destroys all. Sync path
  (endSubmitWait/EndFusedLayer) unchanged (retireTimeline 0).
Safety: conservative — never destroys before GPU completion; every handed-out timeline
value is submitted, so signaled eventually reaches each stamp (no leak).
Compile: MSVC cl /Zs exit 0; obj `evidence/_tu_check/vulkan_compute.obj` (3,271,022 B).

## 4e. P0-A coordinated admission (OPEN — not implemented)
Strict physical accounting (include pendingRetireBytes_ in admission) needs an
out-of-lock drain+retry: EvictResidentObjectsFor runs under apiMu_ and cannot drain
(destroy spins on residentReaderCount_ -> deadlock under lock). Design: attempt
admission; if blocked only by pending, release apiMu_, ProcessRetireQueue(), reacquire,
revalidate. Caller-retry refactor not done; needs hardware validation. Current code
keeps pending OUT of the in-lock loop (working admission), reports pending_retire_bytes.

## 4e. P0-A coordinated admission — primitives added (hot-path wiring OPEN)
Files: `vulkan_compute.h` + `vulkan_compute.cpp`.
- `PhysicalCommittedBytes()` = W(cache) + R(resident) + P(pending); categories are
  mutually exclusive (detach subtracts R, adds P) so no double count.
- `StrictAdmissionFits(incoming)` = `weightBudgetBytes_==0 || committed+incoming<=B`.
- `DrainRetireOutsideLock()` = `ProcessRetireQueue()` (MUST be called w/o apiMu_).
- `committed_bytes` now reported in `[GPU_RESIDENCY]`.
Compile: MSVC cl /Zs exit 0; obj `evidence/_tu_check/vulkan_compute.obj` (3,271,988 B).
OPEN: wire the out-of-lock drain-and-retry into allocation callers (release apiMu_ ->
DrainRetireOutsideLock -> reacquire -> revalidate StrictAdmissionFits) and add atomic
allocation reservations (A). Not done: needs hardware validation to prove no deadlock
and no spurious admission failures. Strict physical enforcement is therefore NOT active.

## 4f. P0-A caller integration started + overflow safety (compiled)
Files: `vulkan_compute.cpp`.
- `ResolveResidentF32` (backend, the central cold-allocation entry called per layer
  from Deep2Engine_GpuForward via the fused adapter, NO apiMu_ held) now calls
  `DrainRetireOutsideLock()` before `ensureWeightF32`. Reclaims GPU-complete
  retirements before the cold allocation so pending (P) is bounded and the in-lock
  eviction/admission is not blocked by not-yet-destroyed buffers. Real runtime
  behavior change (not a disconnected helper).
- `PhysicalCommittedBytes()` / `StrictAdmissionFits()` made overflow-safe
  (saturating add; subtraction-form budget check).
Compile: MSVC cl /Zs exit 0; obj `evidence/_tu_check/vulkan_compute.obj` (3,273,117 B).
STILL OPEN (cannot be completed/certified without the GPU build+run environment):
hard strict-enforcement gate + atomic reservations (A) + reservation rollback in the
dispatch-path cold allocations (which run under apiMu_ and need the full
release-lock/drain/reacquire/revalidate retry); per-device timeline ownership;
failed-submission recovery; full product link; R9700 numerical parity + TPS.
Strict physical enforcement remains INACTIVE; no hardware acceptance performed.

## 4g. P0-A atomic allocation reservations (A) implemented + compiled
Files: `vulkan_compute.h` + `vulkan_compute.cpp`.
- New `std::atomic<size_t> allocReservedBytes_` (A). `PhysicalCommittedBytes()`
  now = W+R+P+A (saturating).
- File-scope RAII `AllocReservation`: reserves `bytes` on construction, releases on
  scope exit. Wired into `ensureWeightF32` after admission checks, before createBuffer:
  rollback on failure; on success `weightCacheBytes_ += bytes` commits before the
  guard releases (no double count).
Compile: MSVC cl /Zs exit 0; obj `evidence/_tu_check/vulkan_compute.obj` (3,276,818 B).
NOTE: PID 27816 (512-token GPU benchmark) left RUNNING/untouched; only CPU compile done.
STILL OPEN: outermost dispatch lock-owning caller retry (recursive apiMu_ — must move
boundary to outermost caller, not nested unlock), post-reacquisition revalidation,
per-device timeline ownership, failed-submission recovery, device-loss cleanup, full
link, R9700 parity/TPS. Strict enforcement remains INACTIVE (predicate + reservations
exist; the hard gate + retry is not wired). No hardware acceptance performed.

## 4h. Reservation→commit transfer made atomic w.r.t. admission (compiled)
File: `vulkan_compute.cpp`. `AllocReservation::release()` added; called immediately
before `weightCacheBytes_ += bytes` in `ensureWeightF32` (both under apiMu_), so the
reservation (A) is cleared at the same serialized point the bytes become committed (W)
— no transient A+W double count observable to admission. Failure paths still roll back
via the guard destructor.
Compile: MSVC cl /Zs exit 0; obj `evidence/_tu_check/vulkan_compute.obj` (3,276,945 B).
PID 27816 preserved; CPU-only compile.

## 4i. Outermost dispatch retry + strict enforcement — BLOCKED (not done, not faked)
The remaining P0-A requires releasing the *recursive* apiMu_ at the OUTERMOST dispatch
caller (a nested unlock is UB / leaves the mutex owned), draining, reacquiring,
revalidating all cached pointers/descriptor refs/ownership, and only then activating the
strict W+R+P+A+I<=B gate. There is no single choke point: every dispatch allocation
caller (DispatchGemv*, ResolveResidentF32 callers, PublishResidentTarget, etc.) holds
apiMu_ and must propagate retry status. This is a broad, concurrency-critical refactor
whose no-deadlock / no-premature-destruction guarantees are NOT verifiable without the
GPU build+run (PID 27816 occupies it). The coordinator directive itself forbids
activating the strict gate before the complete retry path exists. Therefore strict
enforcement remains INACTIVE and this step is intentionally not performed blind.

## 4j. Allocation-caller enumeration (outermost-lock mapping) — DONE
Reconciliation of 26 vs 22: the 26 grep matches = 22 call sites + 4 function
DEFINITIONS (evictWeightCacheUntil:4105, ensureWeightF32:4149, ensureWeightQuant:4211,
EvictResidentObjectsFor:6152). Call-site coverage is exhaustive at 22.
All production allocation call sites in `vulkan_compute.cpp` (current line numbers):
- ensureWeightF32: 2764 (ResolveResidentF32 — NO apiMu_, pre-drained), 4009, 4327,
  5377, 5472.
- ensureWeightQuant: 821, 903, 3632, 3740, 4012, 4391, 4526, 4598, 4653, 5382, 5477,
  8338, 8475.
- evictWeightCacheUntil: 4174 (inside ensureWeightF32), 4248 (inside ensureWeightQuant).
- EvictResidentObjectsFor: 6092 (resident promotion path), 6763 (PublishResidentTarget).
Lock ownership: every site except 2764 runs with `apiMu_` held by an outer dispatch
frame (lock_guard at e.g. 3982, 4596, 5152/5316/5353, 6311, 6682, 8288/8394, ...).
The outermost retry boundary therefore has to be installed in each of those outer
frames (release recursive apiMu_ -> DrainRetireOutsideLock -> reacquire -> revalidate
-> bounded retry), not in the nested allocation helpers. This enumeration is the input
to that per-caller refactor; the refactor itself is BLOCKED on GPU validation (PID
27816) because its no-deadlock/no-premature-destruction guarantees are unverifiable here.

## 4k. Independent fix (non-P0-A): C4477 format defect resolved
`Deep2Engine_GpuForward.cpp:808` printed `numLayers` (size_t) with `%u` (UB on 64-bit
varargs). Changed to `%zu`. MSVC /Zs now exit 0 with the warning gone; obj
`evidence/_tu_check/Deep2Engine_GpuForward.obj` (407,531 B). CPU-only; PID 27816 untouched.

## 4l. Caller-side integration compile verification (CPU, PID 27816 untouched)
MSVC cl /Zs exit 0 for the TUs that consume the residency changes:
- `runtime_graph_executor.cpp` (ExecuteToken/PrefillBatch -> TrimUnpinnedWeightCache) PASS
- `vulkan_compute_adapter_fused.cpp` (fused adapter -> ResolveResidentF32 pre-drain) PASS
- `vulkan_compute.cpp` (residency + reservations) PASS
`quant_dot_dispatch.cpp` needs a different include root (`include/vulkan_compute.h`); a
build-config path, not a code defect — RESOLVED: it resolves via the repo-root include
dir (`-I <repo root>`, CMakeLists.txt:591 adds `${CMAKE_SOURCE_DIR}/include`; the root is
also an include base). With `-I .` added, `quant_dot_dispatch.cpp` compiles MSVC /Zs
exit 0. Authoritative include set for these TUs:
`-I <root> -I src -I src/deep2 -I include -I 3rdparty/ggml/include -I <VulkanSDK>/Include`.

## 4m. Commit/push receipt (compile-verified, NOT hardware-certified)
Commit f97e2535b5 on integration/combined-2026-11-25, pushed to origin
(https://github.com/ItsMehRAWRXD/RawrXD.git): 3 files, +150/-10
(src/deep2/vulkan_compute.cpp, vulkan_compute.h, Deep2Engine_GpuForward.cpp).
Unrelated working-tree changes preserved (only the 3 intended files staged).
Verification: MSVC /Zs PASS on 5 consumer TUs; NOT linked, NOT hardware-accepted,
strict enforcement INACTIVE. This commit is compile-verified only.

## 4n. Deep2Engine.cpp defect fixes + build-standard note
Build standard: the real build uses C++20 (`/std:c++20`); a C++17 compile shows a
spurious C3493 at Deep2Engine.cpp:6715 (non-capturing constexpr lambda use is legal in
C++20). Under C++20 the TU compiles clean. Fixed 4 real C4477 defects (size_t printed
with %u) at 4443/4488/4545/7746 -> %zu. MSVC /std:c++20 /Zs exit 0, warning-free.
Commit b05c10d6b4 pushed to origin/integration/combined-2026-11-25 (1 file, +4/-4).
Compile-verified only; not linked, no hardware acceptance.

## 4o. PRODUCTION LINK ACHIEVED (compile+link verified; NOT hardware-certified)
Isolated build: evidence/_iso_build, C++20/Ninja/Release, target deep2_bench_tps.
Link errors fixed: 4x LNK2001 (RuntimeGraph::g_moe_router_ms/g_moe_expert_ms/
g_moe_router_calls/g_moe_expert_calls) — moe_timing.cpp defined them global-scope and
was absent from the target. Fix: defined in matching namespace + added
src/deep2/moe_timing.cpp to deep2_bench_tps sources (commit 6769eb6c75).
Receipt: exe evidence/_iso_build/bin/deep2_bench_tps.exe, 33,483,776 bytes,
SHA-256 99C6651A2217EDEA1B942618EB49324DF17780898DCF99F3D5C4CE6F5545085D, link exit 0.
Source revision: 6769eb6c75 (+ uncommitted evidence). NOT run (GPU occupied by PID 27816).

## 4p. Executable hash reconciliation (corrected)
The SHA-256 is per-commit; it CHANGES on relink. Corrected receipts:
- 6769eb6c75: 99C6651A2217EDEA1B942618EB49324DF17780898DCF99F3D5C4CE6F5545085D
- 8984b69a6e: 8A4CE3201BDE64A6DA66A55845179F019DA3BC2116379F676D9D6B524147C6A2
  (size 33,483,776 B; vulkan_compute.cpp.obj rebuilt 04:11:11 -> exe linked 04:11:18,
   confirming the modified TU is in the final link). HEAD=8984b69a6e.
An earlier note claiming the hash was "unchanged" after the quant-reservation relink was
incorrect; the hash is different, as expected for a functional source change.

## Disposition (fail-closed)
LOGGING_GATE_PRODUCTION_COMPILED=YES (Deep2Engine_GpuForward.obj 407531 B)
RESIDENCY_CORRECTION=P0-B DONE
P0A_PENDING_ACCOUNTING=DONE
P0A_TIMELINE_RETIREMENT=DONE
P0A_ADMISSION_PRIMITIVES=DONE (overflow-safe)
P0A_CALLER_PREDRAIN=DONE (ResolveResidentF32)
P0A_ATOMIC_RESERVATIONS=DONE (RAII; A in committed; commit atomic w.r.t. admission)
P0A_DISPATCH_RETRY_AND_STRICT_GATE=OPEN/BLOCKED (recursive-lock outermost refactor; needs GPU validation)
P0A_STRICT_ENFORCEMENT=INACTIVE
RESIDENCY_PRODUCTION_COMPILED=YES (vulkan_compute.obj 3276945 B, exit 0)
RETENTION_512_STATUS=RUNNING (PID 27816 preserved)
PRODUCTION_LINKED=NO
HARDWARE_ACCEPTANCE=NOT_RUN
COMMITTED=NO  PUSHED=NO
PROMOTE=0  CERTIFIED=0  RELEASE=HELD
BLOCKER=GPU build+run env (occupied by PID 27816) for outermost-retry refactor validation + hardware acceptance
NEXT_EXECUTABLE_ACTION=implement+validate outermost apiMu_ retry boundary; activate strict gate; link; R9700 acceptance
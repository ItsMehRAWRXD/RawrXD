# Genesis NU-UN Convergence Layer

Unified resource-adaptive execution authority connecting HexMag, Genesis NU-UN,
GREED, Deep2, REAP and RAMF through a single native dispatch ABI.

## Repository location

`F:\rawrxd\src\asm\convergence/`

## Architecture

```
RawrXD IDE / CLI / Copilot
          |
   Unified Dispatcher (nu_dispatch)
          |
   Native-first execution  <--->  Optional neural fallback
   (Genesis NU-UN)                    (Deep2 / REAP)
          |
   GREED resource scheduling
   GREED capability acquisition
   RAMF persistent publication
```

## Files

| File | Purpose |
|------|---------|
| `greed_native.inc` | Shared GREED ABI (resources, budget, capabilities, experts, streams, ledger, requests) |
| `greed_native.asm` | Computational core: budgeting, streaming, capability selection, eviction, ledger, verified execution |
| `greed_win64.asm` | Windows hardware discovery (memory, CPU, disk) and bounded synchronous file reads |
| `greed_adaptive.asm` | Adaptive chunk sizing, streaming latency estimation, residency scoring |
| `nu_convergence.inc` | NU-UN convergence ABI (context, job, acquisition, certificate) |
| `nu_convergence.asm` | Native-first dispatch, generation validation, cancellation, acquisition selection, certification |
| `nu_registry.inc` | Persistent registry ABI (stable identifiers, no process-local pointers) |
| `nu_registry.asm` | Registry find and runtime capability rebinding |
| `nu_stream_bridge.asm` | Bounded streaming bridge with consume callback |
| `nu_final.inc` | Acquisition authority ABI (candidate, authority, receipt) |
| `nu_final.asm` | Verified acquisition and publication (evaluate, measure, publish) |
| `nu_induction.asm` | Bounded hypothesis induction: 16 primitive operations, held-out validation |
| `nu_compose_native.asm` | Bounded computational composition (expression program execution) |
| `nu_induction_test.asm` | Acceptance harness: discovery, held-out rejection, ambiguity rejection, composition, streaming arithmetic |
| `nu_convergence_test.asm` | Acceptance harness: dispatch, generation validation, cancellation, certification |
| `build_convergence.cmd` | Build and run all acceptance tests |

## Build

Run from a Visual Studio x64 developer command prompt:

```cmd
cd F:\rawrxd\src\asm\convergence
build_convergence.cmd
```

This assembles all modules with `ml64 /nologo /c /W3 /WX`, builds two libraries,
links two zero-CRT acceptance executables against `kernel32.lib`, and runs them.

## Acceptance gates

**Induction test (nu_induction_test.exe):**

1. Discover unsigned minimum from training examples
2. Reject contradictory held-out evidence
3. Reject ambiguous evidence
4. GCD(48,18) = 6
5. Division by zero rejected
6. Compose LCM(12,18) = 36
7. Adaptive double-buffer chunk sizing
8. Insufficient memory rejected
9. Streaming latency estimate

**Convergence test (nu_convergence_test.exe):**

1. Native dispatch without neural model
2. Unknown capability abstains (NU_UNAVAILABLE)
3. Stale generation rejected (NU_STALE)
4. Cancellation (NU_CANCELLED)
5. Neural mode without backend (NU_UNAVAILABLE)
6. Certification fails on incomplete acceptance mask
7. Certification passes on complete acceptance mask

## Design properties

- **Zero CRT:** No C runtime, no heap allocation, no external calls in the computational core.
- **Zero mandatory tensors:** Native execution does not require neural weights, GPU, or AVX-512.
- **Caller-owned memory:** All buffers supplied by the caller; no internal static state.
- **Bounded resources:** 50 MB persistent budget, 1M registry entries, 256 composition steps.
- **Generation ownership:** Stale capabilities are rejected; dispatch is serialized via atomic gate.
- **Independent verification:** Every capability has separate ExecuteProc and VerifyProc callbacks.
- **Cooperative cancellation:** Cancel address checked at each dispatch gate.
- **Authoritative publication:** `nf_acquire` uses evaluate-measure-publish protocol with rollback.

## Integration

The convergence layer is designed to connect against existing repository implementations:

- **HexMag:** Map HX_EXPERT registrations into GR_CAPABILITY records
- **Genesis:** Bind reasoning, synthesis and learned-skill execution procedures
- **Deep2:** Register optional neural execution and token-delivery callbacks
- **REAP:** Own resource leases, execution failure handling and backend teardown
- **RAMF:** Persist NU_RECORD descriptors and verified skill representations

The existing HexMag V1/V2 implementations remain unchanged and certified.

## Status

Source supplied and assembly-ready. Acceptance tests not yet executed in this turn.
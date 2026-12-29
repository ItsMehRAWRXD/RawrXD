# HexMag MoE — Native Sparse Expert Execution Fabric

## Overview

HexMag MoE is a dependency-free, Windows x64 MASM implementation of a sparse
mixture-of-experts execution core. It serves as the shared native execution
fabric through which RawrXD selects, executes, verifies, and retains
specialized capabilities — neural (Deep2/REAP), cognitive (Genesis/RAMF), and
constructive (compiler/synthesis) experts.

All routines follow the Microsoft x64 calling convention, use the x87/FPU for
transcendental math, and SSE for FP32 vector math. There are **zero external
runtime imports**, **no CRT**, and **no third-party dependencies**. The caller
owns all memory.

## Directory layout

```
src/asm/hexmag/
├── README.md            # This file
├── v1/                  # HexMag MoE V1 — core 5-procedure kernel
│   ├── hexmag_moe.asm   # hx_route, hx_exp, hx_mix, hx_dense, hx_forward
│   ├── test.c           # Independent numerical acceptance harness (10,000 routing trials)
│   ├── linux_check.py   # Linux translation/verification script (gcc + python)
│   └── receipt.txt      # Actual Linux execution receipt
└── v2/                  # HexMag MoE V2 — adds hx_project and hx_swiglu
    ├── hexmag_moe.asm   # All V1 procedures + hx_project, hx_swiglu
    ├── test.c           # Extended acceptance harness (swiglu + router projection)
    ├── linux_check.py   # Linux translation/verification script
    └── receipt.txt      # Actual Linux execution receipt
```

## ABI reference

All exported procedures use `__attribute__((ms_abi))` on the C/C++ side.

### HXPick (routing output)
```c
struct HXPick {
    uint32_t id;     // selected expert index
    float  weight;   // normalized softmax weight
};
static_assert(sizeof(HXPick) == 8);
```

### HXJob (sparse forward)
```c
struct HXJob {
    const float* scores;         // router scores, length n
    const float** experts;       // array of n pointers to row-major weight matrices
    const float* input;          // input vector, length input_dim
    float* output;               // output vector, length output_dim (zeroed by hx_forward)
    float* scratch;              // per-expert scratch, length output_dim
    HXPick* picks;               // top-k picks, length k
    uint32_t n;                  // expert count (<= 65536)
    uint32_t k;                  // top-k (<= n)
    uint32_t input_dim;
    uint32_t output_dim;
};
static_assert(sizeof(HXJob) == 64);
```

### Exported procedures

| Procedure | Signature | Purpose |
|-----------|-----------|---------|
| `hx_route` | `int hx_route(const float *scores, uint32_t n, uint32_t k, HXPick *out)` | Deterministic top-K routing with softmax-normalized weights. Returns 1 on success, 0 on invalid input. |
| `hx_exp` | `float hx_exp(float x)` | x87 exponential, intended for finite x >= -80. |
| `hx_dense` | `void hx_dense(float *out, const float *x, const float *w, uint32_t input_dim, uint32_t output_dim)` | Row-major dense matrix-vector multiply (W is input_dim x output_dim). |
| `hx_mix` | `void hx_mix(float *out, const float *expert, uint32_t dim, float weight)` | `out += weight * expert`. |
| `hx_forward` | `int hx_forward(const HXJob *job)` | Complete sparse expert forward: route -> validate -> clear output -> dispatch selected experts -> mix. Returns 1 on success. |
| `hx_project` | `void hx_project(float *out, const float *input, const float *router_weights, uint32_t input_dim, uint32_t expert_count)` | Router projection (alias for hx_dense). Produces raw scores. |
| `hx_swiglu` | `void hx_swiglu(float *gate, const float *up, uint32_t count)` | SwiGLU: `gate[i] = gate[i] * sigmoid(gate[i]) * up[i]`. In-place on gate. |

### V2 additions (hx_project, hx_swiglu)

- `hx_project` is a thin alias over `hx_dense`, producing raw router logits from learned weights.
- `hx_swiglu` implements the nonlinear SwiGLU activation used in modern expert MLPs.

## Build (Windows, MSVC)

From a Visual Studio x64 developer command prompt (or with `vcvars64.bat` run):

```bat
rem Assemble V2
ml64 /nologo /c /W3 /WX /Fo hexmag_moe_v2.obj src\asm\hexmag\v2\hexmag_moe.asm

rem Compile test harness
cl /nologo /O2 /W3 /WX /Fe test_v2.exe src\asm\hexmag\v2\test.c hexmag_moe_v2.obj

rem Run acceptance
test_v2.exe
```

Expected output:
```
SWIGLU=PASS 201
ROUTER_PROJECTION=PASS
SPARSE_FORWARD=PASS
ROUTING_TRIALS=10000 PASS
INVALID_INPUT=PASS
DENSE=PASS
MIX=PASS
```

For V1, substitute the `v1\` paths; expected output:
```
SPARSE_FORWARD=PASS
ROUTING_TRIALS=10000 PASS
INVALID_INPUT=PASS
DENSE=PASS
MIX=PASS
```

## Build (Linux verification)

```bash
python3 linux_check.py
```
This translates the MASM syntax to GNU-compatible assembly, compiles with `cc`, links against `-lm`, and runs the harness. Verified on Linux in prior execution.

## Non-functional properties

- **Zero CRT:** No C runtime, no heap allocation, no imports.
- **Caller-owned memory:** All buffers supplied by the caller; no internal static state beyond register use.
- **Deterministic:** Top-K selection is deterministic given identical scores.
- **No aliasing:** Caller must ensure input/output buffers do not overlap where documented.
- **Bounds:** `n <= 65536`, `k <= n`, all scores must be finite (not NaN/Inf).

## Integration contract (proposed)

HexMag is intended to become the shared expert execution fabric. The proposed
unified expert descriptor (not yet implemented in this module) would be:

```
HX_EXPERT STRUCT 8
    ExpertId          QWORD ?
    Generation        QWORD ?
    CapabilityMask    QWORD ?
    ExpertKind        DWORD ?   ; neural / cognitive / constructive
    Flags             DWORD ?
    Context           QWORD ?
    ScoreProc         QWORD ?
    ExecuteProc       QWORD ?
    VerifyProc        QWORD ?
    SerializeProc     QWORD ?
    RestoreProc       QWORD ?
    ReleaseProc       QWORD ?
    ProvenanceId      QWORD ?
    ExecutionBudget   QWORD ?
HX_EXPERT ENDS
```

The five original procedures (`hx_route`, `hx_exp`, `hx_mix`, `hx_dense`,
`hx_forward`) are preserved unchanged in V2 for backward compatibility.

## Certification status

```
HEXMAG_V1_SOURCE=IMPLEMENTED
HEXMAG_V2_SOURCE=IMPLEMENTED
LINUX_NATIVE_EXECUTION=PASS (V1 and V2)
ROUTER_PROJECTION=PASS (V2)
SWIGLU_ACTIVATION=PASS (V2)
TOP_K_TRIALS=10000/10000 (V1 and V2)
EXTERNAL_RUNTIME_IMPORTS=0
WINDOWS_ML64_VERIFICATION=PENDING   <- verify on this machine
PRODUCTION_CERTIFICATION=HELD
```

Windows ML64 verification is the remaining gate for this check-in.
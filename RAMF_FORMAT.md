# RAMF — RawrXD Assembly Model Format

## Status
Phase 1 prototype. Native executable model format: inference instructions + encoded intelligence in a single COFF/DLL/EXE, no GGUF intermediate.

## Rationale

GGUF separates model data (tensors + metadata) from execution machinery (llama.cpp or similar). RAMF collapses that boundary: the model *is* the executable. Native x64 MASM code performs inference directly on embedded encoded representations, with REAP-based reconstruction metadata for knowledge sections.

## File Identity

- Magic: `RAMF\x01` (8 bytes at file offset 0 for DLL/EXE; embedded as a symbol/section in COFF .obj)
- Container: standard PE32+ (COFF object for linking; DLL or EXE for direct execution)
- No `.gguf` dependency. No external model loader required.

## Section Layout

| Section | Purpose | Contents |
|---|---|---|
| `.text` | Native reasoning instructions | x64 MASM inference kernels (matmul, attention, RMSNorm, sampler, forward pass) |
| `.rdata` | Immutable constants | Scale factors, quantization parameters, fixed tables |
| `.rgie` | Generative intelligence representation | RGIE-encoded reasoning traces / generative weights |
| `.semantic` | Encoded semantic relationships | Knowledge graph edges, token embeddings, concept mappings |
| `.knowledge` | Compressed knowledge representation | REAP-compressed knowledge payload |
| `.reap` | Reconstruction metadata | REAP decompression dictionaries, section offsets, validity hashes |
| `.verify` | Verification information | Behavioral equivalence hashes, self-test vectors, parity anchors |
| `.exports` | Native inference interface | Export directory entries: `ramf_init`, `ramf_forward`, `ramf_token`, `ramf_query` |

## COFF Object (.obj) Stage

Before linking to a DLL/EXE, RAMF exists as a COFF object with:

- Named sections matching the layout above (MASM `SECTION` directives)
- Public symbols: `ramf_init`, `ramf_forward`, `ramf_token`, `ramf_query`, `ramf_verify`
- Import stubs only for kernel32 (VirtualAlloc, VirtualProtect, GetLastError) — everything else is self-contained
- Relocation-free where possible (RIP-relative addressing within sections)

## PE DLL / EXE Stage

After linking:

- Standard PE32+ headers
- Custom section names recognized by the RAMF loader
- Entry point: `ramf_init` (DLL) or `WinMain`/`main` (EXE)
- Exported inference API (see below)

## Native Inference Interface (C-compatible)

```c
typedef int64_t ramf_token_t;
typedef struct {
    int32_t version;        // RAMF format version (1)
    int32_t vocab_size;
    int32_t ctx_len;
    int32_t dim;
    int32_t n_layers;
    int32_t n_heads;
    int32_t n_kv_heads;
    int32_t quant_type;     // 0=f32, 1=q4_0, 2=q8_0, ...
    int64_t knowledge_bytes; // size of .knowledge section
    int64_t reap_metadata_bytes;
    uint32_t verify_hash[4]; // self-test hash
} ramf_header_t;

typedef struct {
    void*   ctx;            // opaque context (allocated by ramf_init)
    int32_t (*init)(const void* model_base, size_t model_size, ramf_header_t* out_header);
    int32_t (*forward)(void* ctx, const ramf_token_t* tokens, int32_t n_tokens, ramf_token_t* out_token, float* out_logits);
    int32_t (*token)(void* ctx, float* logits, ramf_token_t* out_token); // sampling
    int32_t (*query)(void* ctx, const char* prompt, char* out, int32_t out_cap);
    int32_t (*verify)(void* ctx, uint32_t* out_hash); // behavioral self-test
    void    (*free)(void* ctx);
} ramf_api_t;

// Exported from the RAMF DLL/EXE
extern "C" __declspec(dllexport) int32_t ramf_get_api(ramf_api_t* api);
```

## REAP Integration

- `.reap` section contains decompression metadata for `.knowledge` and `.semantic`
- `REAP-COFF`: compress object-file sections at build time
- `REAP-SEM`: deduplicate equivalent semantic representations
- `REAP-CONST`: deduplicate embedded constants in `.rdata`
- `REAP-EXEC`: reconstruct executable representation at load time (section relocation, pointer patching)
- `REAP-VERIFY`: validate reconstruction against `.verify` hashes before execution

## Build Pipeline

```
Pure MASM source (.asm)
    ↓ ml64.exe /c
Native COFF object (.obj) with custom sections
    ↓ REAP compression (optional)
Compressed COFF object (.obj)
    ↓ link.exe /DLL
Native executable model (.dll or .exe)
    ↓ RAMF loader (request-scoped)
Request-scoped intelligence execution
```

## Phase 1 Target

- Under 16 KB of executable logic (prototype; target scales to ~16 MB)
- Embedded knowledge: fixed-size table (no predetermined size — measured after implementation)
- One forward pass: token-in → token-out, no GGUF, no external model file
- Build verified with `ml64.exe` + `link.exe` on x64 Windows

## Non-Goals for Phase 1

- Competitive general-purpose intelligence (knowledge payload is unknown and variable)
- GGUF import/export (GGUF is intentionally excluded)
- GPU kernels (Phase 1 is CPU x64 only; AVX-512 optional)
- REAP decompression at runtime (Phase 1 stores knowledge uncompressed; REAP metadata section is present but informational)

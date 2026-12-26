; ============================================================================
; nu_combiner_contract.inc -- NU Combiner Contract V1 (NEW-DEFINED, x64 MASM)
; ============================================================================
; Provenance: NEW-DEFINED contract layered over RECOVERED Fabric APIs
; (src/fabric/fabric_constants.inc and src/fabric/fabric_layout.inc).
; Never represent NEW-DEFINED semantics as recovered original NU behavior.
; COMBINER_SEMANTICS = ORACLE_REQUIRED.
; Zero CRT / Qt / Python dependencies.
; ============================================================================

NU_COMBINER_CONTRACT_VERSION    EQU 1

; Backend IDs (NEW-DEFINED)
NU_BACKEND_UNAVAILABLE          EQU 0
NU_BACKEND_CPU_FABRIC           EQU 1
NU_BACKEND_GPU_VULKAN           EQU 2

; Route flags (NEW-DEFINED)
NU_ROUTE_FLAG_DEFAULT           EQU 0
NU_ROUTE_FLAG_STRICT_GPU        EQU 1   ; Fail closed with ERR_NOT_IMPLEMENTED if GPU unavailable

; Route reason codes (NEW-DEFINED)
NU_REASON_CPU_DEFAULT           EQU 1   ; CPU Fabric requested or default
NU_REASON_GPU_FALLBACK_CPU      EQU 2   ; GPU requested, unavailable (GPU_BACKEND_CPU_DISABLED), fell back to CPU
NU_REASON_GPU_STRICT_REJECTED   EQU 3   ; Strict GPU requested, unavailable -> fail closed
NU_REASON_UNMAPPED_RANGE        EQU 4   ; Logical range not backed by any mapped shard extent
NU_REASON_OUT_OF_BOUNDS         EQU 5   ; Logical range outside [0, 3200 GiB)

; --- NU_RESOLVE_RESULT (128 bytes, cache-line aligned) ---
NU_RESOLVE_RESULT_SIZE          EQU 128
NURES_OFF_TENSOR_IDX            EQU 00h ; DWORD tensor index in FabricTensorIndex
NURES_OFF_SHARD_SLOT            EQU 04h ; DWORD Fabric shard slot
NURES_OFF_GGML_TYPE             EQU 08h ; DWORD GGML quant type id
NURES_OFF_NDIMS                 EQU 0Ch ; DWORD number of dimensions (1..4)
NURES_OFF_FILE_OFFSET           EQU 10h ; QWORD absolute byte offset in shard
NURES_OFF_NBYTES                EQU 18h ; QWORD exact quantized payload bytes
NURES_OFF_LOGICAL_START         EQU 20h ; QWORD mapped logical offset in [0, 3200 GiB)
NURES_OFF_DIMS                  EQU 28h ; 4 * QWORD dims[0..3] (+28h..+47h)
NURES_OFF_NAME                  EQU 48h ; 56-byte NUL-terminated name prefix (+48h..+7Fh)

; --- NU_ROUTE_DECISION (64 bytes) ---
NU_ROUTE_DECISION_SIZE          EQU 64
NURT_OFF_BACKEND_ID             EQU 00h ; DWORD NU_BACKEND_*
NURT_OFF_REASON_CODE            EQU 04h ; DWORD NU_REASON_*
NURT_OFF_MAX_CHUNK              EQU 08h ; DWORD max chunk bytes (65536)
NURT_OFF_SHARD_SLOT             EQU 0Ch ; DWORD resolved initial shard slot
NURT_OFF_LOGICAL_START          EQU 10h ; QWORD logical byte offset
NURT_OFF_LENGTH                 EQU 18h ; QWORD requested byte length
NURT_OFF_EST_CHUNKS             EQU 20h ; QWORD ceil(length / max_chunk)
NURT_OFF_STATUS                 EQU 28h ; DWORD FABRIC_STATUS_*
NURT_OFF_FLAGS                  EQU 2Ch ; DWORD echoed route flags
NURT_OFF_RESERVED               EQU 30h ; 16 bytes reserved

; --- NU_DISPATCH_REQ (64 bytes) ---
NU_DISPATCH_REQ_SIZE            EQU 64
NUDR_OFF_REQ_ID                 EQU 00h ; QWORD caller request id
NUDR_OFF_LOGICAL_START          EQU 08h ; QWORD logical byte offset
NUDR_OFF_LENGTH                 EQU 10h ; QWORD byte length to read
NUDR_OFF_DST_BUF                EQU 18h ; QWORD caller destination buffer ptr
NUDR_OFF_ROUTE_PTR              EQU 20h ; QWORD optional NU_ROUTE_DECISION* (may be 0)
NUDR_OFF_FLAGS                  EQU 28h ; QWORD flags
NUDR_OFF_RESERVED               EQU 30h ; 16 bytes reserved

; --- NU_DISPATCH_COMPLETION (64 bytes) ---
NU_DISPATCH_COMPLETION_SIZE     EQU 64
NUDC_OFF_REQ_ID                 EQU 00h ; QWORD echoed request id
NUDC_OFF_STATUS                 EQU 08h ; DWORD FABRIC_STATUS_*
NUDC_OFF_BACKEND_ID             EQU 0Ch ; DWORD NU_BACKEND_*
NUDC_OFF_BYTES_READ             EQU 10h ; QWORD actual bytes read
NUDC_OFF_CHUNKS_DONE            EQU 18h ; QWORD chunks completed
NUDC_OFF_DIGEST32               EQU 20h ; 32-byte SHA-256 digest of payload (+20h..+3Fh)

; --- NU_AGGREGATE_CTX (64 bytes) ---
NU_AGGREGATE_CTX_SIZE           EQU 64
NUAG_OFF_TOTAL_REQS             EQU 00h ; QWORD total completions added
NUAG_OFF_OK_REQS                EQU 08h ; QWORD succeeded completions
NUAG_OFF_FAIL_REQS              EQU 10h ; QWORD failed completions
NUAG_OFF_FIRST_ERR              EQU 18h ; DWORD first nonzero FABRIC_STATUS_*
NUAG_OFF_FINALIZED              EQU 1Ch ; DWORD 0=open, 1=finalized
NUAG_OFF_TOTAL_BYTES            EQU 20h ; QWORD total aggregated bytes
NUAG_OFF_HHASH                  EQU 28h ; QWORD CNG streaming SHA-256 handle
NUAG_OFF_RESERVED               EQU 30h ; 16 bytes reserved

; --- NU_AGGREGATE_RECEIPT (64 bytes) ---
NU_AGGREGATE_RECEIPT_SIZE       EQU 64
NURC_OFF_CONTRACT_VER           EQU 00h ; DWORD NU_COMBINER_CONTRACT_VERSION (1)
NURC_OFF_STATUS                 EQU 04h ; DWORD FABRIC_STATUS_OK iff fail==0 && ok>0
NURC_OFF_TOTAL_REQS             EQU 08h ; DWORD total_reqs
NURC_OFF_OK_REQS                EQU 0Ch ; DWORD succeeded_reqs
NURC_OFF_FAIL_REQS              EQU 10h ; DWORD failed_reqs
NURC_OFF_RESERVED0              EQU 14h ; DWORD 0
NURC_OFF_TOTAL_BYTES            EQU 18h ; QWORD total_bytes
NURC_OFF_DIGEST32               EQU 20h ; 32-byte SHA-256 over ordered succeeded payloads (+20h..+3Fh)

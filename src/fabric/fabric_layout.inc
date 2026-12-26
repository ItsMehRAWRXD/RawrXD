; ============================================================================
; fabric_layout.inc — Authoritative 64-Byte Aligned Fabric Record Layouts
; ============================================================================
; All descriptor records are 64 or 128 bytes (cache-line aligned).
; Fixes 32B-vs-40B/48B descriptor overflows in paging, residency, and gpu.
; ============================================================================

; --- SHARD_RECORD (64 bytes) ---
SHARD_RECORD_SIZE           EQU 64
SHARD_RECORD_SHIFT          EQU 6
SHARD_HND_OFFSET            EQU 00h     ; QWORD HANDLE
SHARD_SIZE_OFFSET           EQU 08h     ; QWORD file size in bytes
SHARD_GEN_OFFSET            EQU 10h     ; QWORD slot generation
SHARD_STATE_OFFSET          EQU 18h     ; QWORD SLOT_FREE(0) / SLOT_OPEN(1)
SHARD_LOCK_OFFSET           EQU 20h     ; QWORD SRWLOCK
SHARD_RESERVED_OFFSET       EQU 28h     ; 24 bytes reserved

; --- PAGE_ENTRY (64 bytes) ---
PAGE_ENTRY_SIZE             EQU 64
PAGE_ENTRY_SHIFT            EQU 6
PAGE_OFF_ADDR               EQU 00h     ; QWORD physical RAM pointer (from FabricAllocExtent)
PAGE_OFF_SHARD_OFFSET       EQU 08h     ; QWORD byte offset inside shard
PAGE_OFF_SHARD_SLOT         EQU 10h     ; DWORD shard slot index
PAGE_OFF_LENGTH             EQU 14h     ; DWORD valid byte length
PAGE_OFF_STATE              EQU 18h     ; DWORD PAGE_EMPTY..PAGE_EVICTING
PAGE_OFF_PIN_COUNT          EQU 1Ch     ; DWORD active pin count
PAGE_OFF_GENERATION         EQU 20h     ; QWORD monotonic nonzero generation
PAGE_OFF_ALLOC_BYTES        EQU 28h     ; QWORD allocated extent size (4 KiB rounded)
PAGE_OFF_LAST_ACCESS        EQU 30h     ; QWORD monotonic LRU access counter
PAGE_OFF_FLAGS              EQU 38h     ; QWORD flags / reserved

; --- GPU_HANDLE_ENTRY (64 bytes) ---
GPU_HANDLE_ENTRY_SIZE       EQU 64
GPU_HANDLE_ENTRY_SHIFT      EQU 6
GPUH_OFF_HANDLE             EQU 00h     ; QWORD device buffer handle
GPUH_OFF_BACKEND            EQU 08h     ; DWORD GPU_BACKEND_*
GPUH_OFF_STATE              EQU 0Ch     ; DWORD 0=FREE, 1=ALLOCATED
GPUH_OFF_SIZE               EQU 10h     ; QWORD allocation size
GPUH_OFF_HOST_ADDR          EQU 18h     ; QWORD staging/host pointer
GPUH_OFF_LOCK               EQU 20h     ; QWORD SRWLOCK
GPUH_OFF_RESERVED           EQU 28h     ; 24 bytes reserved

; --- SPACE_EXTENT (64 bytes) ---
SPACE_EXTENT_SIZE           EQU 64
SPACE_EXTENT_SHIFT          EQU 6
SPACE_OFF_LOGICAL_START     EQU 00h     ; QWORD logical byte offset in [0, 3200 GiB)
SPACE_OFF_LENGTH            EQU 08h     ; QWORD mapped byte length
SPACE_OFF_SHARD_OFFSET      EQU 10h     ; QWORD physical offset in shard
SPACE_OFF_SHARD_SLOT        EQU 18h     ; DWORD shard slot index
SPACE_OFF_STATE             EQU 1Ch     ; DWORD 0=FREE, 1=MAPPED
SPACE_OFF_RESERVED          EQU 20h     ; 32 bytes reserved

; --- TENSOR_RECORD (128 bytes) ---
TENSOR_RECORD_SIZE          EQU 128
TENSOR_RECORD_SHIFT         EQU 7
TENS_OFF_NAME_HASH          EQU 00h     ; QWORD FNV-1a 64-bit hash of tensor name
TENS_OFF_SHARD_SLOT         EQU 08h     ; DWORD shard slot
TENS_OFF_GGML_TYPE          EQU 0Ch     ; DWORD GGML quant type id
TENS_OFF_NDIMS              EQU 10h     ; DWORD number of dims (1..4)
TENS_OFF_FLAGS              EQU 14h     ; DWORD flags
TENS_OFF_FILE_OFFSET        EQU 18h     ; QWORD absolute byte offset in shard (data_base + rel_offset)
TENS_OFF_NBYTES             EQU 20h     ; QWORD exact row-geometry byte size
TENS_OFF_DIMS               EQU 28h     ; 4 * QWORD dims[0..3] (32 bytes, +28h..+47h)
TENS_OFF_NAME               EQU 48h     ; 56-byte NUL-terminated name prefix (+48h..+7Fh)

; --- SHARD_SCAN_STATS (64 bytes) ---
SHARD_SCAN_STATS_SIZE       EQU 64
SCAN_OFF_GGUF_VER           EQU 00h     ; DWORD GGUF version (2 or 3)
SCAN_OFF_ALIGNMENT          EQU 04h     ; DWORD alignment (default 32)
SCAN_OFF_TENSOR_COUNT       EQU 08h     ; QWORD tensors parsed in shard
SCAN_OFF_KV_COUNT           EQU 10h     ; QWORD KV pairs parsed in shard
SCAN_OFF_DATA_START         EQU 18h     ; QWORD aligned start of tensor data section
SCAN_OFF_ENCODED_BYTES      EQU 20h     ; QWORD sum of exact tensor nbytes
SCAN_OFF_GAP_BYTES          EQU 28h     ; QWORD sum of inter-tensor padding + tail gap
SCAN_OFF_ELEMENT_COUNT      EQU 30h     ; QWORD sum of tensor elements
SCAN_OFF_FILE_SIZE          EQU 38h     ; QWORD shard file size in bytes

; --- MANIFEST_V2_HEADER (64 bytes) ---
MF2H_OFF_MAGIC              EQU 00h     ; QWORD MF2_MAGIC ("RAWFAB02")
MF2H_OFF_VERSION            EQU 08h     ; DWORD MF2_VERSION (2)
MF2H_OFF_FLAGS              EQU 0Ch     ; DWORD flags
MF2H_OFF_SHARD_COUNT        EQU 10h     ; DWORD number of shard entries
MF2H_OFF_TENSOR_COUNT       EQU 14h     ; DWORD number of tensor entries
MF2H_OFF_CAPACITY           EQU 18h     ; QWORD FABRIC_CAPACITY_BYTES (3,200 GiB)
MF2H_OFF_TOTAL_SOURCE_BYTES EQU 20h     ; QWORD sum of shard file sizes
MF2H_OFF_TOTAL_ENCODED_BYTES EQU 28h    ; QWORD sum of tensor encoded bytes
MF2H_OFF_TOTAL_ELEMENTS     EQU 30h     ; QWORD sum of tensor elements
MF2H_OFF_PAYLOAD_BYTES      EQU 38h     ; QWORD total bytes before trailing 32B SHA-256

; --- MANIFEST_SHARD_ENTRY (128 bytes) ---
MF2S_OFF_SHARD_ID           EQU 00h     ; DWORD shard index/slot
MF2S_OFF_FLAGS              EQU 04h     ; DWORD flags
MF2S_OFF_FILE_SIZE          EQU 08h     ; QWORD shard file size
MF2S_OFF_DATA_START         EQU 10h     ; QWORD GGUF data_start offset
MF2S_OFF_TENSOR_COUNT       EQU 18h     ; QWORD tensors in shard
MF2S_OFF_SHA256             EQU 20h     ; 32 bytes: SHA-256 of the FULL shard file content (+20h..+3Fh)
MF2S_OFF_PATH_UTF8          EQU 40h     ; 64 bytes: location metadata only (+40h..+7Fh)

; --- JOURNAL_HEADER (64 bytes) ---
JRNH_OFF_MAGIC              EQU 00h     ; QWORD JRN_MAGIC ("RAWJRN01")
JRNH_OFF_VERSION            EQU 08h     ; DWORD JRN_VERSION (1)
JRNH_OFF_FLAGS              EQU 0Ch     ; DWORD flags
JRNH_OFF_RECORD_SIZE        EQU 10h     ; DWORD 64
JRNH_OFF_RESERVED0          EQU 14h     ; DWORD 0
JRNH_OFF_NEXT_TX_ID         EQU 18h     ; QWORD initial tx counter
JRNH_OFF_RESERVED1          EQU 20h     ; 32 bytes reserved

; --- JOURNAL_RECORD (64 bytes) ---
JRNR_OFF_SEQ                EQU 00h     ; QWORD monotonic record sequence (>=1)
JRNR_OFF_TX_ID              EQU 08h     ; QWORD transaction id (>=1)
JRNR_OFF_OPCODE             EQU 10h     ; DWORD JOP_*
JRNR_OFF_FLAGS              EQU 14h     ; DWORD flags
JRNR_OFF_ARG0               EQU 18h     ; QWORD logical_start / param0
JRNR_OFF_ARG1               EQU 20h     ; QWORD length / param1
JRNR_OFF_ARG2               EQU 28h     ; QWORD shard_slot / param2
JRNR_OFF_ARG3               EQU 30h     ; QWORD shard_offset / param3
JRNR_OFF_CHECKSUM           EQU 38h     ; QWORD integrity checksum over [00h..37h]

; --- FABRIC_DIAG_METRICS (128 bytes) ---
FABRIC_DIAG_METRICS_SIZE    EQU 128
DIAG_OFF_LOGICAL_CAP        EQU 00h     ; QWORD 3,200 GiB logical capacity
DIAG_OFF_PHYSICAL_STORAGE   EQU 08h     ; QWORD physical storage bytes
DIAG_OFF_UNIQUE_SOURCE      EQU 10h     ; QWORD unique source bytes
DIAG_OFF_ENCODED_TENSOR     EQU 18h     ; QWORD encoded tensor bytes
DIAG_OFF_ELEMENT_COUNT      EQU 20h     ; QWORD element count
DIAG_OFF_PARAM_COUNT        EQU 28h     ; QWORD parameter count
DIAG_OFF_RESIDENT_PARAMS    EQU 30h     ; QWORD resident params
DIAG_OFF_INFERENCE_PARAMS   EQU 38h     ; QWORD inference-reachable params (0 until Phase B)
DIAG_OFF_SHARD_COUNT        EQU 40h     ; QWORD open/indexed shard count
DIAG_OFF_TENSOR_COUNT       EQU 48h     ; QWORD indexed tensor count
DIAG_OFF_COMMITTED_TX       EQU 50h     ; QWORD journal committed tx count
DIAG_OFF_ROLLEDBACK_TX      EQU 58h     ; QWORD journal rolled-back tx count
DIAG_OFF_REPLAYED_OPS       EQU 60h     ; QWORD journal replayed ops
DIAG_OFF_ALLOC_PEAK         EQU 68h     ; QWORD allocator peak RAM bytes
DIAG_OFF_ALLOC_USED         EQU 70h     ; QWORD allocator current RAM bytes
DIAG_OFF_STATUS_FLAGS       EQU 78h     ; QWORD bitmask of passed checks

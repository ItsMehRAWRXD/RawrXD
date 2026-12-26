; ============================================================================
; fabric_layout.inc — Authoritative 64-Byte Aligned Fabric Record Layouts
; ============================================================================
; All descriptor records are 64 bytes (cache-line aligned, shl reg, 6).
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

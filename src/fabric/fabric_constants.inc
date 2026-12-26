; ============================================================================
; fabric_constants.inc — Authoritative NU-3200 Fabric Constants (x64 MASM)
; ============================================================================
; Single source of truth for capacity, page granularity, state machine,
; status codes, GGUF, manifest, journal, and Win32 OS constants.
; Zero CRT/Qt/Python dependencies.
; ============================================================================

; Logical address space capacity: exact 3,200 GiB = 3,435,973,836,800 bytes
FABRIC_CAPACITY_BYTES       EQU 0000032000000000h
FABRIC_CAPACITY             EQU FABRIC_CAPACITY_BYTES

; Physical page granularity (distinct from descriptor record sizes!)
FABRIC_PAGE_BYTES           EQU 4096
FABRIC_PAGE_SHIFT           EQU 12
FABRIC_TENSOR_IO_CHUNK      EQU 65536

; Table capacities
FABRIC_MAX_SHARDS           EQU 256
FABRIC_PAGE_MAX             EQU 65536
FABRIC_LEASE_MAX            EQU 65536
FABRIC_GPU_MAX_HANDLES      EQU 4096
FABRIC_MAX_SPACE_EXTENTS    EQU 4096
FABRIC_MAX_TENSORS          EQU 65536

; Shard slot states
SLOT_FREE                   EQU 0
SLOT_OPEN                   EQU 1

; Unified Page State Machine:
;   EMPTY -> RESERVED -> LOADING -> VERIFYING -> RESIDENT -> EVICTING -> EMPTY
;   Rollback from RESERVED/LOADING/VERIFYING -> EMPTY on any failure.
PAGE_EMPTY                  EQU 0
PAGE_RESERVED               EQU 1
PAGE_LOADING                EQU 2
PAGE_VERIFYING              EQU 3
PAGE_RESIDENT               EQU 4
PAGE_EVICTING               EQU 5

; Explicit Fabric Status Codes (fail-closed)
FABRIC_STATUS_OK                    EQU 0
FABRIC_STATUS_ERR_INVALID           EQU 1
FABRIC_STATUS_ERR_OOM               EQU 2
FABRIC_STATUS_ERR_IO                EQU 3
FABRIC_STATUS_ERR_UNMAPPED          EQU 4
FABRIC_STATUS_ERR_NOT_IMPLEMENTED   EQU 5
FABRIC_STATUS_ERR_BUSY              EQU 6
FABRIC_STATUS_ERR_STALE_GEN         EQU 7
FABRIC_STATUS_ERR_PINNED            EQU 8
FABRIC_STATUS_ERR_CORRUPT           EQU 9
FABRIC_STATUS_ERR_OVERLAP           EQU 10
FABRIC_STATUS_ERR_TABLE_FULL        EQU 11

; GPU backend identifiers
GPU_BACKEND_NONE            EQU 0
GPU_BACKEND_VULKAN          EQU 1
GPU_BACKEND_CPU_DISABLED    EQU 2

; Crypto / Integrity
SHA256_DIGEST_SIZE          EQU 32

; GGUF format constants (v2 / v3)
GGUF_MAGIC                  EQU 46554747h
GGUF_DEFAULT_ALIGNMENT      EQU 32
GGUF_TYPE_UINT8             EQU 0
GGUF_TYPE_INT8              EQU 1
GGUF_TYPE_UINT16            EQU 2
GGUF_TYPE_INT16             EQU 3
GGUF_TYPE_UINT32            EQU 4
GGUF_TYPE_INT32             EQU 5
GGUF_TYPE_FLOAT32           EQU 6
GGUF_TYPE_BOOL              EQU 7
GGUF_TYPE_STRING            EQU 8
GGUF_TYPE_ARRAY             EQU 9
GGUF_TYPE_UINT64            EQU 10
GGUF_TYPE_INT64             EQU 11
GGUF_TYPE_FLOAT64           EQU 12

; Persistent Binary Manifest V2 constants
MF2_MAGIC                   EQU 3230424146574152h ; "RAWFAB02" LE
MF2_VERSION                 EQU 2
MF2_HEADER_SIZE             EQU 64
MF2_SHARD_ENTRY_SIZE        EQU 128
MF2_TENSOR_ENTRY_SIZE       EQU 128

; Durable Write-Ahead Journal (WAL) constants
JRN_MAGIC                   EQU 31304E524A574152h ; "RAWJRN01" LE
JRN_VERSION                 EQU 1
JRN_HEADER_SIZE             EQU 64
JRN_RECORD_SIZE             EQU 64
JOP_NOP                     EQU 0
JOP_TX_BEGIN                EQU 1
JOP_MAP_EXTENT              EQU 2
JOP_UNMAP_EXTENT            EQU 3
JOP_PAGE_STATE              EQU 4
JOP_TENSOR_BIND             EQU 5
JOP_TX_COMMIT               EQU 6
JOP_TX_ABORT                EQU 7

; Win32 OS Constants (kernel32)
GENERIC_READ                EQU 80000000h
GENERIC_WRITE               EQU 40000000h
FILE_SHARE_READ             EQU 00000001h
FILE_SHARE_WRITE            EQU 00000002h
CREATE_ALWAYS               EQU 2
OPEN_EXISTING               EQU 3
OPEN_ALWAYS                 EQU 4
FILE_ATTRIBUTE_NORMAL       EQU 00000080h
INVALID_HANDLE_VALUE        EQU -1
FILE_BEGIN                  EQU 0
FILE_CURRENT                EQU 1
FILE_END                    EQU 2
MEM_COMMIT                  EQU 00001000h
MEM_RESERVE                 EQU 00002000h
MEM_RELEASE                 EQU 00008000h
PAGE_READWRITE              EQU 00000004h
PAGE_READONLY               EQU 00000002h

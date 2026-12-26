; ============================================================================
; fabric_constants.inc — Authoritative NU-3200 Fabric Constants (x64 MASM)
; ============================================================================
; Single source of truth for capacity, page granularity, state machine,
; status codes, and Win32 OS constants. Zero CRT/Qt/Python dependencies.
; ============================================================================

; Logical address space capacity: exact 3,200 GiB = 3,435,973,836,800 bytes
FABRIC_CAPACITY_BYTES       EQU 0000032000000000h
FABRIC_CAPACITY             EQU FABRIC_CAPACITY_BYTES

; Physical page granularity (distinct from descriptor record sizes!)
FABRIC_PAGE_BYTES           EQU 4096
FABRIC_PAGE_SHIFT           EQU 12

; Table capacities
FABRIC_MAX_SHARDS           EQU 256
FABRIC_PAGE_MAX             EQU 65536
FABRIC_LEASE_MAX            EQU 65536
FABRIC_GPU_MAX_HANDLES      EQU 4096
FABRIC_MAX_SPACE_EXTENTS    EQU 4096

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

; GPU backend identifiers
GPU_BACKEND_NONE            EQU 0
GPU_BACKEND_VULKAN          EQU 1
GPU_BACKEND_CPU_DISABLED    EQU 2

; Crypto / Integrity
SHA256_DIGEST_SIZE          EQU 32

; Win32 OS Constants (kernel32)
GENERIC_READ                EQU 80000000h
FILE_SHARE_READ             EQU 00000001h
OPEN_EXISTING               EQU 3
FILE_ATTRIBUTE_NORMAL       EQU 00000080h
INVALID_HANDLE_VALUE        EQU -1
FILE_BEGIN                  EQU 0
MEM_COMMIT                  EQU 00001000h
MEM_RESERVE                 EQU 00002000h
MEM_RELEASE                 EQU 00008000h
PAGE_READWRITE              EQU 00000004h
PAGE_READONLY               EQU 00000002h

; ============================================================================
; greed_inventory.inc — Model Inventory ABI for Genesis NU-UN
; GD01-GD03: Native model inventory, SHA-256 fingerprinting, duplicate detection
; Windows x64 MASM, zero CRT
; ============================================================================
OPTION CASEMAP:NONE

; Return codes
GI_OK                   EQU 1
GI_INVALID              EQU 2
GI_IO                   EQU 3
GI_NOMEM                EQU 4
GI_BUSY                 EQU 5

; Model file format types
GI_FORMAT_UNKNOWN       EQU 0
GI_FORMAT_GGUF          EQU 1
GI_FORMAT_SAFETENSORS   EQU 2
GI_FORMAT_BIN           EQU 3

; Entry flags
GI_FLAG_DISCOVERED      EQU 0001h
GI_FLAG_HASHED          EQU 0002h
GI_FLAG_DUPLICATE       EQU 0004h
GI_FLAG_SHARDED         EQU 0008h
GI_FLAG_READ_FAILED     EQU 0040h

; Default streaming buffer size
GI_CHUNK_BYTES          EQU 100000h       ; 1 MiB

; ============================================================================
; SHA-256 context
; ============================================================================
GI_SHA256_CTX STRUCT 8
    h0                    DWORD ?
    h1                    DWORD ?
    h2                    DWORD ?
    h3                    DWORD ?
    h4                    DWORD ?
    h5                    DWORD ?
    h6                    DWORD ?
    h7                    DWORD ?
    data_len              QWORD ?      ; total bytes processed
    buffer_len            DWORD ?
    buffer                BYTE 64 DUP(?)  ; pending block buffer
GI_SHA256_CTX ENDS

; ============================================================================
; Model inventory entry — one per discovered model file
; PathAddress is runtime-only (process-local). Persistent records serialize
; the actual UTF-16 path rather than the pointer.
; ============================================================================
GI_MODEL_ENTRY STRUCT 8
    EntryId               QWORD ?      ; stable entry identifier
    PathAddress           QWORD ?      ; pointer to null-terminated UTF-16 path
    PathCharacters        QWORD ?      ; character count (not including NUL)
    FileBytes             QWORD ?      ; file size in bytes
    VolumeSerial          QWORD ?      ; volume serial number
    FileIndexHigh         QWORD ?      ; file index high part
    FileIndexLow          QWORD ?      ; file index low part
    FormatId                QWORD ?    ; GI_FORMAT_*
    Flags                   QWORD ?    ; GI_FLAG_*
    Sha256                  BYTE 32 DUP(?)   ; 32-byte SHA-256 digest (when hashed)
    DuplicateOf             QWORD ?    ; entry id of original (0 = not duplicate)
    ShardGroupId              QWORD ?    ; shard group identifier (0 = standalone)
    ShardIndex                QWORD ?    ; expert layer index for MoE shards
    ShardCount                QWORD ?    ; expert index within layer
    BytesProcessed          QWORD ?    ; bytes successfully fingerprinted
    Next                    QWORD ?    ; linked list next pointer
GI_MODEL_ENTRY ENDS

; ============================================================================
; Model inventory — head of linked list + statistics
; ============================================================================
GI_INVENTORY STRUCT 8
    Version               QWORD ?      ; GI_VERSION
    StructBytes           QWORD ?      ; SIZEOF GI_INVENTORY
    Head                    QWORD ?    ; first GI_MODEL_ENTRY
    Tail                    QWORD ?    ; last GI_MODEL_ENTRY
    EntryCount              QWORD ?
    TotalBytes              QWORD ?
    UniqueBytes             QWORD ?
    DuplicateBytes          QWORD ?
    HashedBytes             QWORD ?
    ShardGroupCount         QWORD ?
    BufferAddress           QWORD ?    ; caller-owned read buffer
    BufferCapacity          QWORD ?
    CancelAddress           QWORD ?    ; cancellation flag pointer
    Generation              QWORD ?    ; inventory generation
GI_INVENTORY ENDS

; ============================================================================
; Streaming file read context
; ============================================================================
GI_STREAM_CTX STRUCT 8
    FileHandle          QWORD ?
    Buffer              QWORD ?      ; caller-owned read buffer
    BufferSize          QWORD ?
    BytesRemaining      QWORD ?
    TotalRead           QWORD ?
    Ctx                   GI_SHA256_CTX <>
GI_STREAM_CTX ENDS

GI_VERSION              EQU 1

; Exported procedures are declared in their respective .asm files

; (No END directive - include files must not terminate assembly)

; ============================================================================
; gd_inventory.inc — Model Inventory ABI for Genesis NU-UN
; GD01-GD03: Native model inventory, SHA-256 fingerprinting, duplicate detection
; Windows x64 MASM, zero CRT
; ============================================================================
OPTION CASEMAP:NONE

; Return codes
GD_OK                   EQU 1
GD_INVALID              EQU 2
GD_IO                   EQU 3
GD_NOMEM                EQU 4
GD_BUSY                 EQU 5

; Model file format types
GD_FORMAT_UNKNOWN       EQU 0
GD_FORMAT_GGUF          EQU 1
GD_FORMAT_SAFETENSORS   EQU 2
GD_FORMAT_BIN           EQU 3
GD_FORMAT_PT            EQU 4

; ============================================================================
; SHA-256 context
; ============================================================================
GD_SHA256_CTX STRUCT 8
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
GD_SHA256_CTX ENDS

; ============================================================================
; Model inventory entry — one per discovered model file
; ============================================================================
GD_MODEL_ENTRY STRUCT 8
    path                  QWORD ?      ; pointer to null-terminated path string
    path_len              QWORD ?
    format                DWORD ?      ; GD_FORMAT_*
    file_size             QWORD ?
    sha256                BYTE 32 DUP(?)   ; 32-byte SHA-256 digest
    is_duplicate          BYTE ?       ; 1 if duplicate of another entry
    shard_group_id        QWORD ?      ; shard group identifier (0 = standalone)
    layer_index           QWORD ?      ; expert layer index for MoE shards
    expert_index          QWORD ?      ; expert index within layer
    next                  QWORD ?      ; linked list next pointer
GD_MODEL_ENTRY ENDS

; ============================================================================
; Model inventory — head of linked list + statistics
; ============================================================================
GD_INVENTORY STRUCT 8
    head                  QWORD ?      ; first GD_MODEL_ENTRY
    tail                  QWORD ?      ; last GD_MODEL_ENTRY
    entry_count           QWORD ?
    total_size            QWORD ?
    unique_size           QWORD ?
    duplicate_size        QWORD ?
    shard_group_count     QWORD ?
GD_INVENTORY ENDS

; ============================================================================
; Streaming file read context
; ============================================================================
GD_STREAM_CTX STRUCT 8
    file_handle           QWORD ?
    buffer                QWORD ?      ; caller-owned read buffer
    buffer_size           QWORD ?
    bytes_remaining       QWORD ?
    total_read            QWORD ?
    ctx                   GD_SHA256_CTX <>
GD_STREAM_CTX ENDS

; ============================================================================
; Exported procedures
; ============================================================================
PUBLIC gd_sha256_init
PUBLIC gd_sha256_update
PUBLIC gd_sha256_final
PUBLIC gd_sha256_file
PUBLIC gd_inventory_init
PUBLIC gd_inventory_add
PUBLIC gd_inventory_finalize
PUBLIC gd_find_duplicates
PUBLIC gd_group_shards
PUBLIC gd_detect_format

END

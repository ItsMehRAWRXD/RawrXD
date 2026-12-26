; ============================================================================
; bp1_layout.inc — RawrXD BP1 Triple-Braid Container & Codec Constants
; ============================================================================
; Pure x64 MASM include (no CRT/Qt/Python dependencies).
; Matches docs/bp1/BP1_BRAID_SPEC.md (.bp1b v1).
; ============================================================================

; Magic: "BP1BRAID" little-endian
BP1B_MAGIC                  EQU 4449415242315042h
BP1B_VERSION                EQU 1

; BP1 quantization constants
BP1_GROUP_SIZE              EQU 32
BP1_GROUP_BYTES             EQU 8       ; 4B f32 scale + 4B LSB-first sign bits
BP1_GROUPS_PER_BLOCK        EQU 128     ; 4,096 elements per random-access block
BP1_BLOCK_MAX_ELEMS         EQU 4096
BP1_BLOCK_MAX_BYTES         EQU 1024    ; 128 * 8
BP1_TRIPLE_BRAIDS           EQU 3

; Container structure sizes
BP1B_HEADER_SIZE            EQU 128
BP1B_TENSOR_ENTRY_SIZE      EQU 176
BP1B_BLOCK_DIR_SIZE         EQU 48

; File Header offsets (128 bytes)
BP1H_MAGIC                  EQU 0       ; QWORD
BP1H_VERSION                EQU 8       ; DWORD
BP1H_FLAGS                  EQU 12      ; DWORD
BP1H_N_BRAIDS               EQU 16      ; DWORD
BP1H_GROUP_SIZE             EQU 20      ; DWORD
BP1H_GROUPS_PER_BLOCK       EQU 24      ; DWORD
BP1H_TENSOR_COUNT           EQU 28      ; DWORD
BP1H_TENSOR_INDEX_OFF       EQU 32      ; QWORD
BP1H_BLOCK_DIR_OFF          EQU 40      ; QWORD
BP1H_PAYLOAD_OFF            EQU 48      ; QWORD
BP1H_TOTAL_BLOCKS           EQU 56      ; QWORD

; Per-Tensor Index Entry offsets (176 bytes)
BP1T_NAME                   EQU 0       ; 64 bytes
BP1T_ROWS                   EQU 64      ; QWORD
BP1T_COLS                   EQU 72      ; QWORD
BP1T_NUMEL                  EQU 80      ; QWORD
BP1T_SRC_GGML_TYPE          EQU 88      ; DWORD
BP1T_N_BRAIDS               EQU 92      ; DWORD
BP1T_SRC_BYTES              EQU 96      ; QWORD
BP1T_SRC_SHA256             EQU 104     ; 32 bytes
BP1T_BRAID_FIRST_BLK        EQU 136     ; 3 x DWORD (12 bytes)
BP1T_BRAID_BLK_CNT          EQU 148     ; 3 x DWORD (12 bytes)
BP1T_BRAID_COLS             EQU 160     ; 3 x DWORD (12 bytes)
BP1T_NONFINITE_CNT          EQU 172     ; DWORD

; Per-Block Directory Entry offsets (48 bytes)
BP1D_PAYLOAD_REL_OFF        EQU 0       ; QWORD
BP1D_ENCODED_BYTES          EQU 8       ; DWORD
BP1D_ELEM_COUNT             EQU 12      ; DWORD
BP1D_SHA256                 EQU 16      ; 32 bytes

; BraidStreamContext layout (256 bytes, caller-allocated)
BSC_SHARD_SLOT              EQU 0       ; DWORD
BSC_RESERVED0               EQU 4       ; DWORD
BSC_FILE_SIZE               EQU 8       ; QWORD
BSC_LOGICAL_BASE            EQU 16      ; QWORD
BSC_TENSOR_COUNT            EQU 24      ; DWORD
BSC_RESERVED1               EQU 28      ; DWORD
BSC_TENSOR_INDEX_OFF        EQU 32      ; QWORD
BSC_BLOCK_DIR_OFF           EQU 40      ; QWORD
BSC_PAYLOAD_OFF             EQU 48      ; QWORD
BSC_TOTAL_BLOCKS            EQU 56      ; QWORD
BSC_PAGE_ID_BASE            EQU 64      ; DWORD
BSC_RESERVED2               EQU 68      ; DWORD
BSC_BYTES_LEASED            EQU 72      ; QWORD
BSC_BLOCKS_DECODED          EQU 80      ; QWORD
BSC_CONTEXT_SIZE            EQU 256

; GGML source types supported by dequant_ggml.asm
GGML_TYPE_F32               EQU 0
GGML_TYPE_F16               EQU 1
GGML_TYPE_Q4_K              EQU 12
GGML_TYPE_BF16              EQU 30

; Status codes (fail-closed)
BP1_OK                      EQU 0
BP1_ERR_INVALID             EQU 1
BP1_ERR_IO                  EQU 2
BP1_ERR_CORRUPT             EQU 3
BP1_ERR_OOM                 EQU 4
BP1_ERR_RANGE               EQU 5

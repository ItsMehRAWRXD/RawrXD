; ============================================================================
; braid_writer.asm — Native x64 MASM Streaming Triple-Braid .bp1b Writer
; ============================================================================
; Encodes a single real tensor (from a GGUF file or memory buffer) into a
; deterministic .bp1b v1 container in a single pass with strictly bounded RAM:
;   - Streams 1 row at a time (dequantizing Q4_K / F16 / BF16 / F32)
;   - Hashes raw source tensor bytes via FabricSha256Begin/Update/Finish
;   - Partitions columns into 3 disjoint braids (BraidComputePartition)
;   - Encodes 4,096-element container blocks via Bp1EncodeBlock
;   - Hashes every encoded block via FabricComputeSHA256
;   - Writes payload + 48B block directory entries directly to disk (O(1) RAM)
;
; Zero CRT/Qt/Python dependencies. ml64 /W3 /WX clean.
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE bp1_layout.inc

EXTERN CreateFileW:PROC
EXTERN ReadFile:PROC
EXTERN WriteFile:PROC
EXTERN SetFilePointerEx:PROC
EXTERN CloseHandle:PROC
EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC

EXTERN FabricSha256Begin:PROC
EXTERN FabricSha256Update:PROC
EXTERN FabricSha256Finish:PROC
EXTERN FabricSha256Abort:PROC
EXTERN FabricComputeSHA256:PROC

EXTERN Bp1EncodeBlock:PROC
EXTERN BraidComputePartition:PROC
EXTERN DequantRowQ4K:PROC
EXTERN DequantRowF16:PROC
EXTERN DequantRowBF16:PROC
EXTERN DequantRowF32:PROC

includelib kernel32.lib

PUBLIC BraidEncodeTensorFile

; BraidEncodeParams offsets (80 bytes)
BEP_SRC_PATH        EQU 0       ; QWORD (const wchar_t*, NULL => in-memory F32)
BEP_DST_PATH        EQU 8       ; QWORD (const wchar_t*)
BEP_TENSOR_NAME     EQU 16      ; QWORD (const char*)
BEP_SRC_OFFSET      EQU 24      ; QWORD (file offset, or mem ptr if SRC_PATH==NULL)
BEP_SRC_BYTES       EQU 32      ; QWORD
BEP_ROWS            EQU 40      ; QWORD
BEP_COLS            EQU 48      ; QWORD
BEP_GGML_TYPE       EQU 56      ; DWORD
BEP_RESERVED        EQU 60      ; DWORD
BEP_OUT_FILE_BYTES  EQU 64      ; QWORD (output)
BEP_OUT_NONFINITE   EQU 72      ; QWORD (output)

; Internal writer state (allocated via VirtualAlloc, 128 KiB total)
; Layout of state page:
;   0x0000..0x007F : 128B header
;   0x0080..0x012F : 176B tensor index entry
;   0x0130..0x015F : 48B temp block dir entry
;   0x0160..0x055F : 1024B encoded block scratch
;   0x0560..0x05FF : metadata vars
;   0x1000..0x4FFF : 16 KiB braid 0 staging buffer (4096 floats)
;   0x5000..0x8FFF : 16 KiB braid 1 staging buffer (4096 floats)
;   0x9000..0xCFFF : 16 KiB braid 2 staging buffer (4096 floats)
ST_HEADER           EQU 0000h
ST_TENSOR_ENTRY     EQU 0080h
ST_BLK_DIR          EQU 0130h
ST_ENC_SCRATCH      EQU 0160h
ST_BRAID_COL_START  EQU 0560h   ; 3 x QWORD (24B)
ST_BRAID_COLS       EQU 0578h   ; 3 x QWORD (24B)
ST_BRAID_FIRST_BLK  EQU 0590h   ; 3 x DWORD (12B)
ST_BRAID_BLK_CNT    EQU 059Ch   ; 3 x DWORD (12B)
ST_BRAID_CUR_BLK    EQU 05A8h   ; 3 x DWORD (12B)
ST_BRAID_STAGE_CNT  EQU 05B4h   ; 3 x DWORD (12B)
ST_BRAID_PAY_BASE   EQU 05C0h   ; 3 x QWORD (24B)
ST_BRAID_PAY_CUR    EQU 05D8h   ; 3 x QWORD (24B)
ST_HSRC             EQU 05F0h   ; QWORD
ST_HDST             EQU 05F8h   ; QWORD
ST_HHASH            EQU 0600h   ; QWORD
ST_ROW_RAW_BUF      EQU 0608h   ; QWORD
ST_ROW_F32_BUF      EQU 0610h   ; QWORD
ST_ROW_RAW_BYTES    EQU 0618h   ; QWORD
ST_NONFINITE        EQU 0620h   ; QWORD
ST_TOTAL_FILE_BYTES EQU 0628h   ; QWORD
ST_BRAID_BUF0       EQU 1000h
ST_BRAID_BUF_STRIDE EQU 4000h   ; 16 KiB per braid
ST_ALLOC_SIZE       EQU 10000h  ; 64 KiB

.code

; ============================================================================
; Internal: int WriteAtOffset(HANDLE hFile, uint64_t offset, const void* buf, uint32_t len)
; Returns 1 on success, 0 on failure.
; ============================================================================
WriteAtOffset PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 40h
    .allocstack 40h
    .endprolog

    mov rbx, rcx            ; hFile
    mov rsi, r8             ; buf
    mov edi, r9d            ; len

    ; SetFilePointerEx(hFile, offset, NULL, FILE_BEGIN=0)
    mov rcx, rbx
    ; rdx = offset already
    xor r8d, r8d
    xor r9d, r9d
    call SetFilePointerEx
    test eax, eax
    jz  wao_fail

    ; WriteFile(hFile, buf, len, &written, NULL)
    mov dword ptr [rsp + 30h], 0
    mov rcx, rbx
    mov rdx, rsi
    mov r8d, edi
    lea r9, [rsp + 30h]
    mov qword ptr [rsp + 20h], 0
    call WriteFile
    test eax, eax
    jz  wao_fail
    cmp dword ptr [rsp + 30h], edi
    jne wao_fail

    mov eax, 1
    jmp wao_done
wao_fail:
    xor eax, eax
wao_done:
    add rsp, 40h
    pop rdi
    pop rsi
    pop rbx
    ret
WriteAtOffset ENDP

; ============================================================================
; Internal: int FlushBraidBlock(void* state, uint32_t braid_idx)
; Encodes ST_BRAID_STAGE_CNT[braid_idx] floats from braid staging buffer,
; computes SHA-256, writes payload & 48B block dir entry to hDst.
; Returns 1 on success, 0 on failure.
; ============================================================================
FlushBraidBlock PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    sub rsp, 30h
    .allocstack 30h
    .endprolog

    mov rbx, rcx            ; state
    mov r12d, edx           ; braid_idx (0..2)

    mov edi, dword ptr [rbx + ST_BRAID_STAGE_CNT + r12*4]
    test edi, edi
    jz  fbb_ok              ; nothing to flush

    ; Staging buffer ptr = state + ST_BRAID_BUF0 + braid_idx * 4000h
    mov eax, r12d
    shl rax, 14
    lea rcx, [rbx + ST_BRAID_BUF0 + rax]
    mov edx, edi            ; elem_count
    lea r8, [rbx + ST_ENC_SCRATCH]
    lea r9, [rbx + ST_NONFINITE]
    call Bp1EncodeBlock
    mov r13d, eax           ; encoded_bytes

    ; Compute SHA-256 of encoded payload into ST_BLK_DIR + BP1D_SHA256
    lea rcx, [rbx + ST_ENC_SCRATCH]
    mov edx, r13d
    lea r8, [rbx + ST_BLK_DIR + BP1D_SHA256]
    call FabricComputeSHA256
    test eax, eax
    jz  fbb_fail

    ; Populate block dir entry
    mov rsi, qword ptr [rbx + ST_BRAID_PAY_CUR + r12*8] ; payload_rel_offset
    mov qword ptr [rbx + ST_BLK_DIR + BP1D_PAYLOAD_REL_OFF], rsi
    mov dword ptr [rbx + ST_BLK_DIR + BP1D_ENCODED_BYTES], r13d
    mov dword ptr [rbx + ST_BLK_DIR + BP1D_ELEM_COUNT], edi

    ; Write encoded payload at payload_offset + payload_rel_offset
    mov rcx, qword ptr [rbx + ST_HDST]
    mov rdx, qword ptr [rbx + ST_HEADER + BP1H_PAYLOAD_OFF]
    add rdx, rsi
    lea r8, [rbx + ST_ENC_SCRATCH]
    mov r9d, r13d
    call WriteAtOffset
    test eax, eax
    jz  fbb_fail

    ; Write 48B block dir entry at block_dir_offset + global_blk_idx * 48
    mov eax, dword ptr [rbx + ST_BRAID_FIRST_BLK + r12*4]
    add eax, dword ptr [rbx + ST_BRAID_CUR_BLK + r12*4]
    imul rax, rax, BP1B_BLOCK_DIR_SIZE
    add rax, qword ptr [rbx + ST_HEADER + BP1H_BLOCK_DIR_OFF]
    mov rcx, qword ptr [rbx + ST_HDST]
    mov rdx, rax
    lea r8, [rbx + ST_BLK_DIR]
    mov r9d, BP1B_BLOCK_DIR_SIZE
    call WriteAtOffset
    test eax, eax
    jz  fbb_fail

    ; Advance braid cursors
    mov eax, r13d
    add qword ptr [rbx + ST_BRAID_PAY_CUR + r12*8], rax
    inc dword ptr [rbx + ST_BRAID_CUR_BLK + r12*4]
    mov dword ptr [rbx + ST_BRAID_STAGE_CNT + r12*4], 0

fbb_ok:
    mov eax, 1
    jmp fbb_done
fbb_fail:
    xor eax, eax
fbb_done:
    add rsp, 30h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FlushBraidBlock ENDP

; ============================================================================
; int BraidEncodeTensorFile(BraidEncodeParams* params)
; RCX = params. Returns BP1_OK (0) or nonzero error code.
; ============================================================================
BraidEncodeTensorFile PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    push r15
    .pushreg r15
    sub rsp, 60h
    .allocstack 60h
    .endprolog

    test rcx, rcx
    jz  betf_invalid
    mov r12, rcx            ; params

    cmp qword ptr [r12 + BEP_DST_PATH], 0
    je  betf_invalid
    cmp qword ptr [r12 + BEP_ROWS], 0
    je  betf_invalid
    cmp qword ptr [r12 + BEP_COLS], 0
    je  betf_invalid

    ; Allocate 64 KiB writer state
    xor ecx, ecx
    mov edx, ST_ALLOC_SIZE
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  betf_oom
    mov rbx, rax            ; rbx = state
    mov qword ptr [rbx + ST_HSRC], -1
    mov qword ptr [rbx + ST_HDST], -1

    ; Compute row raw bytes from ggml_type and cols
    mov rax, qword ptr [r12 + BEP_COLS]
    mov ecx, dword ptr [r12 + BEP_GGML_TYPE]
    cmp ecx, GGML_TYPE_F32
    je  betf_type_f32
    cmp ecx, GGML_TYPE_F16
    je  betf_type_f16
    cmp ecx, GGML_TYPE_BF16
    je  betf_type_f16
    cmp ecx, GGML_TYPE_Q4_K
    je  betf_type_q4k
    jmp betf_cleanup_invalid

betf_type_f32:
    shl rax, 2
    jmp betf_row_bytes_ok
betf_type_f16:
    shl rax, 1
    jmp betf_row_bytes_ok
betf_type_q4k:
    test rax, 0FFh          ; cols must be multiple of 256 for Q4_K
    jnz betf_cleanup_invalid
    shr rax, 8
    imul rax, rax, 144
betf_row_bytes_ok:
    mov qword ptr [rbx + ST_ROW_RAW_BYTES], rax

    ; Allocate row_raw_buf and row_f32_buf (rounded up to 4 KiB)
    mov rdx, rax
    add rdx, 4095
    and rdx, -4096
    xor ecx, ecx
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  betf_cleanup_oom
    mov qword ptr [rbx + ST_ROW_RAW_BUF], rax

    mov rdx, qword ptr [r12 + BEP_COLS]
    shl rdx, 2
    add rdx, 4095
    and rdx, -4096
    xor ecx, ecx
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  betf_cleanup_oom
    mov qword ptr [rbx + ST_ROW_F32_BUF], rax

    ; Compute triple-braid partition geometry & exact offsets
    xor r13d, r13d          ; braid index b = 0..2
    xor r14d, r14d          ; running global block index
    xor r15, r15            ; running payload relative offset

betf_part_loop:
    mov rcx, qword ptr [r12 + BEP_ROWS]
    mov rdx, qword ptr [r12 + BEP_COLS]
    mov r8d, BP1_TRIPLE_BRAIDS
    mov r9d, r13d
    lea rax, [rbx + ST_BRAID_COL_START + r13*8]
    mov qword ptr [rsp + 20h], rax
    lea rax, [rbx + ST_BRAID_COLS + r13*8]
    mov qword ptr [rsp + 28h], rax
    call BraidComputePartition
    test eax, eax
    jnz betf_cleanup_invalid

    mov dword ptr [rbx + ST_BRAID_FIRST_BLK + r13*4], r14d
    mov qword ptr [rbx + ST_BRAID_PAY_BASE + r13*8], r15
    mov qword ptr [rbx + ST_BRAID_PAY_CUR + r13*8], r15

    ; braid_numel = rows * braid_cols
    mov rax, qword ptr [r12 + BEP_ROWS]
    imul rax, qword ptr [rbx + ST_BRAID_COLS + r13*8]
    test rax, rax
    jz  betf_part_empty

    ; n_blocks = (braid_numel + 4095) / 4096
    lea rcx, [rax + 4095]
    shr rcx, 12
    mov dword ptr [rbx + ST_BRAID_BLK_CNT + r13*4], ecx
    add r14d, ecx

    ; Exact payload bytes for this braid:
    ; full_blocks = braid_numel / 4096 -> full_blocks * 1024
    ; tail_elems  = braid_numel % 4096 -> ((tail_elems + 31) / 32) * 8
    mov rdx, rax
    shr rdx, 12
    shl rdx, 10             ; full_blocks * 1024
    add r15, rdx
    and eax, 4095
    jz  betf_part_next
    add eax, 31
    shr eax, 5
    shl eax, 3
    add r15, rax
    jmp betf_part_next

betf_part_empty:
    mov dword ptr [rbx + ST_BRAID_BLK_CNT + r13*4], 0

betf_part_next:
    inc r13d
    cmp r13d, BP1_TRIPLE_BRAIDS
    jb  betf_part_loop

    ; Populate 128-byte header
    mov rax, BP1B_MAGIC
    mov qword ptr [rbx + ST_HEADER + BP1H_MAGIC], rax
    mov dword ptr [rbx + ST_HEADER + BP1H_VERSION], BP1B_VERSION
    mov dword ptr [rbx + ST_HEADER + BP1H_FLAGS], 0
    mov dword ptr [rbx + ST_HEADER + BP1H_N_BRAIDS], BP1_TRIPLE_BRAIDS
    mov dword ptr [rbx + ST_HEADER + BP1H_GROUP_SIZE], BP1_GROUP_SIZE
    mov dword ptr [rbx + ST_HEADER + BP1H_GROUPS_PER_BLOCK], BP1_GROUPS_PER_BLOCK
    mov dword ptr [rbx + ST_HEADER + BP1H_TENSOR_COUNT], 1
    mov qword ptr [rbx + ST_HEADER + BP1H_TENSOR_INDEX_OFF], BP1B_HEADER_SIZE
    mov rax, BP1B_HEADER_SIZE + BP1B_TENSOR_ENTRY_SIZE
    mov qword ptr [rbx + ST_HEADER + BP1H_BLOCK_DIR_OFF], rax
    mov rcx, r14
    imul rcx, rcx, BP1B_BLOCK_DIR_SIZE
    add rax, rcx
    mov qword ptr [rbx + ST_HEADER + BP1H_PAYLOAD_OFF], rax
    mov qword ptr [rbx + ST_HEADER + BP1H_TOTAL_BLOCKS], r14
    add rax, r15
    mov qword ptr [rbx + ST_TOTAL_FILE_BYTES], rax

    ; Populate 176-byte tensor index entry (name, dims, braid metadata)
    mov rsi, qword ptr [r12 + BEP_TENSOR_NAME]
    test rsi, rsi
    jz  betf_no_name
    lea rdi, [rbx + ST_TENSOR_ENTRY + BP1T_NAME]
    mov ecx, 63
betf_name_loop:
    mov al, byte ptr [rsi]
    mov byte ptr [rdi], al
    test al, al
    jz  betf_no_name
    inc rsi
    inc rdi
    dec ecx
    jnz betf_name_loop
betf_no_name:
    mov rax, qword ptr [r12 + BEP_ROWS]
    mov qword ptr [rbx + ST_TENSOR_ENTRY + BP1T_ROWS], rax
    mov rcx, qword ptr [r12 + BEP_COLS]
    mov qword ptr [rbx + ST_TENSOR_ENTRY + BP1T_COLS], rcx
    imul rax, rcx
    mov qword ptr [rbx + ST_TENSOR_ENTRY + BP1T_NUMEL], rax
    mov eax, dword ptr [r12 + BEP_GGML_TYPE]
    mov dword ptr [rbx + ST_TENSOR_ENTRY + BP1T_SRC_GGML_TYPE], eax
    mov dword ptr [rbx + ST_TENSOR_ENTRY + BP1T_N_BRAIDS], BP1_TRIPLE_BRAIDS
    mov rax, qword ptr [r12 + BEP_SRC_BYTES]
    mov qword ptr [rbx + ST_TENSOR_ENTRY + BP1T_SRC_BYTES], rax

    xor ecx, ecx
betf_copy_bmeta:
    mov eax, dword ptr [rbx + ST_BRAID_FIRST_BLK + rcx*4]
    mov dword ptr [rbx + ST_TENSOR_ENTRY + BP1T_BRAID_FIRST_BLK + rcx*4], eax
    mov eax, dword ptr [rbx + ST_BRAID_BLK_CNT + rcx*4]
    mov dword ptr [rbx + ST_TENSOR_ENTRY + BP1T_BRAID_BLK_CNT + rcx*4], eax
    mov eax, dword ptr [rbx + ST_BRAID_COLS + rcx*8]
    mov dword ptr [rbx + ST_TENSOR_ENTRY + BP1T_BRAID_COLS + rcx*4], eax
    inc ecx
    cmp ecx, BP1_TRIPLE_BRAIDS
    jb  betf_copy_bmeta

    ; Open output .bp1b file (CREATE_ALWAYS)
    mov rcx, qword ptr [r12 + BEP_DST_PATH]
    mov edx, GENERIC_WRITE or GENERIC_READ
    mov r8d, FILE_SHARE_READ
    xor r9d, r9d
    mov dword ptr [rsp + 20h], CREATE_ALWAYS
    mov dword ptr [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp + 30h], 0
    call CreateFileW
    cmp rax, -1
    je  betf_cleanup_io
    mov qword ptr [rbx + ST_HDST], rax

    ; Open source file if BEP_SRC_PATH != NULL
    mov rcx, qword ptr [r12 + BEP_SRC_PATH]
    test rcx, rcx
    jz  betf_src_mem
    mov edx, GENERIC_READ
    mov r8d, FILE_SHARE_READ or FILE_SHARE_WRITE
    xor r9d, r9d
    mov dword ptr [rsp + 20h], OPEN_EXISTING
    mov dword ptr [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp + 30h], 0
    call CreateFileW
    cmp rax, -1
    je  betf_cleanup_io
    mov qword ptr [rbx + ST_HSRC], rax

    ; Seek source file to BEP_SRC_OFFSET
    mov rcx, rax
    mov rdx, qword ptr [r12 + BEP_SRC_OFFSET]
    xor r8d, r8d
    xor r9d, r9d
    call SetFilePointerEx
    test eax, eax
    jz  betf_cleanup_io

betf_src_mem:
    ; Begin streaming SHA-256 of raw source tensor bytes
    lea rcx, [rbx + ST_HHASH]
    call FabricSha256Begin
    test eax, eax
    jz  betf_cleanup_io

    ; Stream rows 0 .. rows-1
    xor r13, r13            ; row index r

betf_row_loop:
    cmp r13, qword ptr [r12 + BEP_ROWS]
    jae betf_rows_done

    ; Obtain raw row bytes into ST_ROW_RAW_BUF
    cmp qword ptr [rbx + ST_HSRC], -1
    je  betf_row_from_mem

    mov dword ptr [rsp + 40h], 0
    mov rcx, qword ptr [rbx + ST_HSRC]
    mov rdx, qword ptr [rbx + ST_ROW_RAW_BUF]
    mov r8d, dword ptr [rbx + ST_ROW_RAW_BYTES]
    lea r9, [rsp + 40h]
    mov qword ptr [rsp + 20h], 0
    call ReadFile
    test eax, eax
    jz  betf_cleanup_io
    mov eax, dword ptr [rbx + ST_ROW_RAW_BYTES]
    cmp dword ptr [rsp + 40h], eax
    jne betf_cleanup_io
    mov rsi, qword ptr [rbx + ST_ROW_RAW_BUF]
    jmp betf_row_hash

betf_row_from_mem:
    mov rax, r13
    imul rax, qword ptr [rbx + ST_ROW_RAW_BYTES]
    add rax, qword ptr [r12 + BEP_SRC_OFFSET]
    mov rsi, rax

betf_row_hash:
    ; Update source SHA-256
    mov rcx, qword ptr [rbx + ST_HHASH]
    mov rdx, rsi
    mov r8d, dword ptr [rbx + ST_ROW_RAW_BYTES]
    call FabricSha256Update
    test eax, eax
    jz  betf_cleanup_io

    ; Dequantize row into ST_ROW_F32_BUF
    mov rcx, rsi
    mov rdx, qword ptr [rbx + ST_ROW_F32_BUF]
    mov r8, qword ptr [r12 + BEP_COLS]
    mov eax, dword ptr [r12 + BEP_GGML_TYPE]
    cmp eax, GGML_TYPE_Q4_K
    je  betf_dq_q4k
    cmp eax, GGML_TYPE_F16
    je  betf_dq_f16
    cmp eax, GGML_TYPE_BF16
    je  betf_dq_bf16
    call DequantRowF32
    jmp betf_dq_done
betf_dq_q4k:
    call DequantRowQ4K
    jmp betf_dq_done
betf_dq_f16:
    call DequantRowF16
    jmp betf_dq_done
betf_dq_bf16:
    call DequantRowBF16
betf_dq_done:

    ; Distribute row's columns into the 3 braid staging buffers
    xor r14d, r14d          ; braid index b = 0..2
betf_dist_braid:
    mov r15, qword ptr [rbx + ST_BRAID_COLS + r14*8] ; remaining cols in this braid for this row
    test r15, r15
    jz  betf_dist_next_braid

    mov rax, qword ptr [rbx + ST_BRAID_COL_START + r14*8]
    shl rax, 2
    mov rsi, qword ptr [rbx + ST_ROW_F32_BUF]
    add rsi, rax            ; src ptr inside row_f32_buf

betf_dist_chunk:
    mov eax, dword ptr [rbx + ST_BRAID_STAGE_CNT + r14*4]
    mov ecx, BP1_BLOCK_MAX_ELEMS
    sub ecx, eax            ; space left in staging buffer
    mov rdx, r15
    cmp rdx, rcx
    cmova rdx, rcx          ; copy_elems = min(rem, space)

    ; dst = state + ST_BRAID_BUF0 + b*16384 + stage_cnt*4
    mov r8d, r14d
    shl r8, 14
    lea rdi, [rbx + ST_BRAID_BUF0 + r8]
    mov r9d, eax
    shl r9, 2
    add rdi, r9

    mov rcx, rdx
    rep movsd               ; copy copy_elems floats (advances rsi!)

    add eax, edx
    mov dword ptr [rbx + ST_BRAID_STAGE_CNT + r14*4], eax
    sub r15, rdx

    cmp eax, BP1_BLOCK_MAX_ELEMS
    jb  betf_dist_more
    ; Staging buffer full -> flush block!
    mov rcx, rbx
    mov edx, r14d
    call FlushBraidBlock
    test eax, eax
    jz  betf_cleanup_io

betf_dist_more:
    test r15, r15
    jnz betf_dist_chunk

betf_dist_next_braid:
    inc r14d
    cmp r14d, BP1_TRIPLE_BRAIDS
    jb  betf_dist_braid

    inc r13
    jmp betf_row_loop

betf_rows_done:
    ; Flush any partial tail block in each braid
    xor r14d, r14d
betf_flush_tail:
    mov rcx, rbx
    mov edx, r14d
    call FlushBraidBlock
    test eax, eax
    jz  betf_cleanup_io
    inc r14d
    cmp r14d, BP1_TRIPLE_BRAIDS
    jb  betf_flush_tail

    ; Finish source SHA-256 into tensor index entry
    mov rcx, qword ptr [rbx + ST_HHASH]
    mov qword ptr [rbx + ST_HHASH], 0
    lea rdx, [rbx + ST_TENSOR_ENTRY + BP1T_SRC_SHA256]
    call FabricSha256Finish
    test eax, eax
    jz  betf_cleanup_io

    mov eax, dword ptr [rbx + ST_NONFINITE]
    mov dword ptr [rbx + ST_TENSOR_ENTRY + BP1T_NONFINITE_CNT], eax

    ; Write 128B header + 176B tensor entry (304 bytes total) at offset 0
    mov rcx, qword ptr [rbx + ST_HDST]
    xor edx, edx
    lea r8, [rbx + ST_HEADER]
    mov r9d, BP1B_HEADER_SIZE + BP1B_TENSOR_ENTRY_SIZE
    call WriteAtOffset
    test eax, eax
    jz  betf_cleanup_io

    ; Return outputs
    mov rax, qword ptr [rbx + ST_TOTAL_FILE_BYTES]
    mov qword ptr [r12 + BEP_OUT_FILE_BYTES], rax
    mov rax, qword ptr [rbx + ST_NONFINITE]
    mov qword ptr [r12 + BEP_OUT_NONFINITE], rax

    xor r15d, r15d          ; BP1_OK
    jmp betf_cleanup

betf_cleanup_invalid:
    mov r15d, BP1_ERR_INVALID
    jmp betf_cleanup
betf_cleanup_oom:
    mov r15d, BP1_ERR_OOM
    jmp betf_cleanup
betf_cleanup_io:
    mov r15d, BP1_ERR_IO

betf_cleanup:
    mov rcx, qword ptr [rbx + ST_HHASH]
    test rcx, rcx
    jz  betf_no_abort
    call FabricSha256Abort
betf_no_abort:
    mov rcx, qword ptr [rbx + ST_HSRC]
    cmp rcx, -1
    je  betf_no_hsrc
    call CloseHandle
betf_no_hsrc:
    mov rcx, qword ptr [rbx + ST_HDST]
    cmp rcx, -1
    je  betf_no_hdst
    call CloseHandle
betf_no_hdst:
    mov rcx, qword ptr [rbx + ST_ROW_RAW_BUF]
    test rcx, rcx
    jz  betf_no_raw
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
betf_no_raw:
    mov rcx, qword ptr [rbx + ST_ROW_F32_BUF]
    test rcx, rcx
    jz  betf_no_f32
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
betf_no_f32:
    mov rcx, rbx
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov eax, r15d
    jmp betf_ret

betf_invalid:
    mov eax, BP1_ERR_INVALID
    jmp betf_ret
betf_oom:
    mov eax, BP1_ERR_OOM

betf_ret:
    add rsp, 60h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
BraidEncodeTensorFile ENDP

END

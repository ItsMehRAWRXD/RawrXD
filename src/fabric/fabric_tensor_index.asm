; ============================================================================
; fabric_tensor_index.asm — Native x64 MASM GGUF v2/v3 Full Parser & Index
; ============================================================================
; Implements NU-3200 full tensor directory without Python or CRT:
;   - Buffered GGUF v2/v3 header, KV metadata (all 13 value types + arrays),
;     general.alignment extraction, and complete tensor-info walk
;   - Exact GGML row-geometry calculation (40-type table, strict divisibility
;     check ne0 % block_elems == 0, fail-closed on unknown/deprecated types)
;   - Per-shard accounting: meta_bytes (data_start) + encoded_bytes + gap_bytes == file_size
;   - Lookup by index or FNV-1a 64-bit name hash + prefix verification
;   - Zero CRT dependencies (kernel32.lib only)
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE fabric_layout.inc

EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN FabricShardTableReadAt:PROC
EXTERN FabricShardTableGetSize:PROC

includelib kernel32.lib

PUBLIC FabricGgufReadHeader
PUBLIC FabricGgmlCalcTensorBytes
PUBLIC FabricGgmlGetTypeGeometry
PUBLIC FabricTensorIndexInit
PUBLIC FabricTensorIndexShutdown
PUBLIC FabricGgufScanShard
PUBLIC FabricTensorIndexCount
PUBLIC FabricTensorIndexGet
PUBLIC FabricTensorIndexFindByName
PUBLIC FabricTensorIndexQueryStats

; Internal buffered reader layout (48 bytes on stack)
RDR_OFF_BUF_PTR     EQU 00h
RDR_OFF_FILE_OFF    EQU 08h
RDR_OFF_BUF_POS     EQU 10h
RDR_OFF_BUF_VALID   EQU 14h
RDR_OFF_FILE_SIZE   EQU 18h
RDR_OFF_SHARD_SLOT  EQU 20h
RDR_BUF_CAPACITY    EQU 65536

FNV1A_OFFSET_BASIS  EQU 0CBF29CE484222325h
FNV1A_PRIME         EQU 00000100000001B3h

.data
ALIGN 8
g_TensorTableBase       QWORD 0
g_TensorCapacity        DWORD 0
g_TensorCount           DWORD 0
g_TotalEncodedBytes     QWORD 0
g_TotalElementCount     QWORD 0

; "general.alignment" (17 bytes, no NUL needed for exact length match)
g_KeyGeneralAlign       BYTE 'g','e','n','e','r','a','l','.','a','l','i','g','n','m','e','n','t'
KEY_GENERAL_ALIGN_LEN   EQU 17

ALIGN 8
; GGML type geometry table: pairs of DWORD (block_elems, block_bytes) for type_id 0..39
; 0,0 means unknown/unsupported -> fail closed!
g_GgmlBlockTable:
    DWORD   1,   4      ; 0:  F32
    DWORD   1,   2      ; 1:  F16
    DWORD  32,  18      ; 2:  Q4_0
    DWORD  32,  20      ; 3:  Q4_1
    DWORD   0,   0      ; 4:  deprecated
    DWORD   0,   0      ; 5:  deprecated
    DWORD  32,  22      ; 6:  Q5_0
    DWORD  32,  24      ; 7:  Q5_1
    DWORD  32,  34      ; 8:  Q8_0
    DWORD  32,  36      ; 9:  Q8_1
    DWORD 256,  84      ; 10: Q2_K
    DWORD 256, 110      ; 11: Q3_K
    DWORD 256, 144      ; 12: Q4_K
    DWORD 256, 176      ; 13: Q5_K
    DWORD 256, 210      ; 14: Q6_K
    DWORD 256, 292      ; 15: Q8_K
    DWORD 256,  66      ; 16: IQ2_XXS
    DWORD 256,  74      ; 17: IQ2_XS
    DWORD 256,  98      ; 18: IQ3_XXS
    DWORD 256,  50      ; 19: IQ1_S
    DWORD  32,  18      ; 20: IQ4_NL
    DWORD 256, 110      ; 21: IQ3_S
    DWORD 256,  82      ; 22: IQ2_S
    DWORD 256, 136      ; 23: IQ4_XS
    DWORD   1,   1      ; 24: I8
    DWORD   1,   2      ; 25: I16
    DWORD   1,   4      ; 26: I32
    DWORD   1,   8      ; 27: I64
    DWORD   1,   8      ; 28: F64
    DWORD 256,  56      ; 29: IQ1_M
    DWORD   1,   2      ; 30: BF16
    DWORD   0,   0      ; 31: Q4_0_4_4 (deprecated)
    DWORD   0,   0      ; 32: Q4_0_4_8 (deprecated)
    DWORD   0,   0      ; 33: Q4_0_8_8 (deprecated)
    DWORD 256,  54      ; 34: TQ1_0
    DWORD 256,  66      ; 35: TQ2_0
    DWORD   0,   0      ; 36: IQ4_NL_4_4
    DWORD   0,   0      ; 37: IQ4_NL_4_8
    DWORD   0,   0      ; 38: IQ4_NL_8_8
    DWORD  32,  17      ; 39: MXFP4
GGML_TYPE_TABLE_LEN EQU 40

; Fixed scalar sizes for GGUF_TYPE 0..12 (0 = variable / string / array)
g_GgufScalarSizes:
    BYTE 1, 1, 2, 2, 4, 4, 4, 1, 0, 0, 8, 8, 8

.code

; ============================================================================
; Internal: uint64_t Fnv1a64(const void* buf, uint64_t len)
; Leaf procedure (no calls)
; ============================================================================
Fnv1a64 PROC
    mov rax, FNV1A_OFFSET_BASIS
    mov r8, FNV1A_PRIME
    test rdx, rdx
    jz  fnv_done
fnv_loop:
    movzx r9d, byte ptr [rcx]
    xor rax, r9
    imul rax, r8
    inc rcx
    dec rdx
    jnz fnv_loop
fnv_done:
    ret
Fnv1a64 ENDP

; ============================================================================
; Internal: int GgufReaderReadBytes(GGUF_READER* rdr, void* dst, uint64_t len)
; Entry RSP: 8 mod 16. 5 pushes (40B) + 40h (64B) = 104B -> RSP 0 mod 16.
; ============================================================================
GgufReaderReadBytes PROC FRAME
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
    sub rsp, 40h
    .allocstack 40h
    .endprolog

    mov rbx, rcx                    ; rdr
    mov rdi, rdx                    ; dst
    mov r12, r8                     ; remaining len

grrb_loop:
    test r12, r12
    jz  grrb_ok

    mov eax, dword ptr [rbx + RDR_OFF_BUF_POS]
    mov ecx, dword ptr [rbx + RDR_OFF_BUF_VALID]
    cmp eax, ecx
    jb  grrb_copy

    ; Refill buffer from file_off = buf_file_off + buf_valid
    mov r13, qword ptr [rbx + RDR_OFF_FILE_OFF]
    mov eax, ecx
    add r13, rax                    ; new file_off
    mov rax, qword ptr [rbx + RDR_OFF_FILE_SIZE]
    cmp r13, rax
    jae grrb_fail                   ; EOF
    sub rax, r13                    ; remaining in file
    mov r9d, RDR_BUF_CAPACITY
    cmp rax, r9
    jae grrb_do_read
    mov r9d, eax                    ; clamp to file tail

grrb_do_read:
    mov qword ptr [rsp+30h], 0      ; bytes_read
    lea rax, [rsp+30h]
    mov qword ptr [rsp+20h], rax    ; 5th arg: &bytes_read
    mov ecx, dword ptr [rbx + RDR_OFF_SHARD_SLOT]
    mov rdx, r13                    ; offset
    mov r8, qword ptr [rbx + RDR_OFF_BUF_PTR]
    call FabricShardTableReadAt
    test eax, eax
    jz  grrb_fail

    mov rax, qword ptr [rsp+30h]
    test rax, rax
    jz  grrb_fail

    mov qword ptr [rbx + RDR_OFF_FILE_OFF], r13
    mov dword ptr [rbx + RDR_OFF_BUF_POS], 0
    mov dword ptr [rbx + RDR_OFF_BUF_VALID], eax
    jmp grrb_loop

grrb_copy:
    ; avail = buf_valid - buf_pos
    sub ecx, eax                    ; rcx = avail (zero-extended)
    mov rdx, r12
    cmp rdx, rcx
    jbe grrb_chunk_ok
    mov rdx, rcx
grrb_chunk_ok:
    ; Copy rdx bytes from buf_ptr + buf_pos to rdi
    mov rsi, qword ptr [rbx + RDR_OFF_BUF_PTR]
    add rsi, rax
    mov rcx, rdx
    cld
    rep movsb

    add dword ptr [rbx + RDR_OFF_BUF_POS], edx
    sub r12, rdx
    jmp grrb_loop

grrb_ok:
    mov eax, 1
    add rsp, 40h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

grrb_fail:
    xor eax, eax
    add rsp, 40h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
GgufReaderReadBytes ENDP

; ============================================================================
; Internal: int GgufReaderSkipBytes(GGUF_READER* rdr, uint64_t len)
; Leaf procedure (no calls)
; ============================================================================
GgufReaderSkipBytes PROC
    mov eax, dword ptr [rcx + RDR_OFF_BUF_POS]
    mov r8, qword ptr [rcx + RDR_OFF_FILE_OFF]
    add r8, rax                     ; cur_pos
    mov r9, r8
    add r9, rdx                     ; new_pos
    jc  grsb_fail
    cmp r9, qword ptr [rcx + RDR_OFF_FILE_SIZE]
    ja  grsb_fail

    ; Check if new_pos is still inside current buffered window
    mov r10, qword ptr [rcx + RDR_OFF_FILE_OFF]
    mov eax, dword ptr [rcx + RDR_OFF_BUF_VALID]
    add r10, rax                    ; buf_end
    cmp r9, r10
    ja  grsb_seek

    sub r9, qword ptr [rcx + RDR_OFF_FILE_OFF]
    mov dword ptr [rcx + RDR_OFF_BUF_POS], r9d
    mov eax, 1
    ret

grsb_seek:
    mov qword ptr [rcx + RDR_OFF_FILE_OFF], r9
    mov dword ptr [rcx + RDR_OFF_BUF_POS], 0
    mov dword ptr [rcx + RDR_OFF_BUF_VALID], 0
    mov eax, 1
    ret

grsb_fail:
    xor eax, eax
    ret
GgufReaderSkipBytes ENDP

; ============================================================================
; Internal: int GgufSkipValue(GGUF_READER* rdr, uint32_t vtype, uint32_t depth)
; Entry RSP: 8 mod 16. 4 pushes (32B) + 38h (56B) = 88B -> RSP 0 mod 16.
; ============================================================================
GgufSkipValue PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub rsp, 38h
    .allocstack 38h
    .endprolog

    cmp r8d, 8
    ja  gsv_fail
    cmp edx, 12
    ja  gsv_fail

    mov rbx, rcx                    ; rdr
    mov esi, edx                    ; vtype
    mov edi, r8d                    ; depth

    lea rax, [g_GgufScalarSizes]
    movzx edx, byte ptr [rax + rsi]
    test edx, edx
    jz  gsv_var

    ; Fixed scalar skip
    mov rcx, rbx
    call GgufReaderSkipBytes
    jmp gsv_ret

gsv_var:
    cmp esi, GGUF_TYPE_STRING
    je  gsv_string
    cmp esi, GGUF_TYPE_ARRAY
    je  gsv_array
    jmp gsv_fail

gsv_string:
    mov rcx, rbx
    lea rdx, [rsp+20h]              ; slen (QWORD)
    mov r8d, 8
    call GgufReaderReadBytes
    test eax, eax
    jz  gsv_fail
    mov rcx, rbx
    mov rdx, qword ptr [rsp+20h]
    call GgufReaderSkipBytes
    jmp gsv_ret

gsv_array:
    ; Read elem_type (DWORD at [rsp+20h]) + count (QWORD at [rsp+28h])
    mov rcx, rbx
    lea rdx, [rsp+20h]
    mov r8d, 4
    call GgufReaderReadBytes
    test eax, eax
    jz  gsv_fail

    mov rcx, rbx
    lea rdx, [rsp+28h]
    mov r8d, 8
    call GgufReaderReadBytes
    test eax, eax
    jz  gsv_fail

    mov esi, dword ptr [rsp+20h]    ; elem_type
    mov r12, qword ptr [rsp+28h]    ; count
    cmp esi, 12
    ja  gsv_fail

    lea rax, [g_GgufScalarSizes]
    movzx eax, byte ptr [rax + rsi]
    test eax, eax
    jz  gsv_array_loop

    ; Fast skip: count * scalar_size with overflow check
    mul r12                         ; RDX:RAX = scalar_size * count
    test rdx, rdx
    jnz gsv_fail
    mov rcx, rbx
    mov rdx, rax
    call GgufReaderSkipBytes
    jmp gsv_ret

gsv_array_loop:
    test r12, r12
    jz  gsv_ok
    inc edi                         ; depth + 1
gsv_al_next:
    mov rcx, rbx
    mov edx, esi
    mov r8d, edi
    call GgufSkipValue
    test eax, eax
    jz  gsv_fail
    dec r12
    jnz gsv_al_next

gsv_ok:
    mov eax, 1
    jmp gsv_ret

gsv_fail:
    xor eax, eax
gsv_ret:
    add rsp, 38h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
GgufSkipValue ENDP

; ============================================================================
; int FabricGgufReadHeader(int64_t shard_slot, uint32_t* ver_out,
;                          uint64_t* tensor_count_out, uint64_t* kv_count_out)
; ============================================================================
FabricGgufReadHeader PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 50h
    .allocstack 50h
    .endprolog

    mov rbx, rdx
    mov rsi, r8
    mov rdi, r9

    mov qword ptr [rsp+48h], 0
    lea rax, [rsp+48h]
    mov qword ptr [rsp+20h], rax
    xor edx, edx
    lea r8, [rsp+30h]
    mov r9d, 24
    call FabricShardTableReadAt
    test eax, eax
    jz  fgrh_fail
    cmp qword ptr [rsp+48h], 24
    jne fgrh_fail

    mov eax, dword ptr [rsp+30h]
    cmp eax, GGUF_MAGIC
    jne fgrh_fail

    mov eax, dword ptr [rsp+34h]
    cmp eax, 2
    jb  fgrh_fail
    cmp eax, 3
    ja  fgrh_fail

    test rbx, rbx
    jz  fgrh_tc
    mov dword ptr [rbx], eax
fgrh_tc:
    test rsi, rsi
    jz  fgrh_kv
    mov rax, qword ptr [rsp+38h]
    mov qword ptr [rsi], rax
fgrh_kv:
    test rdi, rdi
    jz  fgrh_ok
    mov rax, qword ptr [rsp+40h]
    mov qword ptr [rdi], rax

fgrh_ok:
    mov eax, 1
    add rsp, 50h
    pop rdi
    pop rsi
    pop rbx
    ret

fgrh_fail:
    xor eax, eax
    add rsp, 50h
    pop rdi
    pop rsi
    pop rbx
    ret
FabricGgufReadHeader ENDP

; ============================================================================
; int FabricGgmlGetTypeGeometry(uint32_t ggml_type, uint32_t* block_elems_out,
;                               uint32_t* block_bytes_out) -> 1 valid, 0 unknown
; ============================================================================
FabricGgmlGetTypeGeometry PROC
    cmp ecx, GGML_TYPE_TABLE_LEN
    jae fgtg_fail
    lea r9, [g_GgmlBlockTable]
    mov eax, dword ptr [r9 + rcx*8]
    mov r10d, dword ptr [r9 + rcx*8 + 4]
    test eax, eax
    jz  fgtg_fail
    test r10d, r10d
    jz  fgtg_fail
    test rdx, rdx
    jz  fgtg_b
    mov dword ptr [rdx], eax
fgtg_b:
    test r8, r8
    jz  fgtg_ok
    mov dword ptr [r8], r10d
fgtg_ok:
    mov eax, 1
    ret
fgtg_fail:
    xor eax, eax
    ret
FabricGgmlGetTypeGeometry ENDP

; ============================================================================
; uint64_t FabricGgmlCalcTensorBytes(uint32_t ggml_type, uint32_t ndims, const uint64_t* dims)
; Exact row geometry with strict ne0 % block_elems == 0 check.
; Fails closed (returns 0) on unknown type, invalid ndims, non-divisible ne0, or overflow.
; ============================================================================
FabricGgmlCalcTensorBytes PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 20h
    .allocstack 20h
    .endprolog

    cmp ecx, GGML_TYPE_TABLE_LEN
    jae fgctb_fail
    test edx, edx
    jz  fgctb_fail
    cmp edx, 4
    ja  fgctb_fail
    test r8, r8
    jz  fgctb_fail

    lea r9, [g_GgmlBlockTable]
    mov eax, ecx
    mov esi, dword ptr [r9 + rax*8]     ; block_elems
    mov edi, dword ptr [r9 + rax*8 + 4] ; block_bytes
    test esi, esi
    jz  fgctb_fail
    test edi, edi
    jz  fgctb_fail

    mov rax, qword ptr [r8]             ; ne0
    test rax, rax
    jz  fgctb_fail

    ; Strict divisibility check: ne0 % block_elems == 0
    mov r10d, edx                       ; save ndims
    mov rcx, rsi                        ; block_elems
    xor edx, edx
    div rcx                             ; rax = blocks_per_row, rdx = remainder
    test rdx, rdx
    jnz fgctb_fail

    ; row_bytes = blocks_per_row * block_bytes
    mov rcx, rdi
    mul rcx                             ; rdx:rax = row_bytes
    test rdx, rdx
    jnz fgctb_fail
    mov rbx, rax                        ; rbx = row_bytes

    ; Multiply by dims[1..ndims-1]
    mov ecx, 1
fgctb_dim_loop:
    cmp ecx, r10d
    jae fgctb_done
    mov rax, qword ptr [r8 + rcx*8]
    test rax, rax
    jz  fgctb_fail
    mul rbx                             ; rdx:rax = total_bytes
    test rdx, rdx
    jnz fgctb_fail
    mov rbx, rax
    inc ecx
    jmp fgctb_dim_loop

fgctb_done:
    mov rax, rbx
    add rsp, 20h
    pop rdi
    pop rsi
    pop rbx
    ret

fgctb_fail:
    xor eax, eax
    add rsp, 20h
    pop rdi
    pop rsi
    pop rbx
    ret
FabricGgmlCalcTensorBytes ENDP

; ============================================================================
; int FabricTensorIndexInit(uint32_t max_tensors) -> 0 OK, error code on fail
; Entry RSP: 8 mod 16. 1 push (8B) + 20h (32B) = 40B -> RSP 0 mod 16.
; ============================================================================
FabricTensorIndexInit PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog

    cmp qword ptr [g_TensorTableBase], 0
    jne ftii_already

    mov ebx, ecx
    test ebx, ebx
    jnz ftii_cap_chk
    mov ebx, FABRIC_MAX_TENSORS
ftii_cap_chk:
    cmp ebx, FABRIC_MAX_TENSORS
    jbe ftii_alloc
    mov ebx, FABRIC_MAX_TENSORS

ftii_alloc:
    mov edx, ebx
    shl rdx, TENSOR_RECORD_SHIFT    ; bytes = max_tensors * 128
    xor ecx, ecx
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  ftii_oom

    mov qword ptr [g_TensorTableBase], rax
    mov dword ptr [g_TensorCapacity], ebx
    mov dword ptr [g_TensorCount], 0
    mov qword ptr [g_TotalEncodedBytes], 0
    mov qword ptr [g_TotalElementCount], 0

ftii_already:
    mov eax, FABRIC_STATUS_OK
    add rsp, 20h
    pop rbx
    ret

ftii_oom:
    mov eax, FABRIC_STATUS_ERR_OOM
    add rsp, 20h
    pop rbx
    ret
FabricTensorIndexInit ENDP

; ============================================================================
; int FabricTensorIndexShutdown(void) -> 1 ok
; ============================================================================
FabricTensorIndexShutdown PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    mov rcx, qword ptr [g_TensorTableBase]
    test rcx, rcx
    jz  ftis_done
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov qword ptr [g_TensorTableBase], 0
    mov dword ptr [g_TensorCapacity], 0
    mov dword ptr [g_TensorCount], 0
    mov qword ptr [g_TotalEncodedBytes], 0
    mov qword ptr [g_TotalElementCount], 0
ftis_done:
    mov eax, 1
    add rsp, 28h
    ret
FabricTensorIndexShutdown ENDP

; ============================================================================
; int FabricGgufScanShard(uint32_t shard_slot, SHARD_SCAN_STATS* stats_out)
; Walks full GGUF v2/v3 KV metadata + tensor info table, computes exact
; row-geometry sizes, verifies data_start + encoded + gaps == file_size.
; Returns FABRIC_STATUS_OK (0) on success, error status on failure.
;
; Stack layout (7 pushes = 56B + 160h = 352B -> 408B = 8 mod 16? Wait:
; Entry RSP = 8 mod 16. 7 pushes (56B) -> RSP = 0 mod 16.
; So sub rsp must be 0 mod 16! Use sub rsp, 160h -> RSP = 0 mod 16!)
;   [rsp+00h..+1Fh] shadow space
;   [rsp+20h..+4Fh] GGUF_READER (48B)
;   [rsp+50h..+67h] 24B header buf (magic, ver, tc, kv)
;   [rsp+68h..+6Fh] saved stats_out
;   [rsp+70h..+77h] saved start_tensor_count (for rollback)
;   [rsp+78h..+7Fh] alignment (QWORD)
;   [rsp+80h..+87h] kv_iter / temp_qword
;   [rsp+88h..+8Fh] temp_dword (vtype / ndims / gtype)
;   [rsp+90h..+97h] shard_encoded_bytes
;   [rsp+98h..+9Fh] shard_element_count
;   [rsp+A0h..+A7h] data_start
;   [rsp+A8h..+AFh] saved file_size
;   [rsp+B0h..+15Fh] 176B scratch buffer for KV key / tensor name
; ============================================================================
FabricGgufScanShard PROC FRAME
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
    sub rsp, 160h
    .allocstack 160h
    .endprolog

    cmp qword ptr [g_TensorTableBase], 0
    je  fgss_err_invalid

    mov r12d, ecx                   ; shard_slot
    mov qword ptr [rsp+68h], rdx    ; stats_out
    mov eax, dword ptr [g_TensorCount]
    mov qword ptr [rsp+70h], rax    ; start_tensor_count for rollback
    mov qword ptr [rsp+78h], GGUF_DEFAULT_ALIGNMENT
    mov qword ptr [rsp+90h], 0      ; shard_encoded_bytes
    mov qword ptr [rsp+98h], 0      ; shard_element_count

    ; Query shard file size
    mov ecx, r12d
    lea rdx, [rsp+0A8h]             ; &file_size
    call FabricShardTableGetSize
    test eax, eax
    jz  fgss_err_io
    mov rax, qword ptr [rsp+0A8h]
    cmp rax, 24
    jb  fgss_err_corrupt

    ; Allocate 64 KiB read buffer
    xor ecx, ecx
    mov edx, RDR_BUF_CAPACITY
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  fgss_err_oom
    mov r13, rax                    ; buf_ptr

    ; Initialize GGUF_READER at [rsp+20h]
    lea rbx, [rsp+20h]
    mov qword ptr [rbx + RDR_OFF_BUF_PTR], r13
    mov qword ptr [rbx + RDR_OFF_FILE_OFF], 0
    mov dword ptr [rbx + RDR_OFF_BUF_POS], 0
    mov dword ptr [rbx + RDR_OFF_BUF_VALID], 0
    mov rax, qword ptr [rsp+0A8h]
    mov qword ptr [rbx + RDR_OFF_FILE_SIZE], rax
    mov dword ptr [rbx + RDR_OFF_SHARD_SLOT], r12d

    ; Read 24-byte GGUF header
    mov rcx, rbx
    lea rdx, [rsp+50h]
    mov r8d, 24
    call GgufReaderReadBytes
    test eax, eax
    jz  fgss_fail_io

    cmp dword ptr [rsp+50h], GGUF_MAGIC
    jne fgss_fail_corrupt
    mov eax, dword ptr [rsp+54h]    ; version
    cmp eax, 2
    jb  fgss_fail_corrupt
    cmp eax, 3
    ja  fgss_fail_corrupt

    mov r14, qword ptr [rsp+58h]    ; tensor_count
    mov r15, qword ptr [rsp+60h]    ; kv_count

    ; Check capacity for new tensors
    mov eax, dword ptr [g_TensorCount]
    add rax, r14
    jc  fgss_fail_oom
    mov ecx, dword ptr [g_TensorCapacity]
    cmp rax, rcx
    ja  fgss_fail_oom

    ; --- Walk all KV pairs ---
    mov qword ptr [rsp+80h], 0      ; kv_idx
fgss_kv_loop:
    mov rax, qword ptr [rsp+80h]
    cmp rax, r15
    jae fgss_kv_done

    ; Read key length (uint64)
    mov rcx, rbx
    lea rdx, [rsp+88h]
    mov r8d, 8
    call GgufReaderReadBytes
    test eax, eax
    jz  fgss_fail_corrupt

    mov rsi, qword ptr [rsp+88h]    ; key_len
    xor edi, edi                    ; is_align_key = 0
    cmp rsi, KEY_GENERAL_ALIGN_LEN
    jne fgss_kv_skip_key

    ; Read exact 17-byte key to check if it is "general.alignment"
    mov rcx, rbx
    lea rdx, [rsp+0B0h]
    mov r8d, KEY_GENERAL_ALIGN_LEN
    call GgufReaderReadBytes
    test eax, eax
    jz  fgss_fail_corrupt

    lea rsi, [rsp+0B0h]
    lea rdi, [g_KeyGeneralAlign]
    mov ecx, KEY_GENERAL_ALIGN_LEN
    cld
    repe cmpsb
    jne fgss_kv_not_align
    mov edi, 1                      ; matched "general.alignment"!
    jmp fgss_kv_read_vtype
fgss_kv_not_align:
    xor edi, edi
    jmp fgss_kv_read_vtype

fgss_kv_skip_key:
    mov rcx, rbx
    mov rdx, rsi
    call GgufReaderSkipBytes
    test eax, eax
    jz  fgss_fail_corrupt

fgss_kv_read_vtype:
    mov rcx, rbx
    lea rdx, [rsp+88h]              ; vtype (DWORD)
    mov r8d, 4
    call GgufReaderReadBytes
    test eax, eax
    jz  fgss_fail_corrupt

    mov edx, dword ptr [rsp+88h]    ; vtype
    test edi, edi
    jz  fgss_kv_skip_val

    ; Handle general.alignment (UINT32 or UINT64)
    cmp edx, GGUF_TYPE_UINT32
    je  fgss_kv_align_u32
    cmp edx, GGUF_TYPE_UINT64
    je  fgss_kv_align_u64
    jmp fgss_kv_skip_val

fgss_kv_align_u32:
    mov rcx, rbx
    lea rdx, [rsp+88h]
    mov r8d, 4
    call GgufReaderReadBytes
    test eax, eax
    jz  fgss_fail_corrupt
    mov eax, dword ptr [rsp+88h]
    test eax, eax
    jz  fgss_fail_corrupt
    mov qword ptr [rsp+78h], rax
    jmp fgss_kv_next

fgss_kv_align_u64:
    mov rcx, rbx
    lea rdx, [rsp+88h]
    mov r8d, 8
    call GgufReaderReadBytes
    test eax, eax
    jz  fgss_fail_corrupt
    mov rax, qword ptr [rsp+88h]
    test rax, rax
    jz  fgss_fail_corrupt
    mov qword ptr [rsp+78h], rax
    jmp fgss_kv_next

fgss_kv_skip_val:
    mov rcx, rbx
    ; edx = vtype
    xor r8d, r8d                    ; depth = 0
    call GgufSkipValue
    test eax, eax
    jz  fgss_fail_corrupt

fgss_kv_next:
    inc qword ptr [rsp+80h]
    jmp fgss_kv_loop

fgss_kv_done:
    ; --- Walk all tensor_info records ---
    xor esi, esi                    ; tensor_iter = 0
fgss_t_loop:
    cmp rsi, r14
    jae fgss_t_done

    ; Get pointer to next TENSOR_RECORD
    mov eax, dword ptr [g_TensorCount]
    shl rax, TENSOR_RECORD_SHIFT
    add rax, qword ptr [g_TensorTableBase]
    mov rdi, rax                    ; rdi = TENSOR_RECORD*

    ; Zero record (128 bytes = 16 QWORDs)
    push rdi
    xor eax, eax
    mov ecx, TENSOR_RECORD_SIZE / 8
    cld
    rep stosq
    pop rdi

    ; Read name length (uint64)
    mov rcx, rbx
    lea rdx, [rsp+88h]
    mov r8d, 8
    call GgufReaderReadBytes
    test eax, eax
    jz  fgss_fail_corrupt

    mov rax, qword ptr [rsp+88h]    ; name_len
    test rax, rax
    jz  fgss_fail_corrupt
    cmp rax, 160                    ; sanity cap (scratch is 176B)
    ja  fgss_fail_corrupt
    mov qword ptr [rsp+80h], rax    ; save name_len

    ; Read full name into [rsp+0B0h]
    mov rcx, rbx
    lea rdx, [rsp+0B0h]
    mov r8, rax
    call GgufReaderReadBytes
    test eax, eax
    jz  fgss_fail_corrupt

    ; Hash full name with FNV-1a 64-bit
    lea rcx, [rsp+0B0h]
    mov rdx, qword ptr [rsp+80h]
    call Fnv1a64
    mov qword ptr [rdi + TENS_OFF_NAME_HASH], rax

    ; Copy up to 55 bytes of name into TENS_OFF_NAME (NUL-terminated)
    mov rcx, qword ptr [rsp+80h]
    cmp rcx, 55
    jbe fgss_name_copy
    mov ecx, 55
fgss_name_copy:
    push rsi
    push rdi
    lea rsi, [rsp+0B0h + 16]        ; +16 for 2 pushes
    add rdi, TENS_OFF_NAME
    cld
    rep movsb
    mov byte ptr [rdi], 0
    pop rdi
    pop rsi

    ; Read ndims (uint32)
    mov rcx, rbx
    lea rdx, [rsp+88h]
    mov r8d, 4
    call GgufReaderReadBytes
    test eax, eax
    jz  fgss_fail_corrupt

    mov eax, dword ptr [rsp+88h]
    test eax, eax
    jz  fgss_fail_corrupt
    cmp eax, 4
    ja  fgss_fail_corrupt
    mov dword ptr [rdi + TENS_OFF_NDIMS], eax
    mov dword ptr [rdi + TENS_OFF_SHARD_SLOT], r12d

    ; Initialize unused dims to 1, then read ndims * uint64 into TENS_OFF_DIMS
    mov qword ptr [rdi + TENS_OFF_DIMS], 1
    mov qword ptr [rdi + TENS_OFF_DIMS + 8], 1
    mov qword ptr [rdi + TENS_OFF_DIMS + 16], 1
    mov qword ptr [rdi + TENS_OFF_DIMS + 24], 1

    mov r8d, eax
    shl r8d, 3                      ; ndims * 8 bytes
    mov rcx, rbx
    lea rdx, [rdi + TENS_OFF_DIMS]
    call GgufReaderReadBytes
    test eax, eax
    jz  fgss_fail_corrupt

    ; Read ggml_type (uint32) and rel_offset (uint64)
    mov rcx, rbx
    lea rdx, [rsp+88h]
    mov r8d, 4
    call GgufReaderReadBytes
    test eax, eax
    jz  fgss_fail_corrupt
    mov eax, dword ptr [rsp+88h]
    mov dword ptr [rdi + TENS_OFF_GGML_TYPE], eax

    mov rcx, rbx
    lea rdx, [rdi + TENS_OFF_FILE_OFFSET] ; temporarily stores rel_offset
    mov r8d, 8
    call GgufReaderReadBytes
    test eax, eax
    jz  fgss_fail_corrupt

    ; Compute exact nbytes via FabricGgmlCalcTensorBytes (fails closed on unknown type!)
    mov ecx, dword ptr [rdi + TENS_OFF_GGML_TYPE]
    mov edx, dword ptr [rdi + TENS_OFF_NDIMS]
    lea r8, [rdi + TENS_OFF_DIMS]
    call FabricGgmlCalcTensorBytes
    test rax, rax
    jz  fgss_fail_corrupt
    mov qword ptr [rdi + TENS_OFF_NBYTES], rax

    ; Accumulate shard_encoded_bytes
    add qword ptr [rsp+90h], rax
    jc  fgss_fail_corrupt

    ; Accumulate shard_element_count = dims[0]*dims[1]*dims[2]*dims[3]
    mov rax, qword ptr [rdi + TENS_OFF_DIMS]
    mul qword ptr [rdi + TENS_OFF_DIMS + 8]
    test rdx, rdx
    jnz fgss_fail_corrupt
    mul qword ptr [rdi + TENS_OFF_DIMS + 16]
    test rdx, rdx
    jnz fgss_fail_corrupt
    mul qword ptr [rdi + TENS_OFF_DIMS + 24]
    test rdx, rdx
    jnz fgss_fail_corrupt
    add qword ptr [rsp+98h], rax
    jc  fgss_fail_corrupt

    inc dword ptr [g_TensorCount]
    inc rsi
    jmp fgss_t_loop

fgss_t_done:
    ; Compute data_start = align_up(cur_stream_pos, alignment)
    mov eax, dword ptr [rbx + RDR_OFF_BUF_POS]
    mov r8, qword ptr [rbx + RDR_OFF_FILE_OFF]
    add r8, rax                     ; cur_pos
    mov rcx, qword ptr [rsp+78h]    ; alignment
    mov rax, r8
    xor edx, edx
    div rcx                         ; rdx = cur_pos % alignment
    test rdx, rdx
    jz  fgss_ds_ready
    sub rcx, rdx
    add r8, rcx
    jc  fgss_fail_corrupt
fgss_ds_ready:
    mov qword ptr [rsp+0A0h], r8    ; data_start

    ; Validate data_start + shard_encoded_bytes <= file_size
    mov rax, r8
    add rax, qword ptr [rsp+90h]
    jc  fgss_fail_corrupt
    mov r9, qword ptr [rsp+0A8h]    ; file_size
    cmp rax, r9
    ja  fgss_fail_corrupt

    ; Fix up absolute file offsets on all newly added tensors and bounds-check each
    mov rsi, qword ptr [rsp+70h]    ; start_tensor_count
    mov edi, dword ptr [g_TensorCount]
fgss_fix_loop:
    cmp rsi, rdi
    jae fgss_fix_done
    mov rax, rsi
    shl rax, TENSOR_RECORD_SHIFT
    add rax, qword ptr [g_TensorTableBase]
    mov rcx, qword ptr [rax + TENS_OFF_FILE_OFFSET] ; rel_offset
    add rcx, r8                     ; abs_offset = data_start + rel_offset
    jc  fgss_fail_corrupt
    mov qword ptr [rax + TENS_OFF_FILE_OFFSET], rcx
    add rcx, qword ptr [rax + TENS_OFF_NBYTES]
    jc  fgss_fail_corrupt
    cmp rcx, r9                     ; <= file_size
    ja  fgss_fail_corrupt
    inc rsi
    jmp fgss_fix_loop

fgss_fix_done:
    ; Update cumulative totals
    mov rax, qword ptr [rsp+90h]
    add qword ptr [g_TotalEncodedBytes], rax
    mov rax, qword ptr [rsp+98h]
    add qword ptr [g_TotalElementCount], rax

    ; Populate SHARD_SCAN_STATS if stats_out != NULL
    mov rdx, qword ptr [rsp+68h]
    test rdx, rdx
    jz  fgss_free_ok
    mov eax, dword ptr [rsp+54h]
    mov dword ptr [rdx + SCAN_OFF_GGUF_VER], eax
    mov eax, dword ptr [rsp+78h]
    mov dword ptr [rdx + SCAN_OFF_ALIGNMENT], eax
    mov qword ptr [rdx + SCAN_OFF_TENSOR_COUNT], r14
    mov qword ptr [rdx + SCAN_OFF_KV_COUNT], r15
    mov qword ptr [rdx + SCAN_OFF_DATA_START], r8
    mov rax, qword ptr [rsp+90h]
    mov qword ptr [rdx + SCAN_OFF_ENCODED_BYTES], rax
    ; gap_bytes = file_size - data_start - encoded_bytes
    mov rcx, r9
    sub rcx, r8
    sub rcx, rax
    mov qword ptr [rdx + SCAN_OFF_GAP_BYTES], rcx
    mov rax, qword ptr [rsp+98h]
    mov qword ptr [rdx + SCAN_OFF_ELEMENT_COUNT], rax
    mov qword ptr [rdx + SCAN_OFF_FILE_SIZE], r9

fgss_free_ok:
    mov rcx, r13
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov eax, FABRIC_STATUS_OK
    jmp fgss_ret

fgss_fail_io:
    mov ebx, FABRIC_STATUS_ERR_IO
    jmp fgss_rollback
fgss_fail_oom:
    mov ebx, FABRIC_STATUS_ERR_OOM
    jmp fgss_rollback
fgss_fail_corrupt:
    mov ebx, FABRIC_STATUS_ERR_CORRUPT
fgss_rollback:
    mov rax, qword ptr [rsp+70h]
    mov dword ptr [g_TensorCount], eax
    mov rcx, r13
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov eax, ebx
    jmp fgss_ret

fgss_err_invalid:
    mov eax, FABRIC_STATUS_ERR_INVALID
    jmp fgss_ret
fgss_err_io:
    mov eax, FABRIC_STATUS_ERR_IO
    jmp fgss_ret
fgss_err_corrupt:
    mov eax, FABRIC_STATUS_ERR_CORRUPT
    jmp fgss_ret
fgss_err_oom:
    mov eax, FABRIC_STATUS_ERR_OOM
fgss_ret:
    add rsp, 160h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricGgufScanShard ENDP

; ============================================================================
; uint64_t FabricTensorIndexCount(void)
; ============================================================================
FabricTensorIndexCount PROC
    mov eax, dword ptr [g_TensorCount]
    ret
FabricTensorIndexCount ENDP

; ============================================================================
; int FabricTensorIndexGet(uint32_t index, void* out_128b) -> 1 ok, 0 fail
; ============================================================================
FabricTensorIndexGet PROC FRAME
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    cmp qword ptr [g_TensorTableBase], 0
    je  ftig_fail
    test rdx, rdx
    jz  ftig_fail
    cmp ecx, dword ptr [g_TensorCount]
    jae ftig_fail

    mov eax, ecx
    shl rax, TENSOR_RECORD_SHIFT
    mov rsi, qword ptr [g_TensorTableBase]
    add rsi, rax
    mov rdi, rdx
    mov ecx, TENSOR_RECORD_SIZE / 8
    cld
    rep movsq

    mov eax, 1
    add rsp, 28h
    pop rdi
    pop rsi
    ret
ftig_fail:
    xor eax, eax
    add rsp, 28h
    pop rdi
    pop rsi
    ret
FabricTensorIndexGet ENDP

; ============================================================================
; int FabricTensorIndexFindByName(const char* name_utf8, uint32_t* index_out) -> 1 found, 0 not
; ============================================================================
FabricTensorIndexFindByName PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    cmp qword ptr [g_TensorTableBase], 0
    je  ftif_fail
    test rcx, rcx
    jz  ftif_fail
    test rdx, rdx
    jz  ftif_fail

    mov rbx, rcx                    ; name_utf8
    mov r12, rdx                    ; index_out

    ; Compute strlen(name_utf8)
    xor rdx, rdx
ftif_len:
    cmp byte ptr [rbx + rdx], 0
    je  ftif_len_done
    inc rdx
    cmp rdx, 256
    jb  ftif_len
ftif_len_done:
    mov rsi, rdx                    ; name_len
    mov rcx, rbx
    call Fnv1a64                    ; rax = target hash
    mov r8, rax

    ; Linear scan over g_TensorTableBase
    xor ecx, ecx
    mov edx, dword ptr [g_TensorCount]
    mov r9, qword ptr [g_TensorTableBase]
ftif_scan:
    cmp ecx, edx
    jae ftif_fail
    cmp qword ptr [r9 + TENS_OFF_NAME_HASH], r8
    jne ftif_next

    ; Verify NUL-terminated prefix match (up to 55 chars)
    lea rdi, [r9 + TENS_OFF_NAME]
    xor r10d, r10d
ftif_cmp:
    mov al, byte ptr [rdi + r10]
    mov r11b, byte ptr [rbx + r10]
    cmp al, r11b
    jne ftif_next
    test al, al
    jz  ftif_found
    inc r10d
    cmp r10d, 55
    jb  ftif_cmp
    jmp ftif_found

ftif_next:
    add r9, TENSOR_RECORD_SIZE
    inc ecx
    jmp ftif_scan

ftif_found:
    mov dword ptr [r12], ecx
    mov eax, 1
    add rsp, 28h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

ftif_fail:
    xor eax, eax
    add rsp, 28h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricTensorIndexFindByName ENDP

; ============================================================================
; void FabricTensorIndexQueryStats(uint64_t* count_out, uint64_t* encoded_out, uint64_t* elems_out)
; ============================================================================
FabricTensorIndexQueryStats PROC
    test rcx, rcx
    jz  ftiq_e
    mov eax, dword ptr [g_TensorCount]
    mov qword ptr [rcx], rax
ftiq_e:
    test rdx, rdx
    jz  ftiq_el
    mov rax, qword ptr [g_TotalEncodedBytes]
    mov qword ptr [rdx], rax
ftiq_el:
    test r8, r8
    jz  ftiq_done
    mov rax, qword ptr [g_TotalElementCount]
    mov qword ptr [r8], rax
ftiq_done:
    ret
FabricTensorIndexQueryStats ENDP

END

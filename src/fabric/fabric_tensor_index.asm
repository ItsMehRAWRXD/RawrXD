; ============================================================================
; fabric_tensor_index.asm — Native x64 MASM GGUF v3 Header & Row-Geometry Parser
; ============================================================================
; Implements NU-3200 Row 3 (Tensor inventory) without Python or CRT:
;   - Reads real GGUF v2/v3 headers directly via FabricShardTableReadAt
;   - Computes exact GGML row geometry:
;       nbytes = ((ne0 + blk_elems - 1) / blk_elems) * blk_bytes * prod(ne1..ne3)
;     supporting F32, F16, Q4_0..Q8_1, Q2_K..Q8_K, IQ2_XXS..IQ4_XS, I8..F64, BF16, TQ1_0/TQ2_0, MXFP4
;   - Fails closed (returns 0) for unknown quant types (no silent F32 fallback!)
;   - Zero CRT dependencies (kernel32.lib only)
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE fabric_layout.inc

EXTERN FabricShardTableReadAt:PROC

includelib kernel32.lib

PUBLIC FabricGgufReadHeader
PUBLIC FabricGgmlCalcTensorBytes

.data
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

.code

; int FabricGgufReadHeader(int64_t shard_slot, uint32_t* ver_out, uint64_t* tensor_count_out, uint64_t* kv_count_out)
; Reads the 24-byte GGUF header directly from shard_slot via FabricShardTableReadAt.
; Validates magic == 'GGUF' (46554747h) and version in {2, 3}.
; Returns 1 on valid GGUF header, 0 on error/invalid magic.
; Entry RSP: 8 mod 16. 3 pushes (24B) + 50h (80B) = 104B -> RSP 0 mod 16.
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

    mov rbx, rdx                    ; ver_out
    mov rsi, r8                     ; tensor_count_out
    mov rdi, r9                     ; kv_count_out

    ; Read 24 bytes at offset 0 into [rsp+30h..+47h]
    mov qword ptr [rsp+48h], 0      ; bytes_read
    lea rax, [rsp+48h]
    mov qword ptr [rsp+20h], rax    ; 5th arg: &bytes_read
    ; rcx already holds shard_slot
    xor edx, edx                    ; offset = 0
    lea r8, [rsp+30h]               ; dest = 24-byte header buffer
    mov r9d, 24                     ; length = 24
    call FabricShardTableReadAt
    test eax, eax
    jz  fgrh_fail
    cmp qword ptr [rsp+48h], 24
    jne fgrh_fail

    ; Check magic == "GGUF" (46554747h little-endian)
    cmp dword ptr [rsp+30h], 46554747h
    jne fgrh_fail

    ; Check version == 2 or 3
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
    jz  fgrh_kvc
    mov rax, qword ptr [rsp+38h]
    mov qword ptr [rsi], rax
fgrh_kvc:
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

; uint64_t FabricGgmlCalcTensorBytes(uint32_t ggml_type, uint32_t ndims, const uint64_t* dims)
; Exact row-geometry byte count:
;   row_blocks = (dims[0] + blk_elems - 1) / blk_elems
;   row_bytes  = row_blocks * blk_bytes
;   total      = row_bytes * dims[1] * ... * dims[ndims-1]
; Returns 0 (fail-closed) on unknown ggml_type, invalid ndims (0 or >4), or overflow.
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
    jae fgct_zero
    test edx, edx
    jz  fgct_zero
    cmp edx, 4
    ja  fgct_zero
    test r8, r8
    jz  fgct_zero

    mov r9d, edx                            ; save ndims in r9d
    lea rax, [g_GgmlBlockTable]
    mov esi, dword ptr [rax + rcx*8]        ; blk_elems
    mov edi, dword ptr [rax + rcx*8 + 4]    ; blk_bytes
    test esi, esi
    jz  fgct_zero
    test edi, edi
    jz  fgct_zero

    ; ne0 = dims[0]
    mov rax, qword ptr [r8]
    test rax, rax
    jz  fgct_zero

    ; row_blocks = (ne0 + blk_elems - 1) / blk_elems
    mov rbx, rsi
    dec rbx
    add rax, rbx
    jc  fgct_zero
    xor edx, edx
    div rsi                                 ; rax = row_blocks

    ; row_bytes = row_blocks * blk_bytes
    mul rdi                                 ; rdx:rax = row_bytes
    test rdx, rdx
    jnz fgct_zero

    ; Multiply by dims[1..ndims-1]
    mov ecx, 1
fgct_dim_loop:
    cmp ecx, r9d
    jae fgct_ok
    mov rbx, qword ptr [r8 + rcx*8]
    test rbx, rbx
    jz  fgct_zero
    mul rbx
    test rdx, rdx
    jnz fgct_zero
    inc ecx
    jmp fgct_dim_loop

fgct_ok:
    add rsp, 20h
    pop rdi
    pop rsi
    pop rbx
    ret

fgct_zero:
    xor eax, eax
    add rsp, 20h
    pop rdi
    pop rsi
    pop rbx
    ret
FabricGgmlCalcTensorBytes ENDP

END

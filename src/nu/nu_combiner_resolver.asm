; ============================================================================
; nu_combiner_resolver.asm -- NU Combiner V1 Resolver on FabricSpace
;
; NuCombinerInit(view_budget_bytes, max_tensors)
; NuCombinerShutdown()
; NuCombinerRegisterShardW(path, uint32_t* slot_out, uint64_t* base_out)
; NuCombinerTensorCount() -> uint32_t
; NuCombinerResolveTensorAt(index, out)
; NuCombinerResolveTensorByName(name, out)
; NuCombinerResolveTensorInShard(slot, name, out)
; NuCombinerResolveLogical(logical, length, uint32_t* slot_out, uint64_t* off_out)
;
; FabricSpace assigns each shard's logical base. The GGUF header is parsed
; and validated before the shard is mapped.
; ============================================================================
OPTION CASEMAP:NONE
INCLUDE nu_combiner_contract.inc
includelib kernel32.lib

EXTERN CreateFileW:PROC
EXTERN GetFileSizeEx:PROC
EXTERN SetFilePointerEx:PROC
EXTERN ReadFile:PROC
EXTERN CloseHandle:PROC
EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN FabricValidateRange:PROC
EXTERN FabricSpaceInit:PROC
EXTERN FabricSpaceForbidResolve:PROC
EXTERN FabricSpaceMapShard:PROC
EXTERN FabricSpaceShardInfo:PROC
EXTERN FabricSpaceDestroy:PROC
EXTERN NuShaInit:PROC
EXTERN NuShaShutdown:PROC

PUBLIC NuCombinerInit
PUBLIC NuCombinerShutdown
PUBLIC NuCombinerRegisterShardW
PUBLIC NuCombinerTensorCount
PUBLIC NuCombinerResolveTensorAt
PUBLIC NuCombinerResolveTensorByName
PUBLIC NuCombinerResolveTensorInShard
PUBLIC NuCombinerResolveLogical

GGUF_MAGIC EQU 46554747h
MAX_TENSORS EQU 1000000
MAX_DEPTH EQU 8

.data
ALIGN 8
g_ready     QWORD 0
g_table     QWORD 0
g_cap       QWORD 0
g_count     QWORD 0
g_shards    QWORD 0
g_file      QWORD 0
g_fsize     QWORD 0
g_pos       QWORD 0
g_bstart    QWORD 0
g_blen      QWORD 0
g_err       QWORD 0
g_align     QWORD 0

; GGML type -> (elements per block, bytes per block); 0 = unsupported.
g_blocks LABEL WORD
WORD 1,4, 1,2, 32,18, 32,20, 0,0, 0,0, 32,22, 32,24
WORD 32,34, 32,36, 256,84, 256,110, 256,144, 256,176, 256,210, 256,292
WORD 256,66, 256,74, 256,98, 256,50, 32,18, 256,110, 256,82, 256,136
WORD 1,1, 1,2, 1,4, 1,8, 1,8, 256,56, 1,2, 0,0
WORD 0,0, 0,0, 256,54, 256,66, 0,0, 0,0, 0,0, 32,17
WORD 64,36, 128,18
BLOCK_TYPES EQU 42

g_scalar BYTE 1,1,2,2,4,4,4,1,0,0,8,8,8
g_alignkey BYTE 'general.alignment'

.data?
ALIGN 8
g_sbase     QWORD NU_MAX_SHARDS DUP(?)
g_ssize     QWORD NU_MAX_SHARDS DUP(?)
g_rbuf      BYTE NU_CHUNK_BYTES DUP(?)

.code

; ----------------------------------------------------------------------------
; RdTake(dst or 0, n) -> EAX 1/0. Sticky failure in g_err.
; ----------------------------------------------------------------------------
RdTake PROC PRIVATE FRAME
    NU_ENTER
    mov rdi, rcx
    mov r12, rdx
    cmp qword ptr g_err, 0
    jne rt_fail
    mov rax, qword ptr g_fsize
    sub rax, qword ptr g_pos
    cmp r12, rax
    ja rt_fail
rt_loop:
    test r12, r12
    jz rt_ok
    mov rbx, qword ptr g_pos
    sub rbx, qword ptr g_bstart
    cmp rbx, qword ptr g_blen
    jb rt_have
    test rdi, rdi
    jnz rt_fill
    add qword ptr g_pos, r12
    jmp rt_ok
rt_fill:
    mov rcx, qword ptr g_file
    mov rdx, qword ptr g_pos
    xor r8d, r8d
    xor r9d, r9d
    call SetFilePointerEx
    test eax, eax
    jz rt_io
    mov dword ptr [rsp+40h], 0
    mov rcx, qword ptr g_file
    lea rdx, g_rbuf
    mov r8d, NU_CHUNK_BYTES
    lea r9, [rsp+40h]
    mov qword ptr [rsp+20h], 0
    call ReadFile
    test eax, eax
    jz rt_io
    mov eax, dword ptr [rsp+40h]
    test eax, eax
    jz rt_io
    mov qword ptr g_blen, rax
    mov rax, qword ptr g_pos
    mov qword ptr g_bstart, rax
    xor ebx, ebx
rt_have:
    mov r13, qword ptr g_blen
    sub r13, rbx
    cmp r13, r12
    jbe rt_copy
    mov r13, r12
rt_copy:
    test rdi, rdi
    jz rt_adv
    lea rsi, g_rbuf
    add rsi, rbx
    mov rcx, r13
    rep movsb
rt_adv:
    add qword ptr g_pos, r13
    sub r12, r13
    jmp rt_loop
rt_ok:
    mov eax, 1
    NU_LEAVE
rt_io:
    mov qword ptr g_err, NU_STATUS_IO
    xor eax, eax
    NU_LEAVE
rt_fail:
    cmp qword ptr g_err, 0
    jne rt_out
    mov qword ptr g_err, NU_STATUS_CORRUPT
rt_out:
    xor eax, eax
    NU_LEAVE
RdTake ENDP

; RdNum(bytes) -> RAX zero-extended value (0 on failure)
RdNum PROC PRIVATE FRAME
    NU_ENTER
    mov qword ptr [rsp+40h], 0
    mov rdx, rcx
    lea rcx, [rsp+40h]
    call RdTake
    mov rax, qword ptr [rsp+40h]
    NU_LEAVE
RdNum ENDP

; RdSkipValue(type, depth)
RdSkipValue PROC PRIVATE FRAME
    NU_ENTER
    mov rbx, rcx
    mov r12, rdx
    cmp rbx, 12
    ja rs_bad
    cmp r12, MAX_DEPTH
    ja rs_bad
    cmp rbx, 8
    je rs_str
    cmp rbx, 9
    je rs_arr
    lea rax, g_scalar
    movzx edx, byte ptr [rax+rbx]
    xor ecx, ecx
    call RdTake
    NU_LEAVE
rs_str:
    mov ecx, 8
    call RdNum
    mov rdx, rax
    xor ecx, ecx
    call RdTake
    NU_LEAVE
rs_arr:
    mov ecx, 4
    call RdNum
    mov r13, rax
    mov ecx, 8
    call RdNum
    mov r14, rax
    cmp qword ptr g_err, 0
    jne rs_out
    cmp r13, 12
    ja rs_bad
    lea rax, g_scalar
    movzx eax, byte ptr [rax+r13]
    test eax, eax
    jz rs_each
    mul r14
    jc rs_bad
    mov rdx, rax
    xor ecx, ecx
    call RdTake
    NU_LEAVE
rs_each:
    test r14, r14
    jz rs_out
    mov rcx, r13
    lea rdx, [r12+1]
    call RdSkipValue
    cmp qword ptr g_err, 0
    jne rs_out
    dec r14
    jmp rs_each
rs_bad:
    mov qword ptr g_err, NU_STATUS_CORRUPT
rs_out:
    NU_LEAVE
RdSkipValue ENDP

; ScanHeader(slot) -> EAX status. Appends tensor records with relative offsets
; converted to absolute file offsets.
ScanHeader PROC PRIVATE FRAME
    NU_ENTER
    mov r15, rcx
    mov qword ptr g_align, 32
    mov ecx, 4
    call RdNum
    cmp eax, GGUF_MAGIC
    jne sh_bad
    mov ecx, 4
    call RdNum
    cmp eax, 2
    jb sh_bad
    cmp eax, 3
    ja sh_bad
    mov ecx, 8
    call RdNum
    mov r12, rax                    ; tensor count
    mov ecx, 8
    call RdNum
    mov r13, rax                    ; kv count
    cmp qword ptr g_err, 0
    jne sh_err
    mov rax, qword ptr g_cap
    sub rax, qword ptr g_count
    cmp r12, rax
    ja sh_full
sh_kv:
    test r13, r13
    jz sh_tensors
    mov ecx, 8
    call RdNum
    xor ebp, ebp
    cmp rax, 17
    jne sh_skipkey
    lea rcx, [rsp+40h]
    mov edx, 17
    call RdTake
    lea rsi, [rsp+40h]
    lea rdi, g_alignkey
    mov ecx, 17
    repe cmpsb
    jne sh_kvtype
    mov ebp, 1
    jmp sh_kvtype
sh_skipkey:
    mov rdx, rax
    xor ecx, ecx
    call RdTake
sh_kvtype:
    mov ecx, 4
    call RdNum
    test ebp, ebp
    jz sh_skipval
    cmp eax, 4
    jne sh_bad
    mov ecx, 4
    call RdNum
    test rax, rax
    jz sh_bad
    lea rcx, [rax-1]
    test rax, rcx
    jnz sh_bad
    mov qword ptr g_align, rax
    jmp sh_kvnext
sh_skipval:
    mov rcx, rax
    xor edx, edx
    call RdSkipValue
sh_kvnext:
    cmp qword ptr g_err, 0
    jne sh_err
    dec r13
    jmp sh_kv

sh_tensors:
    mov r14, qword ptr g_count      ; first index
    mov rbx, r14
    shl rbx, 7
    add rbx, qword ptr g_table
    xor r13d, r13d
sh_t:
    cmp r13, r12
    jae sh_fix
    mov rdi, rbx
    xor eax, eax
    mov ecx, 16
    rep stosq
    lea rax, [r14+r13]
    mov dword ptr [rbx+NURES_OFF_TENSOR_IDX], eax
    mov dword ptr [rbx+NURES_OFF_SHARD_SLOT], r15d
    mov ecx, 8
    call RdNum
    test rax, rax
    jz sh_bad
    cmp rax, NU_NAME_BYTES
    jae sh_bad
    mov rbp, rax
    lea rcx, [rbx+NURES_OFF_NAME]
    mov rdx, rax
    call RdTake
    lea rdi, [rbx+NURES_OFF_NAME]
    xor eax, eax
    mov rcx, rbp
    repne scasb
    je sh_bad
    mov ecx, 4
    call RdNum
    test eax, eax
    jz sh_bad
    cmp eax, 4
    ja sh_bad
    mov dword ptr [rbx+NURES_OFF_NDIMS], eax
    lea rdx, [rax*8]
    lea rcx, [rbx+NURES_OFF_DIMS]
    call RdTake
    mov ecx, 4
    call RdNum
    cmp eax, BLOCK_TYPES
    jae sh_bad
    mov dword ptr [rbx+NURES_OFF_GGML_TYPE], eax
    lea rcx, g_blocks
    movzx esi, word ptr [rcx+rax*4]
    movzx edi, word ptr [rcx+rax*4+2]
    test esi, esi
    jz sh_bad
    mov ecx, 8
    call RdNum
    mov qword ptr [rbx+NURES_OFF_FILE_OFFSET], rax
    mov rcx, qword ptr g_align
    dec rcx
    test rax, rcx
    jnz sh_bad
    cmp qword ptr g_err, 0
    jne sh_err
    mov rax, qword ptr [rbx+NURES_OFF_DIMS]
    test rax, rax
    jz sh_bad
    xor edx, edx
    div rsi
    test rdx, rdx
    jnz sh_bad
    mul rdi
    jc sh_bad
    mov ecx, 1
sh_dim:
    cmp ecx, dword ptr [rbx+NURES_OFF_NDIMS]
    jae sh_dims_done
    mov r8, qword ptr [rbx+NURES_OFF_DIMS+rcx*8]
    test r8, r8
    jz sh_bad
    mul r8
    jc sh_bad
    inc ecx
    jmp sh_dim
sh_dims_done:
    mov qword ptr [rbx+NURES_OFF_NBYTES], rax
    add rbx, NU_RESOLVE_RESULT_SIZE
    inc r13
    jmp sh_t

sh_fix:
    mov rcx, qword ptr g_align
    dec rcx
    mov rbp, qword ptr g_pos
    add rbp, rcx
    jc sh_bad
    not rcx
    and rbp, rcx                    ; data offset
    mov rbx, r14
    shl rbx, 7
    add rbx, qword ptr g_table
    xor r13d, r13d
sh_f:
    cmp r13, r12
    jae sh_ok
    mov rax, qword ptr [rbx+NURES_OFF_FILE_OFFSET]
    add rax, rbp
    jc sh_bad
    mov qword ptr [rbx+NURES_OFF_FILE_OFFSET], rax
    add rax, qword ptr [rbx+NURES_OFF_NBYTES]
    jc sh_bad
    cmp rax, qword ptr g_fsize
    ja sh_bad
    add rbx, NU_RESOLVE_RESULT_SIZE
    inc r13
    jmp sh_f
sh_ok:
    mov rax, r12
    mov qword ptr g_pending, rax
    xor eax, eax
    NU_LEAVE
sh_full:
    mov eax, NU_STATUS_TABLE_FULL
    NU_LEAVE
sh_bad:
    cmp qword ptr g_err, 0
    jne sh_err
    mov qword ptr g_err, NU_STATUS_CORRUPT
sh_err:
    mov rax, qword ptr g_err
    NU_LEAVE
ScanHeader ENDP

.data
g_pending QWORD 0
.code

NuCombinerInit PROC FRAME
    NU_ENTER
    mov rbx, rcx
    mov esi, edx
    cmp qword ptr g_ready, 0
    jne ci_busy
    test esi, esi
    jz ci_inv
    cmp esi, MAX_TENSORS
    ja ci_inv
    mov rcx, rbx
    call FabricSpaceInit
    test eax, eax
    jz ci_inv
    call FabricSpaceForbidResolve
    test eax, eax
    jz ci_undo_space
    xor ecx, ecx
    mov rdx, rsi
    shl rdx, 7
    mov r8d, 3000h
    mov r9d, 4
    call VirtualAlloc
    test rax, rax
    jz ci_oom
    mov qword ptr g_table, rax
    call NuShaInit
    test eax, eax
    jz ci_oom_free
    mov qword ptr g_cap, rsi
    mov qword ptr g_count, 0
    mov qword ptr g_shards, 0
    mov qword ptr g_ready, 1
    xor eax, eax
    NU_LEAVE
ci_oom_free:
    mov rcx, qword ptr g_table
    xor edx, edx
    mov r8d, 8000h
    call VirtualFree
    mov qword ptr g_table, 0
ci_oom:
    call FabricSpaceDestroy
    mov eax, NU_STATUS_OOM
    NU_LEAVE
ci_undo_space:
    call FabricSpaceDestroy
ci_inv:
    mov eax, NU_STATUS_INVALID
    NU_LEAVE
ci_busy:
    mov eax, NU_STATUS_BUSY
    NU_LEAVE
NuCombinerInit ENDP

NuCombinerShutdown PROC FRAME
    NU_ENTER
    cmp qword ptr g_ready, 0
    je cs_ok
    call FabricSpaceDestroy
    test eax, eax
    jz cs_busy
    mov rcx, qword ptr g_table
    xor edx, edx
    mov r8d, 8000h
    call VirtualFree
    call NuShaShutdown
    xor eax, eax
    mov qword ptr g_table, rax
    mov qword ptr g_cap, rax
    mov qword ptr g_count, rax
    mov qword ptr g_shards, rax
    mov qword ptr g_ready, rax
cs_ok:
    xor eax, eax
    NU_LEAVE
cs_busy:
    mov eax, NU_STATUS_BUSY
    NU_LEAVE
NuCombinerShutdown ENDP

NuCombinerRegisterShardW PROC FRAME
    NU_ENTER
    mov r12, rcx
    mov r13, rdx
    mov r14, r8
    cmp qword ptr g_ready, 0
    je rg_inv
    test r12, r12
    jz rg_inv
    mov r15, qword ptr g_shards
    cmp r15, NU_MAX_SHARDS
    jae rg_full
    mov rcx, r12
    mov edx, 80000000h
    mov r8d, 1
    xor r9d, r9d
    mov qword ptr [rsp+20h], 3
    mov qword ptr [rsp+28h], 80h
    mov qword ptr [rsp+30h], 0
    call CreateFileW
    cmp rax, -1
    je rg_io
    mov qword ptr g_file, rax
    mov rcx, rax
    lea rdx, g_fsize
    call GetFileSizeEx
    test eax, eax
    jz rg_close_io
    xor eax, eax
    mov qword ptr g_pos, rax
    mov qword ptr g_bstart, rax
    mov qword ptr g_blen, rax
    mov qword ptr g_err, rax
    mov rcx, r15
    call ScanHeader
    mov ebx, eax
    mov rcx, qword ptr g_file
    call CloseHandle
    test ebx, ebx
    jnz rg_ret_b

    mov rcx, r12
    call FabricSpaceMapShard
    cmp rax, -1
    je rg_io
    cmp rax, r15
    jne rg_corrupt
    mov rcx, r15
    lea rdx, [rsp+40h]
    lea r8, [rsp+48h]
    call FabricSpaceShardInfo
    test eax, eax
    jz rg_corrupt
    mov rax, qword ptr [rsp+48h]
    cmp rax, qword ptr g_fsize
    jne rg_corrupt
    lea rcx, g_ssize
    mov qword ptr [rcx+r15*8], rax
    mov rbp, qword ptr [rsp+40h]
    lea rcx, g_sbase
    mov qword ptr [rcx+r15*8], rbp
    mov rbx, qword ptr g_count
    shl rbx, 7
    add rbx, qword ptr g_table
    mov rcx, qword ptr g_pending
rg_base:
    test rcx, rcx
    jz rg_done
    mov rax, qword ptr [rbx+NURES_OFF_FILE_OFFSET]
    add rax, rbp
    mov qword ptr [rbx+NURES_OFF_LOGICAL_START], rax
    add rbx, NU_RESOLVE_RESULT_SIZE
    dec rcx
    jmp rg_base
rg_done:
    mov rax, qword ptr g_pending
    add qword ptr g_count, rax
    inc qword ptr g_shards
    test r13, r13
    jz rg_nob
    mov dword ptr [r13], r15d
rg_nob:
    test r14, r14
    jz rg_ok
    mov qword ptr [r14], rbp
rg_ok:
    xor eax, eax
    NU_LEAVE
rg_close_io:
    mov rcx, qword ptr g_file
    call CloseHandle
rg_io:
    mov eax, NU_STATUS_IO
    NU_LEAVE
rg_corrupt:
    mov eax, NU_STATUS_CORRUPT
    NU_LEAVE
rg_full:
    mov eax, NU_STATUS_TABLE_FULL
    NU_LEAVE
rg_inv:
    mov eax, NU_STATUS_INVALID
    NU_LEAVE
rg_ret_b:
    mov eax, ebx
    NU_LEAVE
NuCombinerRegisterShardW ENDP

NuCombinerTensorCount PROC
    mov rax, qword ptr g_count
    ret
NuCombinerTensorCount ENDP

NuCombinerResolveTensorAt PROC FRAME
    NU_ENTER
    mov ebx, ecx
    mov rdi, rdx
    cmp qword ptr g_ready, 0
    je ra_inv
    test rdi, rdi
    jz ra_inv
    cmp rbx, qword ptr g_count
    jae ra_unm
    mov rsi, rbx
    shl rsi, 7
    add rsi, qword ptr g_table
    mov rcx, qword ptr [rsi+NURES_OFF_LOGICAL_START]
    mov rdx, qword ptr [rsi+NURES_OFF_NBYTES]
    lea r8, [rsp+40h]
    lea r9, [rsp+48h]
    call NuCombinerResolveLogical
    test eax, eax
    jnz ra_out
    mov eax, dword ptr [rsp+40h]
    cmp eax, dword ptr [rsi+NURES_OFF_SHARD_SLOT]
    jne ra_bad
    mov rax, qword ptr [rsp+48h]
    cmp rax, qword ptr [rsi+NURES_OFF_FILE_OFFSET]
    jne ra_bad
    mov ecx, 16
    rep movsq
    xor eax, eax
ra_out:
    NU_LEAVE
ra_bad:
    mov eax, NU_STATUS_CORRUPT
    NU_LEAVE
ra_unm:
    mov eax, NU_STATUS_UNMAPPED
    NU_LEAVE
ra_inv:
    mov eax, NU_STATUS_INVALID
    NU_LEAVE
NuCombinerResolveTensorAt ENDP

; FindName(name, out, slot or -1)
FindName PROC PRIVATE FRAME
    NU_ENTER
    mov r12, rcx
    mov r13, rdx
    mov r14, r8
    cmp qword ptr g_ready, 0
    je fn_inv
    test r12, r12
    jz fn_inv
    test r13, r13
    jz fn_inv
    mov rbp, -1
    mov rbx, qword ptr g_table
    xor r15d, r15d
fn_loop:
    cmp r15, qword ptr g_count
    jae fn_end
    cmp r14, -1
    je fn_cmp
    mov eax, dword ptr [rbx+NURES_OFF_SHARD_SLOT]
    cmp rax, r14
    jne fn_next
fn_cmp:
    xor ecx, ecx
fn_ch:
    mov al, byte ptr [r12+rcx]
    cmp al, byte ptr [rbx+NURES_OFF_NAME+rcx]
    jne fn_next
    test al, al
    jz fn_hit
    inc ecx
    cmp ecx, NU_NAME_BYTES
    jb fn_ch
    jmp fn_next
fn_hit:
    cmp rbp, -1
    jne fn_amb
    mov rbp, r15
fn_next:
    add rbx, NU_RESOLVE_RESULT_SIZE
    inc r15
    jmp fn_loop
fn_end:
    cmp rbp, -1
    je fn_unm
    mov ecx, ebp
    mov rdx, r13
    call NuCombinerResolveTensorAt
    NU_LEAVE
fn_amb:
    mov eax, NU_STATUS_AMBIGUOUS
    NU_LEAVE
fn_unm:
    mov eax, NU_STATUS_UNMAPPED
    NU_LEAVE
fn_inv:
    mov eax, NU_STATUS_INVALID
    NU_LEAVE
FindName ENDP

NuCombinerResolveTensorByName PROC
    mov r8, -1
    jmp FindName
NuCombinerResolveTensorByName ENDP

NuCombinerResolveTensorInShard PROC
    mov eax, ecx
    mov rcx, rdx
    mov rdx, r8
    mov r8, rax
    jmp FindName
NuCombinerResolveTensorInShard ENDP

NuCombinerResolveLogical PROC FRAME
    NU_ENTER
    mov r12, rcx
    mov r13, rdx
    mov r14, r8
    mov r15, r9
    cmp qword ptr g_ready, 0
    je rl_inv
    test r13, r13
    jz rl_inv
    call FabricValidateRange
    test eax, eax
    jz rl_inv
    lea rsi, g_sbase
    lea rdi, g_ssize
    xor ebx, ebx
rl_loop:
    cmp rbx, qword ptr g_shards
    jae rl_unm
    mov rax, r12
    sub rax, qword ptr [rsi+rbx*8]
    jb rl_unm
    mov rcx, qword ptr [rdi+rbx*8]
    cmp rax, rcx
    jae rl_next
    sub rcx, rax
    cmp r13, rcx
    ja rl_unm
    test r14, r14
    jz rl_off
    mov dword ptr [r14], ebx
rl_off:
    test r15, r15
    jz rl_ok
    mov qword ptr [r15], rax
rl_ok:
    xor eax, eax
    NU_LEAVE
rl_next:
    inc rbx
    jmp rl_loop
rl_unm:
    mov eax, NU_STATUS_UNMAPPED
    NU_LEAVE
rl_inv:
    mov eax, NU_STATUS_INVALID
    NU_LEAVE
NuCombinerResolveLogical ENDP

END

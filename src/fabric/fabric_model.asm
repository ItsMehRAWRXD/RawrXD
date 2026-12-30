; fabric_model.asm - x64 MASM GGUF v2/v3 model loader over FabricSpace.
; Layouts match fabric_model.h. No CRT dependency.

option casemap:none
INCLUDE fabric_model.inc
includelib kernel32.lib

EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN MultiByteToWideChar:PROC
EXTERN FabricSpaceMapShard:PROC
EXTERN FabricSpaceShardInfo:PROC
EXTERN FabricSpaceRead:PROC

PUBLIC FabricModelOpen
PUBLIC FabricModelClose
PUBLIC FabricModelFindTensor
PUBLIC FabricModelFindMeta
PUBLIC FabricModelNum
PUBLIC FabricArenaAlloc
PUBLIC FabricArenaFree
PUBLIC FabricHashBytes
PUBLIC FabricBytesEqual

WIN_BYTES EQU 400000h
ARENA_BLOCK EQU 400000h

.const
kAlignKey   BYTE 'general.alignment', 0
kSplitNo    BYTE 'split.no', 0
kSplitCount BYTE 'split.count', 0
kSplitTens  BYTE 'split.tensors.count', 0
kOf         BYTE '-of-'
kGguf       BYTE '.gguf'
kOne        REAL8 1.0
kTwo63x2    REAL8 18446744073709551616.0

.code

; FabricArenaAlloc(arena, bytes) -> zeroed 16-byte aligned pointer or 0
FabricArenaAlloc PROC FRAME
    FN_ENTER
    mov rbx, rcx
    lea rsi, [rdx+15]
    and rsi, -16
    mov rax, qword ptr [rbx+A_CUR]
    lea rcx, [rax+rsi]
    cmp rcx, qword ptr [rbx+A_END]
    jbe fa_take
    lea rdi, [rsi+16]
    cmp rdi, ARENA_BLOCK
    jae fa_size
    mov edi, ARENA_BLOCK
fa_size:
    xor ecx, ecx
    mov rdx, rdi
    mov r8d, 3000h
    mov r9d, 4
    call VirtualAlloc
    test rax, rax
    jz fa_out
    mov rcx, qword ptr [rbx+A_HEAD]
    mov qword ptr [rax], rcx
    mov qword ptr [rbx+A_HEAD], rax
    lea rcx, [rax+rdi]
    mov qword ptr [rbx+A_END], rcx
    add rax, 16
    lea rcx, [rax+rsi]
fa_take:
    mov qword ptr [rbx+A_CUR], rcx
fa_out:
    FN_LEAVE
FabricArenaAlloc ENDP

FabricArenaFree PROC FRAME
    FN_ENTER
    mov rbx, qword ptr [rcx+A_HEAD]
ff_loop:
    test rbx, rbx
    jz ff_out
    mov rcx, rbx
    mov rbx, qword ptr [rbx]
    xor edx, edx
    mov r8d, 8000h
    call VirtualFree
    jmp ff_loop
ff_out:
    FN_LEAVE
FabricArenaFree ENDP

; FabricHashBytes(ptr, len, seed) -> FNV-1a 64
FabricHashBytes PROC
    mov rax, r8
    mov r9, 100000001B3h
fh_loop:
    test rdx, rdx
    jz fh_out
    movzx r10d, byte ptr [rcx]
    xor rax, r10
    imul rax, r9
    inc rcx
    dec rdx
    jmp fh_loop
fh_out:
    ret
FabricHashBytes ENDP

; FabricBytesEqual(a, b, len) -> EAX 1/0
FabricBytesEqual PROC
    xor eax, eax
fe_loop:
    test r8, r8
    jz fe_yes
    mov r9b, byte ptr [rcx]
    cmp r9b, byte ptr [rdx]
    jne fe_out
    inc rcx
    inc rdx
    dec r8
    jmp fe_loop
fe_yes:
    mov eax, 1
fe_out:
    ret
FabricBytesEqual ENDP

FNV_SEED EQU 0CBF29CE484222325h

; MAlloc(model, bytes)
MAlloc PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    lea rcx, [rbx+M_ARENA]
    call FabricArenaAlloc
    test rax, rax
    jnz ma_out
    mov qword ptr [rbx+M_ERR], E_OOM
ma_out:
    FN_LEAVE
MAlloc ENDP

; CRead(model, dst or 0, n)
CRead PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    mov rdi, rdx
    mov r12, r8
    cmp qword ptr [rbx+M_ERR], 0
    jne cr_fail
    mov rax, qword ptr [rbx+C_SIZE]
    sub rax, qword ptr [rbx+C_POS]
    cmp r12, rax
    ja cr_trunc
cr_loop:
    test r12, r12
    jz cr_out
    mov r13, qword ptr [rbx+C_POS]
    sub r13, qword ptr [rbx+C_WSTART]
    cmp r13, qword ptr [rbx+C_WLEN]
    jb cr_have
    mov r14, qword ptr [rbx+C_SIZE]
    sub r14, qword ptr [rbx+C_POS]
    cmp r14, WIN_BYTES
    jbe cr_fill
    mov r14d, WIN_BYTES
cr_fill:
    mov rcx, qword ptr [rbx+C_BASE]
    add rcx, qword ptr [rbx+C_POS]
    mov rdx, qword ptr [rbx+C_WIN]
    mov r8, r14
    call FabricSpaceRead
    test eax, eax
    jz cr_trunc
    mov rax, qword ptr [rbx+C_POS]
    mov qword ptr [rbx+C_WSTART], rax
    mov qword ptr [rbx+C_WLEN], r14
    xor r13d, r13d
cr_have:
    mov r14, qword ptr [rbx+C_WLEN]
    sub r14, r13
    cmp r14, r12
    jbe cr_copy
    mov r14, r12
cr_copy:
    test rdi, rdi
    jz cr_adv
    mov rsi, qword ptr [rbx+C_WIN]
    add rsi, r13
    mov rcx, r14
    rep movsb
cr_adv:
    add qword ptr [rbx+C_POS], r14
    sub r12, r14
    jmp cr_loop
cr_trunc:
    mov qword ptr [rbx+M_ERR], E_TRUNC
cr_fail:
    test rdi, rdi
    jz cr_out
    xor eax, eax
    mov rcx, r12
    rep stosb
cr_out:
    FN_LEAVE
CRead ENDP

; CGet(model, n) -> RAX
CGet PROC PRIVATE FRAME
    FN_ENTER
    mov qword ptr [rsp+40h], 0
    mov r8, rdx
    lea rdx, [rsp+40h]
    call CRead
    mov rax, qword ptr [rsp+40h]
    FN_LEAVE
CGet ENDP

; CStr(model, out{ptr,len}, keep)
CStr PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    mov edx, 8
    call CGet
    mov r12, rax
    mov qword ptr [rsi+8], r12
    mov qword ptr [rsi], 0
    cmp qword ptr [rbx+M_ERR], 0
    jne cs_out
    mov rax, qword ptr [rbx+C_SIZE]
    sub rax, qword ptr [rbx+C_POS]
    cmp r12, rax
    ja cs_trunc
    test rdi, rdi
    jz cs_skip
    mov rcx, rbx
    lea rdx, [r12+1]
    call MAlloc
    test rax, rax
    jz cs_out
    mov qword ptr [rsi], rax
    mov rdx, rax
    jmp cs_read
cs_skip:
    xor edx, edx
cs_read:
    mov rcx, rbx
    mov r8, r12
    call CRead
    jmp cs_out
cs_trunc:
    mov qword ptr [rbx+M_ERR], E_TRUNC
cs_out:
    FN_LEAVE
CStr ENDP

; CScalar(model, type) -> XMM0 double, EAX 1/0
CScalar PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    mov esi, edx
    cmp esi, 12
    ja sc_bad
    lea rax, sc_sizes
    movzx edx, byte ptr [rax+rsi]
    test edx, edx
    jz sc_bad
    call CGet
    cmp esi, 0
    je sc_int
    cmp esi, 1
    je sc_i8
    cmp esi, 2
    je sc_int
    cmp esi, 3
    je sc_i16
    cmp esi, 4
    je sc_int
    cmp esi, 5
    je sc_i32
    cmp esi, 6
    je sc_f32
    cmp esi, 7
    je sc_bool
    cmp esi, 10
    je sc_u64
    cmp esi, 11
    je sc_int
    movq xmm0, rax
    jmp sc_ok
sc_i8:
    movsx rax, al
    jmp sc_int
sc_i16:
    movsx rax, ax
    jmp sc_int
sc_i32:
    movsxd rax, eax
sc_int:
    cvtsi2sd xmm0, rax
    jmp sc_ok
sc_u64:
    test rax, rax
    jns sc_int
    mov rcx, rax
    shr rax, 1
    and ecx, 1
    or rax, rcx
    cvtsi2sd xmm0, rax
    addsd xmm0, xmm0
    jmp sc_ok
sc_f32:
    movd xmm0, eax
    cvtss2sd xmm0, xmm0
    jmp sc_ok
sc_bool:
    test eax, eax
    setnz al
    movzx eax, al
    jmp sc_int
sc_ok:
    mov eax, 1
    FN_LEAVE
sc_bad:
    xorps xmm0, xmm0
    xor eax, eax
    FN_LEAVE
CScalar ENDP

.const
sc_sizes BYTE 1,1,2,2,4,4,4,1,0,0,8,8,8
.code

; CValue(model, type, meta, keep) -> EAX 1/0
CValue PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    mov esi, edx
    mov rdi, r8
    mov r12, r9
    mov dword ptr [rdi+K_TYPE], esi
    cmp esi, 8
    je cv_str
    cmp esi, 9
    je cv_arr
    mov edx, esi
    call CScalar
    movsd qword ptr [rdi+K_NUM], xmm0
    FN_LEAVE
cv_str:
    lea rdx, [rdi+K_TEXT]
    mov r8, r12
    call CStr
    mov eax, 1
    FN_LEAVE
cv_arr:
    mov edx, 4
    call CGet
    mov dword ptr [rdi+K_ETYPE], eax
    mov esi, eax
    mov rcx, rbx
    mov edx, 8
    call CGet
    mov r13, rax
    mov qword ptr [rdi+K_COUNT], r13
    cmp r13, 4000000h
    ja cv_bad
    cmp esi, 8
    je cv_strs
    test r12, r12
    jz cv_nums
    mov rcx, rbx
    lea rdx, [r13*8+8]
    call MAlloc
    test rax, rax
    jz cv_bad
    mov qword ptr [rdi+K_ARRAY], rax
cv_nums:
    xor r14d, r14d
cv_n:
    cmp r14, r13
    jae cv_ok
    mov rcx, rbx
    mov edx, esi
    call CScalar
    test eax, eax
    jz cv_bad
    cmp qword ptr [rbx+M_ERR], 0
    jne cv_bad
    test r12, r12
    jz cv_nn
    mov rax, qword ptr [rdi+K_ARRAY]
    movsd qword ptr [rax+r14*8], xmm0
cv_nn:
    inc r14
    jmp cv_n
cv_strs:
    test r12, r12
    jz cv_s0
    mov rcx, rbx
    mov rdx, r13
    shl rdx, 4
    add rdx, 16
    call MAlloc
    test rax, rax
    jz cv_bad
    mov qword ptr [rdi+K_ARRAY], rax
cv_s0:
    xor r14d, r14d
cv_s:
    cmp r14, r13
    jae cv_ok
    lea rdx, [rsp+40h]
    test r12, r12
    jz cv_sd
    mov rdx, r14
    shl rdx, 4
    add rdx, qword ptr [rdi+K_ARRAY]
cv_sd:
    mov rcx, rbx
    mov r8, r12
    call CStr
    cmp qword ptr [rbx+M_ERR], 0
    jne cv_bad
    inc r14
    jmp cv_s
cv_ok:
    mov eax, 1
    FN_LEAVE
cv_bad:
    xor eax, eax
    FN_LEAVE
CValue ENDP

; KeyIs(ptr, len, cstr) -> EAX 1/0
KeyIs PROC PRIVATE
    xor r9d, r9d
ki_loop:
    mov al, byte ptr [r8+r9]
    test al, al
    jz ki_end
    cmp r9, rdx
    jae ki_no
    cmp al, byte ptr [rcx+r9]
    jne ki_no
    inc r9
    jmp ki_loop
ki_end:
    cmp r9, rdx
    jne ki_no
    mov eax, 1
    ret
ki_no:
    xor eax, eax
    ret
KeyIs ENDP

; RowBytes(type, n) -> RAX
RowBytes PROC PRIVATE
    mov r8d, 1
    mov r9d, 4
    cmp ecx, 0
    je rb_go
    mov r9d, 2
    cmp ecx, 1
    je rb_go
    cmp ecx, 30
    je rb_go
    mov r8d, 32
    mov r9d, 34
    cmp ecx, 8
    je rb_go
    mov r8d, 256
    mov r9d, 144
    cmp ecx, 12
    je rb_go
    mov r9d, 176
    cmp ecx, 13
    je rb_go
    mov r9d, 210
    cmp ecx, 14
    je rb_go
    jmp rb_no
rb_go:
    mov rax, rdx
    xor edx, edx
    div r8
    test rdx, rdx
    jnz rb_no
    mul r9
    jc rb_no
    ret
rb_no:
    xor eax, eax
    ret
RowBytes ENDP

; SortRanges(pairs, n): heapsort of (start, end) pairs.
SortRanges PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    mov r12, rdx
    cmp r12, 2
    jb sr_out
    mov r13, r12
    shr r13, 1
sr_build:
    test r13, r13
    jz sr_pop
    dec r13
    mov rcx, rbx
    mov rdx, r13
    mov r8, r12
    call Sift
    jmp sr_build
sr_pop:
    dec r12
    jz sr_out
    mov rax, r12
    shl rax, 4
    movdqu xmm0, xmmword ptr [rbx]
    movdqu xmm1, xmmword ptr [rbx+rax]
    movdqu xmmword ptr [rbx], xmm1
    movdqu xmmword ptr [rbx+rax], xmm0
    mov rcx, rbx
    xor edx, edx
    mov r8, r12
    call Sift
    jmp sr_pop
sr_out:
    FN_LEAVE
SortRanges ENDP

Sift PROC PRIVATE
    push rbx
sf_loop:
    lea r9, [rdx*2+1]
    cmp r9, r8
    jae sf_out
    lea r10, [r9+1]
    cmp r10, r8
    jae sf_cmp
    mov rax, r9
    shl rax, 4
    mov r11, qword ptr [rcx+rax]
    cmp r11, qword ptr [rcx+rax+16]
    jb sf_right
    ja sf_cmp
    mov r11, qword ptr [rcx+rax+8]
    cmp r11, qword ptr [rcx+rax+24]
    jae sf_cmp
sf_right:
    mov r9, r10
sf_cmp:
    mov rax, rdx
    shl rax, 4
    mov rbx, r9
    shl rbx, 4
    mov r11, qword ptr [rcx+rax]
    cmp r11, qword ptr [rcx+rbx]
    jb sf_swap
    ja sf_out
    mov r11, qword ptr [rcx+rax+8]
    cmp r11, qword ptr [rcx+rbx+8]
    jae sf_out
sf_swap:
    movdqu xmm0, xmmword ptr [rcx+rax]
    movdqu xmm1, xmmword ptr [rcx+rbx]
    movdqu xmmword ptr [rcx+rax], xmm1
    movdqu xmmword ptr [rcx+rbx], xmm0
    mov rdx, r9
    jmp sf_loop
sf_out:
    pop rbx
    ret
Sift ENDP

FAIL MACRO code
    mov qword ptr [rbx+M_ERR], code
    jmp rs_out
ENDM

CHECK MACRO
    cmp qword ptr [rbx+M_ERR], 0
    jne rs_out
ENDM

GET MACRO n
    mov rcx, rbx
    mov edx, n
    call CGet
ENDM

; ReadShard(model, index)
ReadShard PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    mov r15, rdx
    imul rsi, r15, SHARD_SIZE
    add rsi, qword ptr [rbx+M_SHARDS]
    mov rax, qword ptr [rsi+S_BASE]
    mov qword ptr [rbx+C_BASE], rax
    mov rax, qword ptr [rsi+S_SIZE]
    mov qword ptr [rbx+C_SIZE], rax
    xor eax, eax
    mov qword ptr [rbx+C_POS], rax
    mov qword ptr [rbx+C_WSTART], rax
    mov qword ptr [rbx+C_WLEN], rax
    mov qword ptr [rsi+S_ALIGN], 32

    GET 4
    cmp eax, 46554747h
    je rs_ver
    FAIL E_MAGIC
rs_ver:
    GET 4
    mov qword ptr [rsi+S_VERSION], rax
    cmp eax, 2
    jb rs_badver
    cmp eax, 3
    jbe rs_cnt
rs_badver:
    FAIL E_VERSION
rs_cnt:
    GET 8
    mov qword ptr [rsi+S_TCOUNT], rax
    GET 8
    mov qword ptr [rsi+S_KVCOUNT], rax
    cmp qword ptr [rsi+S_TCOUNT], 100000h
    ja rs_badcnt
    cmp rax, 100000h
    jbe rs_meta
rs_badcnt:
    FAIL E_COUNTS
rs_meta:
    xor ebp, ebp
    test r15, r15
    jnz rs_kv0
    mov ebp, 1
    mov rcx, rbx
    mov rdx, qword ptr [rsi+S_KVCOUNT]
    shl rdx, 6
    add rdx, META_SIZE
    call MAlloc
    CHECK
    mov qword ptr [rbx+M_META], rax
rs_kv0:
    xor r12d, r12d
rs_kv:
    cmp r12, qword ptr [rsi+S_KVCOUNT]
    jae rs_align
    test ebp, ebp
    jz rs_tmp
    mov rdi, r12
    shl rdi, 6
    add rdi, qword ptr [rbx+M_META]
    jmp rs_key
rs_tmp:
    lea rdi, [rsp+40h]
    xor eax, eax
    mov ecx, 8
    push rdi
    rep stosq
    pop rdi
rs_key:
    mov rcx, rbx
    mov rdx, rdi
    mov r8d, 1
    call CStr
    GET 4
    mov rcx, rbx
    mov edx, eax
    mov r8, rdi
    mov r9, rbp
    call CValue
    test eax, eax
    jz rs_badmeta
    cmp qword ptr [rbx+M_ERR], 0
    jne rs_badmeta
    mov rcx, qword ptr [rdi+K_KEY]
    mov rdx, qword ptr [rdi+K_KEYLEN]
    lea r8, kAlignKey
    call KeyIs
    test eax, eax
    jz rs_split
    cvttsd2si rax, qword ptr [rdi+K_NUM]
    mov qword ptr [rsi+S_ALIGN], rax
rs_split:
    mov rcx, qword ptr [rdi+K_KEY]
    mov rdx, qword ptr [rdi+K_KEYLEN]
    lea r8, kSplitNo
    call KeyIs
    test eax, eax
    jz rs_kvn
    cvtsi2sd xmm0, r15
    ucomisd xmm0, qword ptr [rdi+K_NUM]
    jne rs_badsplit
    jp rs_badsplit
rs_kvn:
    inc r12
    test ebp, ebp
    jz rs_kv
    mov qword ptr [rbx+M_NMETA], r12
    jmp rs_kv
rs_badsplit:
    FAIL E_SPLITNO
rs_badmeta:
    cmp qword ptr [rbx+M_ERR], E_OOM
    je rs_out
    FAIL E_META

rs_align:
    mov rax, qword ptr [rsi+S_ALIGN]
    test rax, rax
    jz rs_badal
    lea rcx, [rax-1]
    test rax, rcx
    jz rs_grow
rs_badal:
    FAIL E_ALIGN

rs_grow:
    mov r13, qword ptr [rbx+M_NTENSORS]
    mov rax, qword ptr [rsi+S_TCOUNT]
    add rax, r13
    cmp rax, qword ptr [rbx+M_TCAP]
    jbe rs_t0
    mov r14, qword ptr [rbx+M_TCAP]
    shl r14, 1
    cmp r14, rax
    jae rs_g1
    mov r14, rax
rs_g1:
    mov rcx, rbx
    imul rdx, r14, TENSOR_SIZE
    call MAlloc
    CHECK
    mov rdi, rax
    mov rdx, qword ptr [rbx+M_TENSORS]
    mov qword ptr [rbx+M_TENSORS], rax
    mov qword ptr [rbx+M_TCAP], r14
    push rsi
    mov rsi, rdx
    imul rcx, r13, TENSOR_SIZE
    rep movsb
    pop rsi
rs_t0:
    imul rdi, r13, TENSOR_SIZE
    add rdi, qword ptr [rbx+M_TENSORS]
    xor r12d, r12d
rs_t:
    cmp r12, qword ptr [rsi+S_TCOUNT]
    jae rs_tend
    mov eax, 1
    mov qword ptr [rdi+T_DIMS], rax
    mov qword ptr [rdi+T_DIMS+8], rax
    mov qword ptr [rdi+T_DIMS+16], rax
    mov qword ptr [rdi+T_DIMS+24], rax
    mov rcx, rbx
    mov rdx, rdi
    mov r8d, 1
    call CStr
    GET 4
    mov dword ptr [rdi+T_NDIMS], eax
    test eax, eax
    jz rs_rank
    cmp eax, 4
    ja rs_rank
    mov rcx, rbx
    lea rdx, [rdi+T_DIMS]
    lea r8, [rax*8]
    call CRead
    GET 4
    mov dword ptr [rdi+T_TYPE], eax
    GET 8
    mov qword ptr [rdi+T_OFF], rax
    mov qword ptr [rdi+T_SHARD], r15
    mov ecx, dword ptr [rdi+T_TYPE]
    mov rdx, qword ptr [rdi+T_DIMS]
    call RowBytes
    test rax, rax
    jz rs_type
    mul qword ptr [rdi+T_DIMS+8]
    jc rs_bounds
    mul qword ptr [rdi+T_DIMS+16]
    jc rs_bounds
    mul qword ptr [rdi+T_DIMS+24]
    jc rs_bounds
    mov qword ptr [rdi+T_BYTES], rax
    add rdi, TENSOR_SIZE
    inc r12
    jmp rs_t
rs_rank:
    FAIL E_RANK
rs_type:
    FAIL E_TYPE

rs_tend:
    CHECK
    mov rcx, qword ptr [rsi+S_ALIGN]
    dec rcx
    mov rax, qword ptr [rbx+C_POS]
    add rax, rcx
    not rcx
    and rax, rcx
    mov qword ptr [rsi+S_DATA], rax
    mov rcx, rbx
    mov rdx, qword ptr [rsi+S_TCOUNT]
    shl rdx, 4
    add rdx, 16
    call MAlloc
    CHECK
    mov r14, rax
    imul rdi, r13, TENSOR_SIZE
    add rdi, qword ptr [rbx+M_TENSORS]
    xor r12d, r12d
rs_f:
    cmp r12, qword ptr [rsi+S_TCOUNT]
    jae rs_sort
    mov rax, qword ptr [rdi+T_OFF]
    mov rcx, qword ptr [rsi+S_ALIGN]
    dec rcx
    test rax, rcx
    jnz rs_mis
    add rax, qword ptr [rsi+S_DATA]
    jc rs_bounds
    mov qword ptr [rdi+T_OFF], rax
    mov rcx, qword ptr [rsi+S_SIZE]
    cmp rax, rcx
    ja rs_bounds
    sub rcx, rax
    cmp qword ptr [rdi+T_BYTES], rcx
    ja rs_bounds
    mov rcx, qword ptr [rsi+S_BASE]
    add rcx, rax
    mov qword ptr [rdi+T_LOGICAL], rcx
    mov rcx, r12
    shl rcx, 4
    mov qword ptr [r14+rcx], rax
    add rax, qword ptr [rdi+T_BYTES]
    mov qword ptr [r14+rcx+8], rax
    add rdi, TENSOR_SIZE
    inc r12
    jmp rs_f
rs_mis:
    FAIL E_MISALIGN
rs_bounds:
    FAIL E_BOUNDS
rs_sort:
    mov rcx, r14
    mov rdx, r12
    call SortRanges
    mov ecx, 1
rs_o:
    cmp rcx, r12
    jae rs_done
    mov rax, rcx
    shl rax, 4
    mov rdx, qword ptr [r14+rax]
    cmp rdx, qword ptr [r14+rax-8]
    jb rs_ovl
    inc rcx
    jmp rs_o
rs_ovl:
    FAIL E_OVERLAP
rs_done:
    add qword ptr [rbx+M_NTENSORS], r12
rs_out:
    FN_LEAVE
ReadShard ENDP

; HashSlot(table, mask, base, stride, key, keylen) finds slot.
; Implemented per table below.

; BuildHash(model, base, count, stride, &table, &mask, dupIsError)
; Args passed via a small descriptor: rcx=model, rdx=base, r8=count, r9=stride
; [rsp+FN_ARG5]=&table (mask follows)
BuildHash PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    mov rsi, rdx
    mov r12, r8
    mov r13, r9
    mov r14, qword ptr [rsp+FN_ARG5]
    mov eax, 16
bh_size:
    lea rcx, [r12*2]
    cmp rax, rcx
    jae bh_alloc
    shl rax, 1
    jmp bh_size
bh_alloc:
    lea rcx, [rax-1]
    mov qword ptr [r14+8], rcx
    lea rdx, [rax*4]
    mov rcx, rbx
    call MAlloc
    test rax, rax
    jz bh_out
    mov qword ptr [r14], rax
    mov rdi, rax
    xor r15d, r15d
bh_loop:
    cmp r15, r12
    jae bh_out
    mov rbp, r15
    imul rbp, r13
    add rbp, rsi
    mov rcx, qword ptr [rbp]
    mov rdx, qword ptr [rbp+8]
    mov r8, FNV_SEED
    call FabricHashBytes
    and rax, qword ptr [r14+8]
    mov qword ptr [rsp+40h], rax
bh_probe:
    mov rax, qword ptr [rsp+40h]
    mov eax, dword ptr [rdi+rax*4]
    test eax, eax
    jz bh_put
    dec eax
    imul rax, r13
    add rax, rsi
    mov r8, qword ptr [rax+8]
    cmp r8, qword ptr [rbp+8]
    jne bh_next
    mov rcx, qword ptr [rax]
    mov rdx, qword ptr [rbp]
    call FabricBytesEqual
    test eax, eax
    jz bh_next
    cmp r13, TENSOR_SIZE
    jne bh_adv
    mov qword ptr [rbx+M_ERR], E_DUP
    jmp bh_out
bh_next:
    mov rax, qword ptr [rsp+40h]
    inc rax
    and rax, qword ptr [r14+8]
    mov qword ptr [rsp+40h], rax
    jmp bh_probe
bh_put:
    mov rax, qword ptr [rsp+40h]
    lea ecx, [r15+1]
    mov dword ptr [rdi+rax*4], ecx
bh_adv:
    inc r15
    jmp bh_loop
bh_out:
    FN_LEAVE
BuildHash ENDP

; Lookup(table, mask, base, stride, key, keylen) -> record or 0
Lookup PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    mov r12, r9
    mov r13, qword ptr [rsp+FN_ARG5]
    mov r14, qword ptr [rsp+FN_ARG5+8]
    xor eax, eax
    test rbx, rbx
    jz lk_out
    mov rcx, r13
    mov rdx, r14
    mov r8, FNV_SEED
    call FabricHashBytes
    and rax, rsi
    mov r15, rax
lk_loop:
    mov eax, dword ptr [rbx+r15*4]
    test eax, eax
    jz lk_out
    dec eax
    imul rax, r12
    lea rbp, [rdi+rax]
    cmp qword ptr [rbp+8], r14
    jne lk_next
    mov rcx, qword ptr [rbp]
    mov rdx, r13
    mov r8, r14
    call FabricBytesEqual
    test eax, eax
    jz lk_next
    mov rax, rbp
    jmp lk_out
lk_next:
    inc r15
    and r15, rsi
    jmp lk_loop
lk_out:
    FN_LEAVE
Lookup ENDP

; FabricModelFindTensor(model, name, len) -> FabricTensor* or 0
FabricModelFindTensor PROC FRAME
    FN_ENTER
    mov qword ptr [rsp+20h], rdx
    mov qword ptr [rsp+28h], r8
    mov r8, qword ptr [rcx+M_TENSORS]
    mov rdx, qword ptr [rcx+M_TMASK]
    mov rcx, qword ptr [rcx+M_THASH]
    mov r9d, TENSOR_SIZE
    call Lookup
    FN_LEAVE
FabricModelFindTensor ENDP

FabricModelFindMeta PROC FRAME
    FN_ENTER
    mov qword ptr [rsp+20h], rdx
    mov qword ptr [rsp+28h], r8
    mov r8, qword ptr [rcx+M_META]
    mov rdx, qword ptr [rcx+M_MMASK]
    mov rcx, qword ptr [rcx+M_MHASH]
    mov r9d, META_SIZE
    call Lookup
    FN_LEAVE
FabricModelFindMeta ENDP

; FabricModelNum(model, cstr key, double fallback in XMM2) -> XMM0
FabricModelNum PROC FRAME
    FN_ENTER
    movsd qword ptr [rsp+40h], xmm2
    xor r8d, r8d
fn_len:
    cmp byte ptr [rdx+r8], 0
    je fn_find
    inc r8
    jmp fn_len
fn_find:
    call FabricModelFindMeta
    movsd xmm0, qword ptr [rsp+40h]
    test rax, rax
    jz fn_out
    movsd xmm0, qword ptr [rax+K_NUM]
fn_out:
    FN_LEAVE
FabricModelNum ENDP

; Put5(dst, value)
Put5 PROC PRIVATE
    mov eax, edx
    mov r8d, 10
    mov r9d, 4
p5:
    xor edx, edx
    div r8d
    add dl, '0'
    mov byte ptr [rcx+r9], dl
    dec r9
    jns p5
    ret
Put5 ENDP

; FabricModelOpen(path, mapper, ctx, uint32_t* error) -> FabricModel* or 0
; mapper(ctx, path, len) -> fabric shard id or -1
FabricModelOpen PROC FRAME
    FN_ENTER
    mov r12, rcx
    mov r13, rdx
    mov r14, r8
    mov r15, r9
    xor eax, eax
    mov qword ptr [rsp+40h], rax
    mov qword ptr [rsp+48h], rax
    mov qword ptr [rsp+50h], rax
    lea rcx, [rsp+40h]
    mov edx, M_SIZE
    call FabricArenaAlloc
    test rax, rax
    jz mo_nomem
    mov rbx, rax
    mov rax, qword ptr [rsp+40h]
    mov qword ptr [rbx+M_ARENA+A_HEAD], rax
    mov rax, qword ptr [rsp+48h]
    mov qword ptr [rbx+M_ARENA+A_CUR], rax
    mov rax, qword ptr [rsp+50h]
    mov qword ptr [rbx+M_ARENA+A_END], rax

    mov rcx, rbx
    mov edx, WIN_BYTES
    call MAlloc
    test rax, rax
    jz mo_fail
    mov qword ptr [rbx+C_WIN], rax

    xor ebp, ebp
mo_len:
    cmp byte ptr [r12+rbp], 0
    je mo_split
    inc rbp
    jmp mo_len
mo_split:
    mov qword ptr [rsp+58h], 0      ; split count, 0 = single
    mov esi, 1
    ; last occurrence of "-of-"
    mov rcx, rbp
    sub rcx, 4
    jb mo_count
mo_find:
    mov eax, dword ptr [r12+rcx]
    cmp eax, dword ptr kOf
    je mo_found
    dec rcx
    jns mo_find
    jmp mo_count
mo_found:
    cmp rcx, 6
    jb mo_count
    lea rax, [rcx+14]
    cmp rax, rbp
    jne mo_count
    cmp byte ptr [r12+rcx-6], '-'
    jne mo_count
    xor esi, esi
    xor edx, edx
    lea rcx, [r12+rcx+4]
mo_dig:
    movzx eax, byte ptr [rcx+rdx]
    sub eax, '0'
    cmp eax, 9
    ja mo_digd
    imul esi, esi, 10
    add esi, eax
    inc edx
    cmp edx, 5
    jb mo_dig
mo_digd:
    mov qword ptr [rsp+58h], rsi
    mov qword ptr [rsp+60h], 1
    jmp mo_alloc
mo_count:
    mov qword ptr [rsp+60h], 0
mo_alloc:
    mov rcx, rbx
    imul rdx, rsi, SHARD_SIZE
    add rdx, SHARD_SIZE
    call MAlloc
    test rax, rax
    jz mo_fail
    mov qword ptr [rbx+M_SHARDS], rax
    mov qword ptr [rsp+68h], rsi
    xor esi, esi
mo_shard:
    cmp rsi, qword ptr [rsp+68h]
    jae mo_hash
    imul rdi, rsi, SHARD_SIZE
    add rdi, qword ptr [rbx+M_SHARDS]
    mov rcx, rbx
    lea rdx, [rbp+1]
    call MAlloc
    test rax, rax
    jz mo_fail
    mov qword ptr [rdi+S_PATH], rax
    mov qword ptr [rdi+S_PATHLEN], rbp
    push rsi
    push rdi
    mov rdi, rax
    mov rsi, r12
    mov rcx, rbp
    rep movsb
    pop rdi
    pop rsi
    cmp qword ptr [rsp+60h], 0
    je mo_map
    mov rcx, qword ptr [rdi+S_PATH]
    lea rcx, [rcx+rbp-19]
    lea edx, [rsi+1]
    call Put5
    mov rcx, qword ptr [rdi+S_PATH]
    lea rcx, [rcx+rbp-10]
    mov edx, dword ptr [rsp+58h]
    call Put5
    mov rcx, qword ptr [rdi+S_PATH]
    lea rcx, [rcx+rbp-5]
    mov eax, dword ptr kGguf
    mov dword ptr [rcx], eax
    mov byte ptr [rcx+4], 'f'
mo_map:
    test r13, r13
    jz mo_self
    mov rcx, r14
    mov rdx, qword ptr [rdi+S_PATH]
    mov r8, rbp
    call r13
    jmp mo_id
mo_self:
    mov rcx, rbx
    lea rdx, [rbp*2+2]
    call MAlloc
    test rax, rax
    jz mo_fail
    mov qword ptr [rsp+70h], rax
    xor ecx, ecx
    xor edx, edx
    mov r8, qword ptr [rdi+S_PATH]
    mov r9d, -1
    mov qword ptr [rsp+20h], rax
    lea rax, [rbp+1]
    mov qword ptr [rsp+28h], rax
    call MultiByteToWideChar
    test eax, eax
    jz mo_badmap
    mov rcx, qword ptr [rsp+70h]
    call FabricSpaceMapShard
mo_id:
    test rax, rax
    js mo_badmap
    mov qword ptr [rdi+S_ID], rax
    mov rcx, rax
    lea rdx, [rdi+S_BASE]
    lea r8, [rdi+S_SIZE]
    call FabricSpaceShardInfo
    test eax, eax
    jz mo_badinfo
    inc rsi
    mov qword ptr [rbx+M_NSHARDS], rsi
    mov rcx, rbx
    lea rdx, [rsi-1]
    call ReadShard
    cmp qword ptr [rbx+M_ERR], 0
    jne mo_fail
    jmp mo_shard
mo_badmap:
    mov qword ptr [rbx+M_ERR], E_MAP
    jmp mo_fail
mo_badinfo:
    mov qword ptr [rbx+M_ERR], E_INFO
    jmp mo_fail

mo_hash:
    lea rax, [rbx+M_THASH]
    mov qword ptr [rsp+20h], rax
    mov rcx, rbx
    mov rdx, qword ptr [rbx+M_TENSORS]
    mov r8, qword ptr [rbx+M_NTENSORS]
    mov r9d, TENSOR_SIZE
    call BuildHash
    cmp qword ptr [rbx+M_ERR], 0
    jne mo_fail
    lea rax, [rbx+M_MHASH]
    mov qword ptr [rsp+20h], rax
    mov rcx, rbx
    mov rdx, qword ptr [rbx+M_META]
    mov r8, qword ptr [rbx+M_NMETA]
    mov r9d, META_SIZE
    call BuildHash
    cmp qword ptr [rbx+M_ERR], 0
    jne mo_fail

    mov rcx, rbx
    lea rdx, kSplitCount
    movsd xmm2, qword ptr kOne
    call FabricModelNum
    cvtsi2sd xmm1, qword ptr [rbx+M_NSHARDS]
    ucomisd xmm0, xmm1
    jne mo_badsplit
    jp mo_badsplit
    mov rcx, rbx
    lea rdx, kSplitTens
    cvtsi2sd xmm2, qword ptr [rbx+M_NTENSORS]
    call FabricModelNum
    cvtsi2sd xmm1, qword ptr [rbx+M_NTENSORS]
    ucomisd xmm0, xmm1
    jne mo_badsplit
    jp mo_badsplit
    test r15, r15
    jz mo_ok
    mov dword ptr [r15], 0
mo_ok:
    mov rax, rbx
    FN_LEAVE
mo_badsplit:
    mov qword ptr [rbx+M_ERR], E_SPLIT
mo_fail:
    test r15, r15
    jz mo_free
    mov eax, dword ptr [rbx+M_ERR]
    mov dword ptr [r15], eax
mo_free:
    mov rcx, rbx
    call FabricModelClose
    xor eax, eax
    FN_LEAVE
mo_nomem:
    test r15, r15
    jz mo_z
    mov dword ptr [r15], E_OOM
mo_z:
    xor eax, eax
    FN_LEAVE
FabricModelOpen ENDP

FabricModelClose PROC FRAME
    FN_ENTER
    test rcx, rcx
    jz mc_out
    lea rcx, [rcx+M_ARENA]
    call FabricArenaFree
mc_out:
    FN_LEAVE
FabricModelClose ENDP

END

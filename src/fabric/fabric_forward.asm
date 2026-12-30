; fabric_forward.asm - x64 MASM layer loop, lease ownership and worker pool
; for the DeepSeek/Kimi runtime. No CRT dependency.

option casemap:none
INCLUDE fabric_model.inc
INCLUDE fabric_runtime.inc
includelib kernel32.lib

EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN QueryPerformanceCounter:PROC
EXTERN QueryPerformanceFrequency:PROC
EXTERN FabricPoolCreate:PROC
EXTERN FabricPoolDestroy:PROC
EXTERN FabricPoolRun:PROC
EXTERN FabricPoolCancel:PROC
EXTERN FabricPoolClearCancel:PROC
EXTERN FabricPoolGetStats:PROC
EXTERN FabricSpaceAcquire:PROC
EXTERN FabricSpaceRelease:PROC
EXTERN FabricQuantDequant:PROC
EXTERN FabricQuantDot:PROC
EXTERN FabricRmsNorm:PROC
EXTERN FabricRope:PROC
EXTERN FabricSwiglu:PROC
EXTERN FabricSigmoid:PROC
EXTERN FabricAdd:PROC
EXTERN FabricAxpy:PROC
EXTERN FabricZero:PROC
EXTERN FabricAllFinite:PROC
EXTERN FabricAttentionHead:PROC
EXTERN FabricRoute:PROC

PUBLIC FabricExecInit
PUBLIC FabricExecFree
PUBLIC FabricRuntimeForward
PUBLIC FabricRuntimeReset
PUBLIC FabricRuntimeSetThreads
PUBLIC FabricRuntimeSetHooks
PUBLIC FabricRuntimeGetState
PUBLIC FabricRuntimeCancel

FW_ENTER MACRO
    push rbx
    .pushreg rbx
    push rbp
    .pushreg rbp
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
    sub rsp, 188h
    .allocstack 188h
    .endprolog
ENDM

FW_LEAVE MACRO
    add rsp, 188h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    ret
ENDM

FW_ARG5 EQU 1F0h

C MACRO reg, field
    mov reg, dword ptr [rbx+field]
ENDM

.code

Alloc PROC PRIVATE FRAME
    FW_ENTER
    mov rdx, rcx
    add rdx, 64
    xor ecx, ecx
    mov r8d, 3000h
    mov r9d, 4
    call VirtualAlloc
    FW_LEAVE
Alloc ENDP

Free PROC PRIVATE FRAME
    FW_ENTER
    test rcx, rcx
    jz fr_o
    xor edx, edx
    mov r8d, 8000h
    call VirtualFree
fr_o:
    FW_LEAVE
Free ENDP

; RowBytes(type, n)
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
rb_go:
    mov rax, rdx
    xor edx, edx
    div r8
    imul rax, r9
    ret
RowBytes ENDP

; ---------------------------------------------------------------------------
; Lease ownership

Now PROC PRIVATE FRAME
    FW_ENTER
    lea rcx, [rsp+40h]
    call QueryPerformanceCounter
    mov rax, qword ptr [rsp+40h]
    FW_LEAVE
Now ENDP

; AddSec(rt, field, ticks)
AddSec PROC PRIVATE
    cvtsi2sd xmm0, r8
    cvtsi2sd xmm1, qword ptr [rcx+X_QPF]
    divsd xmm0, xmm1
    addsd xmm0, qword ptr [rcx+rdx]
    movsd qword ptr [rcx+rdx], xmm0
    ret
AddSec ENDP

; LeaseGet(rt, slot, logical, bytes) -> ptr or 0
LeaseGet PROC PRIVATE FRAME
    FW_ENTER
    mov rbx, rcx
    mov rsi, rdx
    mov r12, r8
    mov r13, r9
    cmp qword ptr [rsi+LS_PTR], 0
    jne lg_no
    test r13, r13
    jz lg_no
    mov rax, r12
    and eax, GRAN-1
    add rax, r13
    jc lg_no
    cmp rax, qword ptr [rbx+R_WINDOW]
    ja lg_no
    call Now
    mov r14, rax
    mov rcx, r12
    mov rdx, r13
    mov r8, rsi
    call FabricSpaceAcquire
    mov rdi, rax
    call Now
    mov r15, rax
    mov rcx, rbx
    mov edx, X_LSEC
    mov r8, r15
    sub r8, r14
    call AddSec
    test rdi, rdi
    jz lg_no
    mov qword ptr [rsi+LS_PTR], rdi
    inc dword ptr [rbx+X_ACTIVE]
    inc qword ptr [rbx+X_LEASES]
    add qword ptr [rbx+X_WBYTES], r13
    cmp r13, qword ptr [rbx+X_PEAKPIN]
    jbe lg_f
    mov qword ptr [rbx+X_PEAKPIN], r13
lg_f:
    xor ecx, ecx
    xor edx, edx
lg_l:
    cmp rcx, r13
    jae lg_e
    xor dl, byte ptr [rdi+rcx]
    add rcx, 4096
    jmp lg_l
lg_e:
    xor dl, byte ptr [rdi+r13-1]
    mov byte ptr [rsp+40h], dl
    call Now
    mov rcx, rbx
    mov edx, X_FSEC
    mov r8, rax
    sub r8, r15
    call AddSec
    mov rax, rdi
    FW_LEAVE
lg_no:
    xor eax, eax
    FW_LEAVE
LeaseGet ENDP

; LeasePut(rt, slot)
LeasePut PROC PRIVATE FRAME
    FW_ENTER
    mov rbx, rcx
    mov rsi, rdx
    cmp qword ptr [rsi+LS_PTR], 0
    je lp_o
    mov rcx, qword ptr [rsi+LS_ID]
    mov rdx, qword ptr [rsi+LS_GEN]
    call FabricSpaceRelease
    mov qword ptr [rsi+LS_PTR], 0
    dec dword ptr [rbx+X_ACTIVE]
    inc qword ptr [rbx+X_RELEASES]
lp_o:
    FW_LEAVE
LeasePut ENDP

; LeaseFail(rt, tensor)
LeaseFail PROC PRIVATE
    mov dword ptr [rcx+X_ERR], RT_LEASE
    mov qword ptr [rcx+X_ERRT], rdx
    xor eax, eax
    ret
LeaseFail ENDP

; ---------------------------------------------------------------------------
; Worker pool (fabric_pool.asm). Job functions are fn(rt, begin, end, worker).

; PoolSync(rt) folds pool counters into the runtime state.
PoolSync PROC PRIVATE FRAME
    FW_ENTER
    mov rbx, rcx
    mov rcx, qword ptr [rbx+P_POOL]
    test rcx, rcx
    jz py_o
    lea rdx, [rsp+40h]
    call FabricPoolGetStats
    mov rax, qword ptr [rbx+P_PRUNS0]
    add rax, qword ptr [rsp+40h+16]
    mov qword ptr [rbx+X_PRUNS], rax
    mov rax, qword ptr [rbx+P_WCHUNKS0]
    add rax, qword ptr [rsp+40h+32]
    mov qword ptr [rbx+X_WCHUNKS], rax
py_o:
    FW_LEAVE
PoolSync ENDP

PoolStop PROC PRIVATE FRAME
    FW_ENTER
    mov rbx, rcx
    call PoolSync
    mov rax, qword ptr [rbx+X_PRUNS]
    mov qword ptr [rbx+P_PRUNS0], rax
    mov rax, qword ptr [rbx+X_WCHUNKS]
    mov qword ptr [rbx+P_WCHUNKS0], rax
    mov rcx, qword ptr [rbx+P_POOL]
    call FabricPoolDestroy
    mov qword ptr [rbx+P_POOL], 0
    mov rcx, qword ptr [rbx+P_SCRATCH]
    call Free
    mov qword ptr [rbx+P_SCRATCH], 0
    FW_LEAVE
PoolStop ENDP

; PoolStart(rt, threads) -> EAX status
PoolStart PROC PRIVATE FRAME
    FW_ENTER
    mov rbx, rcx
    mov ecx, edx
    lea rdx, [rsp+40h]
    call FabricPoolCreate
    test rax, rax
    jz pst_fail
    mov qword ptr [rbx+P_POOL], rax
    mov rcx, rax
    lea rdx, [rsp+40h]
    call FabricPoolGetStats
    mov esi, dword ptr [rsp+40h]
    mov dword ptr [rbx+R_THREADS], esi
    ; Per-worker scratch: largest matmul input or attention scratch.
    C eax, R_NEMBD
    C ecx, R_NFF
    cmp ecx, eax
    cmova eax, ecx
    C ecx, R_NFFEXP
    cmp ecx, eax
    cmova eax, ecx
    imul ecx, dword ptr [rbx+R_NSHARED]
    cmp ecx, eax
    cmova eax, ecx
    C ecx, R_NHEAD
    imul ecx, dword ptr [rbx+R_VDIM]
    cmp ecx, eax
    cmova eax, ecx
    C ecx, R_QLORA
    cmp ecx, eax
    cmova eax, ecx
    C ecx, R_KVLORA
    add ecx, ecx
    add ecx, dword ptr [rbx+R_MAXCTX]
    cmp ecx, eax
    cmova eax, ecx
    lea rax, [rax*4+63]
    and rax, -64
    mov qword ptr [rbx+P_STRIDE], rax
    mov rcx, rax
    imul rcx, rsi
    call Alloc
    test rax, rax
    jz pst_oom
    mov qword ptr [rbx+P_SCRATCH], rax
    xor eax, eax
    FW_LEAVE
pst_fail:
    mov eax, RT_THREADS
    mov ecx, RT_OOM
    cmp dword ptr [rsp+40h], POOL_OOM
    cmove eax, ecx
    FW_LEAVE
pst_oom:
    mov rcx, rbx
    call PoolStop
    mov eax, RT_OOM
    FW_LEAVE
PoolStart ENDP

; Parallel(rt, count, fn) -> EAX 1/0, recording the failure in X_ERR.
Parallel PROC PRIVATE FRAME
    FW_ENTER
    mov rbx, rcx
    cmp dword ptr [rbx+X_CANCEL], 0
    je pa_run
    mov eax, POOL_CANCEL
    jmp pa_err
pa_run:
    mov rcx, qword ptr [rbx+P_POOL]
    mov r9, rbx
    call FabricPoolRun
pa_err:
    test eax, eax
    jz pa_ok
    mov ecx, RT_WORKER
    mov edx, RT_CANCEL
    cmp eax, POOL_CANCEL
    cmove ecx, edx
    mov dword ptr [rbx+X_ERR], ecx
    xor eax, eax
    FW_LEAVE
pa_ok:
    mov eax, 1
    FW_LEAVE
Parallel ENDP

; Scratch(rt, worker) -> RAX
Scratch PROC PRIVATE
    mov rax, rdx
    imul rax, qword ptr [rcx+P_STRIDE]
    add rax, qword ptr [rcx+P_SCRATCH]
    ret
Scratch ENDP

; ---------------------------------------------------------------------------
; Lifecycle

FabricExecInit PROC FRAME
    FW_ENTER
    mov rbx, rcx
    lea rcx, [rbx+X_QPF]
    call QueryPerformanceFrequency
    C eax, R_KVLORA
    add eax, dword ptr [rbx+R_ROT]
    mov qword ptr [rbx+X_LAT], rax
    xor eax, eax
    FW_LEAVE
FabricExecInit ENDP

FabricExecFree PROC FRAME
    FW_ENTER
    mov rbx, rcx
    call PoolStop
    mov rcx, qword ptr [rbx+X_KV]
    call Free
    mov qword ptr [rbx+X_KV], 0
    FW_LEAVE
FabricExecFree ENDP

FabricRuntimeSetThreads PROC FRAME
    FW_ENTER
    mov rbx, rcx
    mov esi, edx
    call PoolStop
    mov rcx, rbx
    mov edx, esi
    call PoolStart
    FW_LEAVE
FabricRuntimeSetThreads ENDP

FabricRuntimeReset PROC
    mov dword ptr [rcx+X_POS], 0
    mov dword ptr [rcx+X_ERR], 0
    mov qword ptr [rcx+X_KVBYTES], 0
    mov dword ptr [rcx+X_CANCEL], 0
    mov rcx, qword ptr [rcx+P_POOL]
    test rcx, rcx
    jz rs_o
    jmp FabricPoolClearCancel
rs_o:
    ret
FabricRuntimeReset ENDP

FabricRuntimeCancel PROC
    mov eax, 1
    xchg dword ptr [rcx+X_CANCEL], eax
    mov rcx, qword ptr [rcx+P_POOL]
    test rcx, rcx
    jz rc_o
    jmp FabricPoolCancel
rc_o:
    ret
FabricRuntimeCancel ENDP

FabricRuntimeSetHooks PROC
    mov qword ptr [rcx+X_CTX], rdx
    mov qword ptr [rcx+X_ONLAYER], r8
    mov qword ptr [rcx+X_TRACE], r9
    ret
FabricRuntimeSetHooks ENDP

FabricRuntimeGetState PROC
    lea rax, [rcx+X_POS]
    ret
FabricRuntimeGetState ENDP

; Trace(rt, kind, data, bytes)
Trace PROC PRIVATE FRAME
    FW_ENTER
    mov rax, qword ptr [rcx+X_TRACE]
    test rax, rax
    jz tr_o
    mov qword ptr [rsp+20h], r9
    mov r9, r8
    mov r8d, dword ptr [rcx+F_IL]
    mov rcx, qword ptr [rcx+X_CTX]
    call rax
tr_o:
    FW_LEAVE
Trace ENDP

; ---------------------------------------------------------------------------
; Matrix products

MatJob PROC PRIVATE FRAME
    FW_ENTER
    mov rbx, rcx
    mov r12, rdx
    mov r13, r8
    mov rcx, rbx
    mov rdx, r9
    call Scratch
    mov r14, rax
mj_l:
    cmp r12, r13
    jae mj_o
    mov rsi, r12
    imul rsi, qword ptr [rbx+J_RB]
    add rsi, qword ptr [rbx+J_BASE]
    mov rdi, qword ptr [rbx+J_R0]
    add rdi, r12
    mov rbp, qword ptr [rbx+J_N]
    cmp rbp, 1
    jne mj_many
    mov ecx, dword ptr [rbx+J_TYPE]
    mov rdx, rsi
    mov r8, qword ptr [rbx+J_XS]
    mov r8, qword ptr [r8]
    mov r9, qword ptr [rbx+J_COLS]
    call FabricQuantDot
    mov rax, qword ptr [rbx+J_YS]
    mov rax, qword ptr [rax]
    movss dword ptr [rax+rdi*4], xmm0
    jmp mj_n
mj_many:
    mov ecx, dword ptr [rbx+J_TYPE]
    mov rdx, rsi
    mov r8, r14
    mov r9, qword ptr [rbx+J_COLS]
    call FabricQuantDequant
    xor r15d, r15d
mj_k:
    cmp r15, rbp
    jae mj_n
    xor ecx, ecx
    mov rdx, r14
    mov r8, qword ptr [rbx+J_XS]
    mov r8, qword ptr [r8+r15*8]
    mov r9, qword ptr [rbx+J_COLS]
    call FabricQuantDot
    mov rax, qword ptr [rbx+J_YS]
    mov rax, qword ptr [rax+r15*8]
    movss dword ptr [rax+rdi*4], xmm0
    inc r15
    jmp mj_k
mj_n:
    inc r12
    jmp mj_l
mj_o:
    xor eax, eax
    FW_LEAVE
MatJob ENDP

; Gather(rt, tensor, row0, rows) using J_XS, J_YS, J_N -> EAX 1/0
Gather PROC PRIVATE FRAME
    FW_ENTER
    mov rbx, rcx
    mov rsi, rdx
    mov r12, r8
    mov r13, r9
    mov eax, dword ptr [rsi+T_TYPE]
    mov qword ptr [rbx+J_TYPE], rax
    mov rdx, qword ptr [rsi+T_DIMS]
    mov qword ptr [rbx+J_COLS], rdx
    mov ecx, eax
    call RowBytes
    mov qword ptr [rbx+J_RB], rax
    mov rcx, rax
    mov rax, qword ptr [rbx+R_CHUNK]
    xor edx, edx
    div rcx
    test rax, rax
    jnz ga_p
    mov eax, 1
ga_p:
    mov r14, rax
    xor ebp, ebp
ga_l:
    cmp rbp, r13
    jae ga_ok
    mov r15, r13
    sub r15, rbp
    cmp r15, r14
    cmova r15, r14
    lea r8, [r12+rbp]
    imul r8, qword ptr [rbx+J_RB]
    add r8, qword ptr [rsi+T_LOGICAL]
    mov r9, r15
    imul r9, qword ptr [rbx+J_RB]
    mov rcx, rbx
    lea rdx, [rbx+F_L0]
    call LeaseGet
    test rax, rax
    jz ga_fail
    mov qword ptr [rbx+J_BASE], rax
    mov qword ptr [rbx+J_R0], rbp
    mov rcx, rbx
    mov rdx, r15
    lea r8, MatJob
    call Parallel
    mov edi, eax
    mov rcx, rbx
    lea rdx, [rbx+F_L0]
    call LeasePut
    mov eax, edi
    test eax, eax
    jz ga_o
    add rbp, r15
    jmp ga_l
ga_ok:
    mov eax, 1
ga_o:
    FW_LEAVE
ga_fail:
    mov rcx, rbx
    mov rdx, rsi
    call LeaseFail
    FW_LEAVE
Gather ENDP

; Matmul(rt, tensor, row0, rows, x, nTok, y)
Matmul PROC PRIVATE FRAME
    FW_ENTER
    mov rbx, rcx
    mov rsi, rdx
    mov r12, r8
    mov r13, r9
    mov r8, qword ptr [rsp+FW_ARG5]
    mov r14, qword ptr [rsp+FW_ARG5+8]
    mov r9, qword ptr [rsp+FW_ARG5+16]
    mov rdi, qword ptr [rbx+F_XS]
    mov rbp, qword ptr [rbx+F_YS]
    mov r10, qword ptr [rsi+T_DIMS]
    shl r10, 2
    lea r11, [r13*4]
    xor ecx, ecx
mm_l:
    cmp rcx, r14
    jae mm_g
    mov qword ptr [rdi+rcx*8], r8
    mov qword ptr [rbp+rcx*8], r9
    add r8, r10
    add r9, r11
    inc rcx
    jmp mm_l
mm_g:
    mov qword ptr [rbx+J_XS], rdi
    mov qword ptr [rbx+J_YS], rbp
    mov qword ptr [rbx+J_N], r14
    mov rcx, rbx
    mov rdx, rsi
    mov r8, r12
    mov r9, r13
    call Gather
    FW_LEAVE
Matmul ENDP

; MM tensor_slot, rows_reg_value in r9, x field, y field, nTok in r15
MM MACRO slot, xf, yf
    mov rax, qword ptr [rbx+xf]
    mov qword ptr [rsp+20h], rax
    mov qword ptr [rsp+28h], r15
    mov rax, qword ptr [rbx+yf]
    mov qword ptr [rsp+30h], rax
    mov rcx, rbx
    mov rdx, qword ptr [rsi+slot]
    xor r8d, r8d
    call Matmul
ENDM

; VecF32(rt, tensor) -> EAX 1/0, result in F_VEC
VecF32 PROC PRIVATE FRAME
    FW_ENTER
    mov rbx, rcx
    mov rsi, rdx
    lea rdx, [rbx+F_L0]
    mov r8, qword ptr [rsi+T_LOGICAL]
    mov r9, qword ptr [rsi+T_BYTES]
    call LeaseGet
    test rax, rax
    jz vf_fail
    mov r9, qword ptr [rsi+T_DIMS]
    imul r9, qword ptr [rsi+T_DIMS+8]
    imul r9, qword ptr [rsi+T_DIMS+16]
    imul r9, qword ptr [rsi+T_DIMS+24]
    mov ecx, dword ptr [rsi+T_TYPE]
    mov rdx, rax
    mov r8, qword ptr [rbx+F_VEC]
    call FabricQuantDequant
    mov rcx, rbx
    lea rdx, [rbx+F_L0]
    call LeasePut
    mov eax, 1
    FW_LEAVE
vf_fail:
    mov rcx, rbx
    mov rdx, rsi
    call LeaseFail
    FW_LEAVE
VecF32 ENDP

; Norm(rt, tensor, x, y, n, nTok)
Norm PROC PRIVATE FRAME
    FW_ENTER
    mov rbx, rcx
    mov rsi, r8
    mov rdi, r9
    mov r12, qword ptr [rsp+FW_ARG5]
    mov r13, qword ptr [rsp+FW_ARG5+8]
    call VecF32
    test eax, eax
    jz nm_o
    xor ebp, ebp
nm_l:
    cmp rbp, r13
    jae nm_ok
    mov eax, dword ptr [rbx+R_EPS]
    mov qword ptr [rsp+20h], rax
    mov rcx, rsi
    mov rdx, qword ptr [rbx+F_VEC]
    mov r8, rdi
    mov r9, r12
    call FabricRmsNorm
    lea rsi, [rsi+r12*4]
    lea rdi, [rdi+r12*4]
    inc rbp
    jmp nm_l
nm_ok:
    mov eax, 1
nm_o:
    FW_LEAVE
Norm ENDP

; NORM slot, xf, yf, n field ; nTok in r15
NORM MACRO slot, xf, yf, nf
    C eax, nf
    mov qword ptr [rsp+20h], rax
    mov qword ptr [rsp+28h], r15
    mov rcx, rbx
    mov rdx, qword ptr [rsi+slot]
    mov r8, qword ptr [rbx+xf]
    mov r9, qword ptr [rbx+yf]
    call Norm
ENDM

; Rope(rt, v, pos)
Rope PROC PRIVATE FRAME
    FW_ENTER
    mov eax, dword ptr [rcx+R_RMUL]
    mov qword ptr [rsp+20h], rax
    mov r9d, r8d
    mov r8d, dword ptr [rcx+R_ROT]
    shr r8d, 1
    mov rax, rdx
    mov rdx, qword ptr [rcx+R_FREQ]
    mov rcx, rax
    call FabricRope
    FW_LEAVE
Rope ENDP

; Copy(dst, src, floats)
Copy PROC PRIVATE
    push rsi
    push rdi
    mov rdi, rcx
    mov rsi, rdx
    mov rcx, r8
    rep movsd
    pop rdi
    pop rsi
    ret
Copy ENDP

; ---------------------------------------------------------------------------
; Attention

HD EQU 40h

AttnJob PROC PRIVATE FRAME
    FW_ENTER
    mov rbx, rcx
    mov r12, rdx
    mov r13, r8
    mov rcx, rbx
    mov rdx, r9
    call Scratch
    mov qword ptr [rsp+HD+32], rax
    C ecx, R_KVLORA
    lea rax, [rax+rcx*4]
    mov qword ptr [rsp+HD+40], rax
    lea rax, [rax+rcx*4]
    mov qword ptr [rsp+HD+48], rax
    mov rax, qword ptr [rbx+F_CACHE]
    mov qword ptr [rsp+HD+8], rax
    mov rax, qword ptr [rbx+F_KROW]
    mov qword ptr [rsp+HD+64], rax
    mov rax, qword ptr [rbx+F_VROW]
    mov qword ptr [rsp+HD+72], rax
    mov rax, qword ptr [rbx+F_KT]
    mov eax, dword ptr [rax+T_TYPE]
    mov dword ptr [rsp+HD+88], eax
    mov rax, qword ptr [rbx+F_VT]
    mov eax, dword ptr [rax+T_TYPE]
    mov dword ptr [rsp+HD+92], eax
    mov eax, dword ptr [rbx+R_KVLORA]
    mov dword ptr [rsp+HD+96], eax
    mov eax, dword ptr [rbx+R_NOPE]
    mov dword ptr [rsp+HD+100], eax
    mov eax, dword ptr [rbx+R_ROT]
    mov dword ptr [rsp+HD+104], eax
    mov eax, dword ptr [rbx+R_VDIM]
    mov dword ptr [rsp+HD+108], eax
    mov eax, dword ptr [rbx+R_KQ]
    mov dword ptr [rsp+HD+116], eax
    mov rsi, qword ptr [rbx+F_LAYER]
    xor eax, eax
    cmp qword ptr [rsi+L_KB], 0
    setne al
    mov dword ptr [rsp+HD+112], eax
aj_h:
    cmp r12, r13
    jae aj_o
    C edi, R_NOPE
    add edi, dword ptr [rbx+R_VDIM]
    mov rax, r12
    cmp qword ptr [rsi+L_KB], 0
    je aj_kf
    C ecx, R_KVLORA
    imul rax, rcx
    jmp aj_k
aj_kf:
    imul rax, rdi
aj_k:
    imul rax, qword ptr [rbx+F_KROW]
    add rax, qword ptr [rbx+F_KBASE]
    mov qword ptr [rsp+HD+16], rax
    mov rax, r12
    cmp qword ptr [rsi+L_VB], 0
    je aj_vf
    C ecx, R_VDIM
    imul rax, rcx
    jmp aj_v
aj_vf:
    imul rax, rdi
    C ecx, R_NOPE
    add rax, rcx
aj_v:
    imul rax, qword ptr [rbx+F_VROW]
    add rax, qword ptr [rbx+F_VBASE]
    mov qword ptr [rsp+HD+24], rax
    xor ebp, ebp
aj_t:
    cmp rbp, qword ptr [rbx+F_NTOK]
    jae aj_n
    C r14d, R_NHEAD
    imul r14, rbp
    add r14, r12
    C eax, R_KLEN
    imul rax, r14
    mov rcx, qword ptr [rbx+F_Q]
    lea rax, [rcx+rax*4]
    mov qword ptr [rsp+HD], rax
    C eax, R_VDIM
    imul rax, r14
    mov rcx, qword ptr [rbx+F_HEADS]
    lea rax, [rcx+rax*4]
    mov qword ptr [rsp+HD+56], rax
    C eax, X_POS
    lea rax, [rax+rbp+1]
    mov qword ptr [rsp+HD+80], rax
    lea rcx, [rsp+HD]
    call FabricAttentionHead
    inc rbp
    jmp aj_t
aj_n:
    inc r12
    jmp aj_h
aj_o:
    xor eax, eax
    FW_LEAVE
AttnJob ENDP

; Attention(rt): F_N -> F_O
Attention PROC PRIVATE FRAME
    FW_ENTER
    mov rbx, rcx
    mov rsi, qword ptr [rbx+F_LAYER]
    mov r15, qword ptr [rbx+F_NTOK]
    C r9d, R_QLORA
    MM L_QA, F_N, F_QA
    test eax, eax
    jz at_o
    NORM L_QANORM, F_QA, F_QA, R_QLORA
    test eax, eax
    jz at_o
    C r9d, R_NHEAD
    imul r9d, dword ptr [rbx+R_KLEN]
    MM L_QB, F_QA, F_Q
    test eax, eax
    jz at_o
    mov r9, qword ptr [rbx+X_LAT]
    MM L_KVA, F_N, F_KV
    test eax, eax
    jz at_o

    mov rdi, qword ptr [rbx+F_KVN]
    mov r12, qword ptr [rbx+F_KV]
    xor ebp, ebp
at_c:
    cmp rbp, r15
    jae at_cn
    mov rcx, rdi
    mov rdx, r12
    C r8d, R_KVLORA
    call Copy
    C eax, R_KVLORA
    lea rdi, [rdi+rax*4]
    mov rax, qword ptr [rbx+X_LAT]
    lea r12, [r12+rax*4]
    inc rbp
    jmp at_c
at_cn:
    NORM L_KVANORM, F_KVN, F_KVN, R_KVLORA
    test eax, eax
    jz at_o

    C eax, R_MAXCTX
    imul rax, qword ptr [rbx+F_IL]
    imul rax, qword ptr [rbx+X_LAT]
    mov rcx, qword ptr [rbx+X_KV]
    lea rax, [rcx+rax*4]
    mov qword ptr [rbx+F_CACHE], rax
    mov rcx, rax
    C edx, X_POS
    add rdx, r15
    imul rdx, qword ptr [rbx+X_LAT]
    shl rdx, 2
    mov r8d, 1000h
    mov r9d, 4
    call VirtualAlloc
    test rax, rax
    jz at_oom
    xor ebp, ebp
at_w:
    cmp rbp, r15
    jae at_lease
    C r13d, X_POS
    add r13, rbp
    mov rdi, r13
    imul rdi, qword ptr [rbx+X_LAT]
    mov rax, qword ptr [rbx+F_CACHE]
    lea rdi, [rax+rdi*4]
    C r14d, R_KVLORA
    mov rdx, rbp
    imul rdx, r14
    mov rax, qword ptr [rbx+F_KVN]
    lea rdx, [rax+rdx*4]
    mov rcx, rdi
    mov r8, r14
    call Copy
    lea rdi, [rdi+r14*4]
    mov rdx, rbp
    imul rdx, qword ptr [rbx+X_LAT]
    add rdx, r14
    mov rax, qword ptr [rbx+F_KV]
    lea rdx, [rax+rdx*4]
    mov rcx, rdi
    C r8d, R_ROT
    call Copy
    mov rcx, rbx
    mov rdx, rdi
    mov r8, r13
    call Rope
    C r12d, R_NHEAD
    imul r12, rbp
    C eax, R_KLEN
    imul r12, rax
    C eax, R_NOPE
    add r12, rax
    mov rax, qword ptr [rbx+F_Q]
    lea r12, [rax+r12*4]
    xor r14d, r14d
at_q:
    cmp r14d, dword ptr [rbx+R_NHEAD]
    jae at_wn
    mov rcx, rbx
    mov rdx, r12
    mov r8, r13
    call Rope
    C eax, R_KLEN
    lea r12, [r12+rax*4]
    inc r14d
    jmp at_q
at_wn:
    inc rbp
    jmp at_w

at_lease:
    mov r12, qword ptr [rsi+L_KB]
    test r12, r12
    jnz at_k1
    mov r12, qword ptr [rsi+L_KVB]
at_k1:
    mov r13, qword ptr [rsi+L_VB]
    test r13, r13
    jnz at_v1
    mov r13, qword ptr [rsi+L_KVB]
at_v1:
    mov qword ptr [rbx+F_KT], r12
    mov qword ptr [rbx+F_VT], r13
    mov ecx, dword ptr [r12+T_TYPE]
    mov rdx, qword ptr [r12+T_DIMS]
    call RowBytes
    mov qword ptr [rbx+F_KROW], rax
    mov ecx, dword ptr [r13+T_TYPE]
    C edx, R_KVLORA
    call RowBytes
    mov qword ptr [rbx+F_VROW], rax
    mov rcx, rbx
    lea rdx, [rbx+F_L1]
    mov r8, qword ptr [r12+T_LOGICAL]
    mov r9, qword ptr [r12+T_BYTES]
    call LeaseGet
    test rax, rax
    jz at_kf
    mov qword ptr [rbx+F_KBASE], rax
    mov qword ptr [rbx+F_VBASE], rax
    cmp qword ptr [rsi+L_VB], 0
    je at_run
    mov rcx, rbx
    lea rdx, [rbx+F_L2]
    mov r8, qword ptr [r13+T_LOGICAL]
    mov r9, qword ptr [r13+T_BYTES]
    call LeaseGet
    test rax, rax
    jz at_vf
    mov qword ptr [rbx+F_VBASE], rax
at_run:
    mov rcx, rbx
    C edx, R_NHEAD
    lea r8, AttnJob
    call Parallel
    mov edi, eax
    mov rcx, rbx
    lea rdx, [rbx+F_L2]
    call LeasePut
    mov rcx, rbx
    lea rdx, [rbx+F_L1]
    call LeasePut
    mov eax, edi
    test eax, eax
    jz at_o
    C r9d, R_NEMBD
    MM L_WO, F_HEADS, F_O
at_o:
    FW_LEAVE
at_vf:
    mov rcx, rbx
    lea rdx, [rbx+F_L1]
    call LeasePut
    mov rcx, rbx
    mov rdx, r13
    call LeaseFail
    FW_LEAVE
at_oom:
    mov dword ptr [rbx+X_ERR], RT_OOM
    xor eax, eax
    FW_LEAVE
at_kf:
    mov rcx, rbx
    mov rdx, r12
    call LeaseFail
    FW_LEAVE
Attention ENDP

; ---------------------------------------------------------------------------
; Feed-forward

; Swiglu(rt, gate slot, expert, inter, out) with F_EX[J_N] inputs.
; The gate, up and down slots are consecutive.
Swiglu PROC PRIVATE FRAME
    FW_ENTER
    mov rbx, rcx
    mov rsi, qword ptr [rbx+F_LAYER]
    add rsi, rdx
    mov r12, r8
    mov r13, r9
    mov r14, qword ptr [rsp+FW_ARG5]
    mov r15, qword ptr [rbx+J_N]
    mov rdi, qword ptr [rbx+F_YA]
    mov rbp, qword ptr [rbx+F_YB]
    mov r8, qword ptr [rbx+F_A]
    mov r9, qword ptr [rbx+F_B]
    lea r10, [r13*4]
    xor ecx, ecx
sw_p:
    cmp rcx, r15
    jae sw_g
    mov qword ptr [rdi+rcx*8], r8
    mov qword ptr [rbp+rcx*8], r9
    add r8, r10
    add r9, r10
    inc rcx
    jmp sw_p
sw_g:
    mov rax, qword ptr [rbx+F_EX]
    mov qword ptr [rbx+J_XS], rax
    mov qword ptr [rbx+J_YS], rdi
    mov rcx, rbx
    mov rdx, qword ptr [rsi]
    mov r8, r12
    imul r8, r13
    mov r9, r13
    call Gather
    test eax, eax
    jz sw_o
    mov qword ptr [rbx+J_YS], rbp
    mov rcx, rbx
    mov rdx, qword ptr [rsi+8]
    mov r8, r12
    imul r8, r13
    mov r9, r13
    call Gather
    test eax, eax
    jz sw_o
    mov rcx, qword ptr [rbx+F_A]
    mov rdx, qword ptr [rbx+F_B]
    mov r8, r15
    imul r8, r13
    call FabricSwiglu
    mov rax, qword ptr [rbx+F_A]
    mov qword ptr [rsp+20h], rax
    mov qword ptr [rsp+28h], r15
    mov qword ptr [rsp+30h], r14
    C r9d, R_NEMBD
    mov r8, r12
    imul r8, r9
    mov rcx, rbx
    mov rdx, qword ptr [rsi+16]
    call Matmul
sw_o:
    FW_LEAVE
Swiglu ENDP

; AllInputs(rt)
AllInputs PROC PRIVATE
    mov r8, qword ptr [rcx+F_EX]
    mov r9, qword ptr [rcx+F_N]
    mov r10d, dword ptr [rcx+R_NEMBD]
    shl r10, 2
    mov r11, qword ptr [rcx+F_NTOK]
    mov qword ptr [rcx+J_N], r11
    xor eax, eax
ai_l:
    cmp rax, r11
    jae ai_o
    mov qword ptr [r8+rax*8], r9
    add r9, r10
    inc rax
    jmp ai_l
ai_o:
    ret
AllInputs ENDP

RA EQU 40h

Ffn PROC PRIVATE FRAME
    FW_ENTER
    mov rbx, rcx
    mov rsi, qword ptr [rbx+F_LAYER]
    mov r15, qword ptr [rbx+F_NTOK]
    mov eax, dword ptr [rbx+F_IL]
    cmp eax, dword ptr [rbx+R_NDENSE]
    jae ff_moe
    mov rcx, rbx
    call AllInputs
    mov rax, qword ptr [rbx+F_O]
    mov qword ptr [rsp+20h], rax
    mov rcx, rbx
    mov edx, L_GATE
    xor r8d, r8d
    C r9d, R_NFF
    call Swiglu
    FW_LEAVE
ff_moe:
    C r9d, R_NEXPERT
    MM L_ROUTER, F_N, F_PROBS
    test eax, eax
    jz ff_o
    mov rcx, rbx
    mov rdx, qword ptr [rsi+L_BIAS]
    call VecF32
    test eax, eax
    jz ff_o
    mov rcx, qword ptr [rbx+F_PROBS]
    C edx, R_NEXPERT
    imul rdx, r15
    call FabricSigmoid

    mov rax, qword ptr [rbx+F_VEC]
    mov qword ptr [rsp+RA+8], rax
    mov rax, qword ptr [rbx+F_SEL]
    mov qword ptr [rsp+RA+16], rax
    mov rax, qword ptr [rbx+F_GS]
    mov qword ptr [rsp+RA+24], rax
    mov eax, dword ptr [rbx+R_NEXPERT]
    mov dword ptr [rsp+RA+48], eax
    mov eax, dword ptr [rbx+R_NUSED]
    mov dword ptr [rsp+RA+52], eax
    mov eax, dword ptr [rbx+R_NGROUP]
    mov dword ptr [rsp+RA+56], eax
    mov eax, dword ptr [rbx+R_NGUSED]
    mov dword ptr [rsp+RA+60], eax
    mov eax, dword ptr [rbx+R_RNORM]
    mov dword ptr [rsp+RA+64], eax
    mov eax, dword ptr [rbx+R_RSCALE]
    mov dword ptr [rsp+RA+68], eax
    xor ebp, ebp
ff_r:
    cmp rbp, r15
    jae ff_rd
    C eax, R_NEXPERT
    imul rax, rbp
    mov rcx, qword ptr [rbx+F_PROBS]
    lea rax, [rcx+rax*4]
    mov qword ptr [rsp+RA], rax
    C eax, R_NUSED
    imul rax, rbp
    mov rcx, qword ptr [rbx+F_RIDX]
    lea r12, [rcx+rax*4]
    mov qword ptr [rsp+RA+32], r12
    mov rcx, qword ptr [rbx+F_RW]
    lea r13, [rcx+rax*4]
    mov qword ptr [rsp+RA+40], r13
    lea rcx, [rsp+RA]
    call FabricRoute
    test eax, eax
    jz ff_bad
    inc rbp
    jmp ff_r
ff_rd:
    mov rcx, rbx
    mov edx, 2
    mov r8, r12
    C r9d, R_NUSED
    shl r9, 2
    call Trace
    mov rcx, rbx
    mov edx, 3
    mov r8, r13
    C r9d, R_NUSED
    shl r9, 2
    call Trace
    mov rcx, qword ptr [rbx+F_O]
    C edx, R_NEMBD
    imul rdx, r15
    call FabricZero

    xor r12d, r12d                  ; expert
ff_e:
    cmp r12d, dword ptr [rbx+R_NEXPERT]
    jae ff_sh
    mov r13, qword ptr [rbx+F_RIDX]
    mov r14, r15
    C eax, R_NUSED
    imul r14, rax
    xor edi, edi
    xor ebp, ebp
ff_s:
    cmp rbp, r14
    jae ff_sd
    cmp dword ptr [r13+rbp*4], r12d
    jne ff_sn
    cmp rdi, r15
    jae ff_bad
    mov rax, rbp
    xor edx, edx
    C ecx, R_NUSED
    div rcx
    C ecx, R_NEMBD
    imul rax, rcx
    mov rcx, qword ptr [rbx+F_N]
    lea rax, [rcx+rax*4]
    mov rcx, qword ptr [rbx+F_EX]
    mov qword ptr [rcx+rdi*8], rax
    inc rdi
ff_sn:
    inc rbp
    jmp ff_s
ff_sd:
    test rdi, rdi
    jz ff_en
    mov qword ptr [rbx+J_N], rdi
    mov rax, qword ptr [rbx+F_TMP]
    mov qword ptr [rsp+20h], rax
    mov rcx, rbx
    mov edx, L_GEXP
    mov r8, r12
    C r9d, R_NFFEXP
    call Swiglu
    test eax, eax
    jz ff_o
    mov rdi, qword ptr [rbx+F_TMP]
    xor ebp, ebp
ff_a:
    cmp rbp, r14
    jae ff_en
    cmp dword ptr [r13+rbp*4], r12d
    jne ff_an
    mov rax, rbp
    xor edx, edx
    C ecx, R_NUSED
    div rcx
    C r9d, R_NEMBD
    imul rax, r9
    mov rcx, qword ptr [rbx+F_O]
    lea rcx, [rcx+rax*4]
    mov rdx, rdi
    mov rax, qword ptr [rbx+F_RW]
    movss xmm2, dword ptr [rax+rbp*4]
    lea rdi, [rdi+r9*4]
    call FabricAxpy
ff_an:
    inc rbp
    jmp ff_a
ff_en:
    inc r12d
    jmp ff_e
ff_sh:
    mov rcx, rbx
    call AllInputs
    mov rax, qword ptr [rbx+F_TMP]
    mov qword ptr [rsp+20h], rax
    mov rcx, rbx
    mov edx, L_GSH
    xor r8d, r8d
    C r9d, R_NFFEXP
    C eax, R_NSHARED
    imul r9, rax
    call Swiglu
    test eax, eax
    jz ff_o
    mov rcx, qword ptr [rbx+F_O]
    mov rdx, qword ptr [rbx+F_TMP]
    C r8d, R_NEMBD
    imul r8, r15
    call FabricAdd
    mov eax, 1
ff_o:
    FW_LEAVE
ff_bad:
    mov dword ptr [rbx+X_ERR], RT_ROUTE
    xor eax, eax
    FW_LEAVE
Ffn ENDP

; ---------------------------------------------------------------------------
; Forward

; Carve(field, bytes in rax). Uses r12 as cursor.
CARVE MACRO field
    mov qword ptr [rbx+field], r12
    lea rax, [rax+63]
    and rax, -64
    add r12, rax
ENDM

; FLOATS field, count in rax
FLOATS MACRO field
    shl rax, 2
    CARVE field
ENDM

; Layout(rt) assigns scratch from F_BLOCK and returns the size.
Layout PROC PRIVATE FRAME
    FW_ENTER
    mov rbx, rcx
    mov r12, qword ptr [rbx+F_BLOCK]
    mov r15, qword ptr [rbx+F_NTOK]
    C r13d, R_NEMBD
    imul r13, r15
    mov rax, r13
    FLOATS F_H
    mov rax, r13
    FLOATS F_N
    mov rax, r13
    FLOATS F_O
    mov rax, r13
    FLOATS F_TMP
    C eax, R_QLORA
    imul rax, r15
    FLOATS F_QA
    C eax, R_NHEAD
    C ecx, R_KLEN
    imul rax, rcx
    imul rax, r15
    FLOATS F_Q
    mov rax, qword ptr [rbx+X_LAT]
    imul rax, r15
    FLOATS F_KV
    C eax, R_KVLORA
    imul rax, r15
    FLOATS F_KVN
    C eax, R_NHEAD
    C ecx, R_VDIM
    imul rax, rcx
    imul rax, r15
    FLOATS F_HEADS
    C r14d, R_NFF
    C eax, R_NFFEXP
    C ecx, R_NSHARED
    imul rax, rcx
    cmp rax, r14
    cmova r14, rax
    C eax, R_NFFEXP
    cmp rax, r14
    cmova r14, rax
    imul r14, r15
    mov rax, r14
    FLOATS F_A
    mov rax, r14
    FLOATS F_B
    C eax, R_NEXPERT
    imul rax, r15
    FLOATS F_PROBS
    C ecx, R_NEMBD
    C eax, R_QLORA
    cmp eax, ecx
    cmova ecx, eax
    C eax, R_KVLORA
    cmp eax, ecx
    cmova ecx, eax
    C eax, R_NEXPERT
    cmp eax, ecx
    cmova ecx, eax
    mov eax, ecx
    FLOATS F_VEC
    C eax, R_NEXPERT
    FLOATS F_SEL
    C eax, R_NGROUP
    FLOATS F_GS
    C r14d, R_NUSED
    imul r14, r15
    mov rax, r14
    FLOATS F_RIDX
    mov rax, r14
    FLOATS F_RW
    lea r14, [r15*8]
    mov rax, r14
    CARVE F_XS
    mov rax, r14
    CARVE F_YS
    mov rax, r14
    CARVE F_EX
    mov rax, r14
    CARVE F_YA
    mov rax, r14
    CARVE F_YB
    mov rax, r12
    sub rax, qword ptr [rbx+F_BLOCK]
    FW_LEAVE
Layout ENDP

FabricRuntimeForward PROC FRAME
    FW_ENTER
    mov rbx, rcx
    mov r12, rdx
    mov r15, r8
    mov r13, r9
    mov dword ptr [rbx+X_ERR], 0
    mov qword ptr [rbx+X_ERRT], 0
    mov dword ptr [rbx+X_ERRLAYER], 0
    mov qword ptr [rbx+F_BLOCK], 0
    mov ebp, RT_CONTEXT
    test r15, r15
    jz fw_fail
    C ecx, R_MAXCTX
    C eax, X_POS
    sub rcx, rax
    cmp r15, rcx
    ja fw_fail
    mov qword ptr [rbx+F_NTOK], r15

    cmp qword ptr [rbx+P_SCRATCH], 0
    jne fw_kv
    mov rcx, rbx
    mov edx, dword ptr [rbx+R_THREADS]
    call PoolStart
    mov ebp, eax
    test ebp, ebp
    jnz fw_fail
fw_kv:
    mov ebp, RT_OOM
    cmp qword ptr [rbx+X_KV], 0
    jne fw_sc
    C ecx, R_NLAYER
    C eax, R_MAXCTX
    imul rcx, rax
    imul rcx, qword ptr [rbx+X_LAT]
    shl rcx, 2
    mov rdx, rcx
    xor ecx, ecx
    mov r8d, 2000h                  ; reserve; each layer commits what it uses
    mov r9d, 4
    call VirtualAlloc
    test rax, rax
    jz fw_fail
    mov qword ptr [rbx+X_KV], rax
fw_sc:
    mov rcx, rbx
    call Layout
    mov r14, rax
    mov rcx, rax
    call Alloc
    test rax, rax
    jz fw_fail
    mov qword ptr [rbx+F_BLOCK], rax
    mov rcx, rbx
    call Layout
    C eax, R_THREADS
    imul rax, qword ptr [rbx+P_STRIDE]
    add rax, r14
    C ecx, R_VOCAB
    lea rax, [rax+rcx*4]
    cmp rax, qword ptr [rbx+X_PEAKACT]
    jbe fw_emb
    mov qword ptr [rbx+X_PEAKACT], rax

fw_emb:
    mov rsi, qword ptr [rbx+R_EMBD]
    mov ecx, dword ptr [rsi+T_TYPE]
    C edx, R_NEMBD
    call RowBytes
    mov r14, rax
    mov rdi, qword ptr [rbx+F_H]
    xor ecx, ecx
    mov qword ptr [rsp+40h], rcx
fw_e:
    mov rcx, qword ptr [rsp+40h]
    cmp rcx, r15
    jae fw_layers
    mov eax, dword ptr [r12+rcx*4]
    mov ebp, RT_TOKEN
    cmp eax, dword ptr [rbx+R_VOCAB]
    jae fw_fail
    mov r8, rax
    imul r8, r14
    add r8, qword ptr [rsi+T_LOGICAL]
    mov rcx, rbx
    lea rdx, [rbx+F_L0]
    mov r9, r14
    call LeaseGet
    test rax, rax
    jz fw_efail
    mov ecx, dword ptr [rsi+T_TYPE]
    mov rdx, rax
    mov r8, rdi
    C r9d, R_NEMBD
    call FabricQuantDequant
    mov rcx, rbx
    lea rdx, [rbx+F_L0]
    call LeasePut
    C eax, R_NEMBD
    lea rdi, [rdi+rax*4]
    inc qword ptr [rsp+40h]
    jmp fw_e
fw_efail:
    mov rcx, rbx
    mov rdx, rsi
    call LeaseFail
    jmp fw_err

fw_layers:
    C r14d, R_NLAYER
    C eax, R_LIMIT
    test eax, eax
    jz fw_l0
    cmp eax, r14d
    cmovb r14d, eax
fw_l0:
    mov qword ptr [rbx+F_IL], 0
    mov rsi, qword ptr [rbx+R_LAYERS]
fw_l:
    cmp qword ptr [rbx+F_IL], r14
    jae fw_end
    mov qword ptr [rbx+F_LAYER], rsi
    mov eax, dword ptr [rbx+F_IL]
    mov dword ptr [rbx+X_ERRLAYER], eax
    NORM L_ANORM, F_H, F_N, R_NEMBD
    test eax, eax
    jz fw_err
    mov rcx, rbx
    call Attention
    test eax, eax
    jz fw_err
    mov rcx, qword ptr [rbx+F_H]
    mov rdx, qword ptr [rbx+F_O]
    C r8d, R_NEMBD
    imul r8, r15
    call FabricAdd
    C r9d, R_NEMBD
    shl r9, 2
    lea r8, [r15-1]
    imul r8, r9
    add r8, qword ptr [rbx+F_H]
    mov rdi, r8
    mov rcx, rbx
    xor edx, edx
    call Trace
    NORM L_FNORM, F_H, F_N, R_NEMBD
    test eax, eax
    jz fw_err
    mov rcx, rbx
    call Ffn
    test eax, eax
    jz fw_err
    mov rcx, qword ptr [rbx+F_H]
    mov rdx, qword ptr [rbx+F_O]
    C r8d, R_NEMBD
    imul r8, r15
    call FabricAdd
    mov rcx, qword ptr [rbx+F_H]
    C edx, R_NEMBD
    imul rdx, r15
    call FabricAllFinite
    mov ebp, RT_NONFIN
    test eax, eax
    jz fw_fail
    mov rcx, rbx
    mov edx, 1
    mov r8, rdi
    C r9d, R_NEMBD
    shl r9, 2
    call Trace
    inc qword ptr [rbx+X_LRUN]
    mov rax, qword ptr [rbx+X_ONLAYER]
    test rax, rax
    jz fw_ln
    mov rcx, qword ptr [rbx+X_CTX]
    mov edx, dword ptr [rbx+F_IL]
    mov r8d, r14d
    call rax
    mov ebp, RT_CANCEL
    test eax, eax
    jz fw_fail
fw_ln:
    mov ebp, RT_CANCEL
    cmp dword ptr [rbx+X_CANCEL], 0
    jne fw_fail
    inc qword ptr [rbx+F_IL]
    add rsi, LAYER_SIZE
    jmp fw_l

fw_end:
    cmp r14d, dword ptr [rbx+R_NLAYER]
    jb fw_done
    C eax, R_NEMBD
    mov qword ptr [rsp+20h], rax
    mov qword ptr [rsp+28h], 1
    mov rcx, rbx
    mov rdx, qword ptr [rbx+R_ONORM]
    mov r8, rdi
    mov r9, qword ptr [rbx+F_N]
    call Norm
    test eax, eax
    jz fw_err
    mov rcx, rbx
    mov edx, 4
    mov r8, qword ptr [rbx+F_N]
    C r9d, R_NEMBD
    shl r9, 2
    call Trace
    mov rax, qword ptr [rbx+F_N]
    mov qword ptr [rsp+20h], rax
    mov qword ptr [rsp+28h], 1
    mov qword ptr [rsp+30h], r13
    mov rcx, rbx
    mov rdx, qword ptr [rbx+R_OUTPUT]
    xor r8d, r8d
    C r9d, R_VOCAB
    call Matmul
    test eax, eax
    jz fw_err
fw_done:
    mov ebp, RT_CANCEL
    cmp dword ptr [rbx+X_CANCEL], 0
    jne fw_fail
    add dword ptr [rbx+X_POS], r15d
    C eax, X_POS
    imul rax, qword ptr [rbx+X_LAT]
    imul rax, r14
    shl rax, 2
    mov qword ptr [rbx+X_KVBYTES], rax
    inc qword ptr [rbx+X_FWDS]
    xor ebp, ebp
    jmp fw_out
fw_err:
    mov ebp, dword ptr [rbx+X_ERR]
    jmp fw_out
fw_fail:
    mov dword ptr [rbx+X_ERR], ebp
fw_out:
    mov dword ptr [rbx+X_CANCEL], 0
    mov rcx, rbx
    call PoolSync
    mov rcx, qword ptr [rbx+P_POOL]
    test rcx, rcx
    jz fw_free
    call FabricPoolClearCancel
fw_free:
    mov rcx, qword ptr [rbx+F_BLOCK]
    call Free
    mov qword ptr [rbx+F_BLOCK], 0
    mov eax, ebp
    FW_LEAVE
FabricRuntimeForward ENDP

END

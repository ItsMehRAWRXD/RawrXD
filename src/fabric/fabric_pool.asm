; fabric_pool.asm - x64 MASM worker pool. No CRT dependency.

option casemap:none
includelib kernel32.lib

EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN CreateThread:PROC
EXTERN CreateSemaphoreW:PROC
EXTERN ReleaseSemaphore:PROC
EXTERN CreateEventW:PROC
EXTERN SetEvent:PROC
EXTERN WaitForSingleObject:PROC
EXTERN CloseHandle:PROC
EXTERN GetActiveProcessorCount:PROC

PUBLIC FabricPoolCreate
PUBLIC FabricPoolDestroy
PUBLIC FabricPoolRun
PUBLIC FabricPoolCancel
PUBLIC FabricPoolClearCancel
PUBLIC FabricPoolCancelled
PUBLIC FabricPoolGetStats

POOL_CANCEL  EQU 7F000001h
POOL_BUSY    EQU 7F000002h
POOL_INVALID EQU 7F000003h
POOL_OOM     EQU 7F000004h
POOL_THREADS EQU 7F000005h
POOL_MAX     EQU 256

; FabricPoolStats
S_THREADS   EQU 0
S_WORKERS   EQU 4
S_RUNS      EQU 8
S_PRUNS     EQU 16
S_CHUNKS    EQU 24
S_WCHUNKS   EQU 32
S_FAILS     EQU 40
S_CANCELS   EQU 48
S_LAST      EQU 56
S_SIZE      EQU 64

P_START     EQU 64
P_DONE      EQU 72
P_FN        EQU 80
P_CTX       EQU 88
P_COUNT     EQU 96
P_CHUNK     EQU 104
P_NEXT      EQU 112
P_ACTIVE    EQU 120
P_STOP      EQU 128
P_BUSY      EQU 132
P_FAIL      EQU 136
P_CANCEL    EQU 140
P_HANDLES   EQU 144
P_ARGS      EQU 152
P_SIZE      EQU 160

PL_ENTER MACRO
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
    sub rsp, 38h
    .allocstack 38h
    .endprolog
ENDM

PL_LEAVE MACRO
    add rsp, 38h
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
ENDM

.code

; Drain(pool, worker)
Drain PROC PRIVATE FRAME
    PL_ENTER
    mov rbx, rcx
    mov rsi, rdx
dr_l:
    mov eax, dword ptr [rbx+P_FAIL]
    or eax, dword ptr [rbx+P_CANCEL]
    jnz dr_o
    mov rdi, qword ptr [rbx+P_CHUNK]
    lock xadd qword ptr [rbx+P_NEXT], rdi
    mov r8, qword ptr [rbx+P_COUNT]
    cmp rdi, r8
    jae dr_o
    mov rax, qword ptr [rbx+P_CHUNK]
    add rax, rdi
    cmp rax, r8
    cmovb r8, rax
    lock inc qword ptr [rbx+S_CHUNKS]
    test rsi, rsi
    jz dr_c
    lock inc qword ptr [rbx+S_WCHUNKS]
dr_c:
    mov rcx, qword ptr [rbx+P_CTX]
    mov rdx, rdi
    mov r9, rsi
    call qword ptr [rbx+P_FN]
    test eax, eax
    jz dr_l
    mov ecx, eax
    xor eax, eax
    lock cmpxchg dword ptr [rbx+P_FAIL], ecx
dr_o:
    PL_LEAVE
Drain ENDP

Worker PROC PRIVATE FRAME
    PL_ENTER
    mov rbx, qword ptr [rcx]
    mov rsi, qword ptr [rcx+8]
wk_l:
    mov rcx, qword ptr [rbx+P_START]
    mov edx, -1
    call WaitForSingleObject
    cmp dword ptr [rbx+P_STOP], 0
    jne wk_o
    mov rcx, rbx
    mov rdx, rsi
    call Drain
    lock dec qword ptr [rbx+P_ACTIVE]
    jnz wk_l
    mov rcx, qword ptr [rbx+P_DONE]
    call SetEvent
    jmp wk_l
wk_o:
    xor eax, eax
    PL_LEAVE
Worker ENDP

; Teardown(pool)
Teardown PROC PRIVATE FRAME
    PL_ENTER
    mov rbx, rcx
    mov esi, dword ptr [rbx+S_WORKERS]
    test esi, esi
    jz td_h
    mov dword ptr [rbx+P_STOP], 1
    mov rcx, qword ptr [rbx+P_START]
    mov edx, esi
    xor r8d, r8d
    call ReleaseSemaphore
    xor edi, edi
td_j:
    cmp edi, esi
    jae td_h
    mov rax, qword ptr [rbx+P_HANDLES]
    mov r12, qword ptr [rax+rdi*8]
    mov rcx, r12
    mov edx, -1
    call WaitForSingleObject
    mov rcx, r12
    call CloseHandle
    inc edi
    jmp td_j
td_h:
    mov rcx, qword ptr [rbx+P_START]
    test rcx, rcx
    jz td_d
    call CloseHandle
td_d:
    mov rcx, qword ptr [rbx+P_DONE]
    test rcx, rcx
    jz td_f
    call CloseHandle
td_f:
    mov rcx, rbx
    xor edx, edx
    mov r8d, 8000h
    call VirtualFree
    PL_LEAVE
Teardown ENDP

FabricPoolCreate PROC FRAME
    PL_ENTER
    mov esi, ecx
    mov r14, rdx
    mov r13d, POOL_INVALID
    test esi, esi
    jnz cr_n
    mov ecx, 0FFFFh
    call GetActiveProcessorCount
    mov esi, eax
    test esi, esi
    jnz cr_a
    mov esi, 1
cr_a:
    mov eax, POOL_MAX
    cmp esi, eax
    cmova esi, eax
cr_n:
    cmp esi, POOL_MAX
    ja cr_err
    imul rdx, rsi, 24
    add rdx, P_SIZE
    xor ecx, ecx
    mov r8d, 3000h
    mov r9d, 4
    call VirtualAlloc
    mov r13d, POOL_OOM
    test rax, rax
    jz cr_err
    mov rbx, rax
    mov dword ptr [rbx+S_THREADS], esi
    lea rax, [rbx+P_SIZE]
    mov qword ptr [rbx+P_HANDLES], rax
    lea rdi, [rax+rsi*8]
    mov qword ptr [rbx+P_ARGS], rdi
    dec esi
    jz cr_ok
    mov r13d, POOL_THREADS
    xor ecx, ecx
    xor edx, edx
    mov r8d, 7FFFFFFFh
    xor r9d, r9d
    call CreateSemaphoreW
    test rax, rax
    jz cr_fail
    mov qword ptr [rbx+P_START], rax
    xor ecx, ecx
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    call CreateEventW
    test rax, rax
    jz cr_fail
    mov qword ptr [rbx+P_DONE], rax
    xor r12d, r12d
cr_l:
    cmp r12d, esi
    jae cr_ok
    mov qword ptr [rdi], rbx
    lea rax, [r12+1]
    mov qword ptr [rdi+8], rax
    xor ecx, ecx
    xor edx, edx
    lea r8, Worker
    mov r9, rdi
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 0
    call CreateThread
    test rax, rax
    jz cr_fail
    mov rcx, qword ptr [rbx+P_HANDLES]
    mov qword ptr [rcx+r12*8], rax
    inc r12d
    mov dword ptr [rbx+S_WORKERS], r12d
    add rdi, 16
    jmp cr_l
cr_ok:
    test r14, r14
    jz cr_r
    mov dword ptr [r14], 0
cr_r:
    mov rax, rbx
    PL_LEAVE
cr_fail:
    mov rcx, rbx
    call Teardown
cr_err:
    test r14, r14
    jz cr_z
    mov dword ptr [r14], r13d
cr_z:
    xor eax, eax
    PL_LEAVE
FabricPoolCreate ENDP

FabricPoolDestroy PROC FRAME
    PL_ENTER
    test rcx, rcx
    jz ds_ok
    mov rbx, rcx
    xor eax, eax
    mov edx, 1
    lock cmpxchg dword ptr [rbx+P_BUSY], edx
    jnz ds_busy
    call Teardown
ds_ok:
    xor eax, eax
    PL_LEAVE
ds_busy:
    mov eax, POOL_BUSY
    PL_LEAVE
FabricPoolDestroy ENDP

FabricPoolRun PROC FRAME
    PL_ENTER
    mov rbx, rcx
    mov eax, POOL_INVALID
    test rbx, rbx
    jz rn_ret
    test r8, r8
    jz rn_ret
    xor eax, eax
    mov ecx, 1
    lock cmpxchg dword ptr [rbx+P_BUSY], ecx
    mov eax, POOL_BUSY
    jnz rn_ret
    xor eax, eax
    test rdx, rdx
    jz rn_done
    inc qword ptr [rbx+S_RUNS]
    mov qword ptr [rbx+P_FN], r8
    mov qword ptr [rbx+P_CTX], r9
    mov qword ptr [rbx+P_COUNT], rdx
    mov dword ptr [rbx+P_FAIL], 0
    mov qword ptr [rbx+P_NEXT], 0
    mov esi, dword ptr [rbx+S_WORKERS]
    mov rax, rdx
    lea rcx, [rsi*4+4]
    xor edx, edx
    div rcx
    test rax, rax
    jnz rn_c
    mov eax, 1
rn_c:
    mov qword ptr [rbx+P_CHUNK], rax
    mov qword ptr [rbx+S_LAST], rax
    test esi, esi
    jz rn_inline
    cmp qword ptr [rbx+P_COUNT], 1
    je rn_inline
    cmp dword ptr [rbx+P_CANCEL], 0
    jne rn_res
    inc qword ptr [rbx+S_PRUNS]
    mov qword ptr [rbx+P_ACTIVE], rsi
    mov rcx, qword ptr [rbx+P_START]
    mov edx, esi
    xor r8d, r8d
    call ReleaseSemaphore
    mov rcx, rbx
    xor edx, edx
    call Drain
    mov rcx, qword ptr [rbx+P_DONE]
    mov edx, -1
    call WaitForSingleObject
    jmp rn_res
rn_inline:
    mov rcx, rbx
    xor edx, edx
    call Drain
rn_res:
    mov eax, dword ptr [rbx+P_FAIL]
    test eax, eax
    jz rn_k
    inc qword ptr [rbx+S_FAILS]
    jmp rn_done
rn_k:
    cmp dword ptr [rbx+P_CANCEL], 0
    je rn_done
    inc qword ptr [rbx+S_CANCELS]
    mov eax, POOL_CANCEL
rn_done:
    xor ecx, ecx
    xchg dword ptr [rbx+P_BUSY], ecx
rn_ret:
    PL_LEAVE
FabricPoolRun ENDP

FabricPoolCancel PROC
    mov eax, 1
    xchg dword ptr [rcx+P_CANCEL], eax
    ret
FabricPoolCancel ENDP

FabricPoolClearCancel PROC
    xor eax, eax
    xchg dword ptr [rcx+P_CANCEL], eax
    ret
FabricPoolClearCancel ENDP

FabricPoolCancelled PROC
    mov eax, dword ptr [rcx+P_CANCEL]
    ret
FabricPoolCancelled ENDP

FabricPoolGetStats PROC
    xor eax, eax
gs_l:
    mov r8, qword ptr [rcx+rax]
    mov qword ptr [rdx+rax], r8
    add eax, 8
    cmp eax, S_SIZE
    jb gs_l
    ret
FabricPoolGetStats ENDP

END

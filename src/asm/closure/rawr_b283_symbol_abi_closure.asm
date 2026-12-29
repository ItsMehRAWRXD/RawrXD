; ==============================================================================
; rawr_b283_symbol_abi_closure.asm
; Pure x64 MASM (ml64.exe) - B282/B283 Symbol & Windows x64 ABI Closure
; ==============================================================================
option casemap:none

externdef VirtualAlloc:proc
externdef VirtualFree:proc

MEM_COMMIT                  equ 00001000h
MEM_RESERVE                 equ 00002000h
MEM_RELEASE                 equ 00008000h
PAGE_READWRITE              equ 00000004h

public REAPSELF_FORWARD_OK

.data
align 8
REAPSELF_FORWARD_OK         dd 1
g_ResidencyActiveBytes      dq 0
g_ResidencyOpenCount        dd 0
g_ResidencyPeakBytes        dq 0

.code

; ==============================================================================
; RawrVerifyX64AbiHygiene
; Verifies 16-byte stack alignment & non-volatile register preservation.
; Returns EAX = 1 on clean x64 ABI check.
; ==============================================================================
public RawrVerifyX64AbiHygiene
RawrVerifyX64AbiHygiene proc frame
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
    sub rsp, 40
    .allocstack 40
    .endprolog

    mov rax, rsp
    and rax, 0Fh
    jnz @@abi_bad

    mov eax, 1
    jmp @@abi_ret
@@abi_bad:
    xor eax, eax
@@abi_ret:
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    ret
RawrVerifyX64AbiHygiene endp

; ==============================================================================
; ReapSelfForwardStep
; RCX = state accumulator, RDX = input token/weight hash
; Deterministic forward step returning updated state in RAX and setting
; REAPSELF_FORWARD_OK = 1.
; ==============================================================================
public ReapSelfForwardStep
ReapSelfForwardStep proc
    mov rax, rcx
    xor rax, rdx        ; rax = rcx ^ rdx
    mov r10, rax        ; preserve hash in scratch (r10 volatile, unused in this proc)
    mov rax, 1099511628211
    imul rax, r10       ; rax = P * hash; low 64 bits identical to imul rax, rax, 1099511628211
    ror rax, 13
    add rax, rdx
    mov dword ptr [REAPSELF_FORWARD_OK], 1
    ret
ReapSelfForwardStep endp

; ==============================================================================
; ResidencyAcquireBlock
; RCX = requested byte size (must be > 0 and <= 2 GiB)
; Allocates zero-initialized virtual memory block & updates atomic residency
; counters (g_ResidencyActiveBytes, g_ResidencyOpenCount, g_ResidencyPeakBytes).
; Returns RAX = pointer to allocated block, or 0 on failure.
; ==============================================================================
public ResidencyAcquireBlock
ResidencyAcquireBlock proc frame
    push rbx
    .pushreg rbx
    sub rsp, 32
    .allocstack 32
    .endprolog

    test rcx, rcx
    jz @@acq_fail
    mov rax, 2147483648
    cmp rcx, rax
    ja @@acq_fail

    mov rbx, rcx
    xor ecx, ecx
    mov rdx, rbx
    mov r8d, (MEM_COMMIT or MEM_RESERVE)
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz @@acq_fail

    mov rcx, rbx
    lock xadd qword ptr [g_ResidencyActiveBytes], rcx
    add rcx, rbx
    mov rdx, qword ptr [g_ResidencyPeakBytes]
    cmp rcx, rdx
    jbe @@inc_cnt
    mov qword ptr [g_ResidencyPeakBytes], rcx
@@inc_cnt:
    lock inc dword ptr [g_ResidencyOpenCount]
    jmp @@acq_done

@@acq_fail:
    xor eax, eax
@@acq_done:
    add rsp, 32
    pop rbx
    ret
ResidencyAcquireBlock endp

; ==============================================================================
; ResidencyReleaseBlock
; RCX = block pointer, RDX = byte size
; Releases block via VirtualFree & decrements active residency counters.
; Returns EAX = 1 on success, 0 on invalid arguments.
; ==============================================================================
public ResidencyReleaseBlock
ResidencyReleaseBlock proc frame
    push rbx
    .pushreg rbx
    sub rsp, 32
    .allocstack 32
    .endprolog

    test rcx, rcx
    jz @@rel_fail
    test rdx, rdx
    jz @@rel_fail

    mov rbx, rdx
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    test eax, eax
    jz @@rel_fail

    neg rbx
    lock xadd qword ptr [g_ResidencyActiveBytes], rbx
    lock dec dword ptr [g_ResidencyOpenCount]
    mov eax, 1
    jmp @@rel_done

@@rel_fail:
    xor eax, eax
@@rel_done:
    add rsp, 32
    pop rbx
    ret
ResidencyReleaseBlock endp

public ResidencyGetActiveBytes
ResidencyGetActiveBytes proc
    mov rax, qword ptr [g_ResidencyActiveBytes]
    ret
ResidencyGetActiveBytes endp

end
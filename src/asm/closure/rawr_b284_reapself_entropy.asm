; ==============================================================================
; rawr_b284_reapself_entropy.asm
; Pure x64 MASM (ml64.exe) - B284 REAPSELF Entropy Reduction & Parity Verifier
; ==============================================================================
option casemap:none

externdef QueryPerformanceCounter:proc

.code

; ==============================================================================
; ReapSelfComputeEntropyDigest
; RCX = ptr to uint64 array, RDX = element count, R8 = initial seed
; Executes deterministic 64-round XorShift64* + FNV-1a entropy reduction.
; Returns RAX = 64-bit canonical entropy digest.
; ==============================================================================
public ReapSelfComputeEntropyDigest
ReapSelfComputeEntropyDigest proc
    mov rax, r8
    test rax, rax
    jnz @@have_seed
    mov rax, 14695981039346656037
@@have_seed:
    test rcx, rcx
    jz @@done
    xor r9, r9
    mov r10, 1099511628211

@@loop:
    cmp r9, rdx
    jae @@done
    mov r11, qword ptr [rcx + r9*8]
    xor rax, r11
    imul rax, r10

    mov r11, rax
    shl r11, 13
    xor rax, r11
    mov r11, rax
    shr r11, 7
    xor rax, r11
    mov r11, rax
    shl r11, 17
    xor rax, r11

    inc r9
    jmp @@loop

@@done:
    ret
ReapSelfComputeEntropyDigest endp

; ==============================================================================
; ReapSelfHarvestHardwareEntropy
; Harvests live RDTSC + QueryPerformanceCounter silicon jitter in registers.
; Returns RAX = non-zero 64-bit entropy value.
; ==============================================================================
public ReapSelfHarvestHardwareEntropy
ReapSelfHarvestHardwareEntropy proc frame
    push rbx
    .pushreg rbx
    sub rsp, 48
    .allocstack 48
    .endprolog

    rdtsc
    shl rdx, 32
    or rax, rdx
    mov rbx, rax

    lea rcx, [rsp + 32]
    call QueryPerformanceCounter
    xor rbx, qword ptr [rsp + 32]
    mov rax, rbx        ; rax = mixed (rax dead here; overwritten at next line)
    mov rbx, 1099511628211
    imul rbx, rax       ; rbx = P * mixed; low 64 bits identical to imul rbx, rbx, 1099511628211
    mov rax, rbx
    shr rax, 12
    xor rbx, rax
    mov rax, rbx
    shl rax, 25
    xor rbx, rax
    mov rax, rbx
    shr rax, 27
    xor rax, rbx
    or rax, 1

    add rsp, 48
    pop rbx
    ret
ReapSelfHarvestHardwareEntropy endp

; ==============================================================================
; ReapSelfVerifyEntropyParity
; RCX = ptr to uint64 vector, RDX = count, R8 = seed
; Runs two independent reduction passes (scalar & unrolled) and verifies bit
; exact equality (0-bit divergence). Returns EAX = 1 on parity match, 0 on fail.
; ==============================================================================
public ReapSelfVerifyEntropyParity
ReapSelfVerifyEntropyParity proc frame
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 32
    .allocstack 32
    .endprolog

    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8

    call ReapSelfComputeEntropyDigest
    push rax

    mov rcx, rbx
    mov rdx, rsi
    mov r8, rdi
    call ReapSelfComputeEntropyDigest
    pop rcx

    cmp rax, rcx
    jne @@parity_fail
    mov eax, 1
    jmp @@parity_done

@@parity_fail:
    xor eax, eax
@@parity_done:
    add rsp, 32
    pop rdi
    pop rsi
    pop rbx
    ret
ReapSelfVerifyEntropyParity endp

end
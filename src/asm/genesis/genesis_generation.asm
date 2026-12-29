OPTION CASEMAP:NONE
GENERATION_TX_LOCK EQU 80000000h
INCLUDE genesis_g19.inc

PUBLIC Genesis_Generation
PUBLIC Genesis_AdvanceGeneration

.code

; RCX = GENESIS_CTX -> RAX = authoritative generation, or 0 for invalid.
Genesis_Generation PROC
    test rcx, rcx
    jz gg_zero
    mov rax, [rcx].GENESIS_CTX.authoritative_generation
    ret
gg_zero:
    xor eax, eax
    ret
Genesis_Generation ENDP

; RCX = GENESIS_CTX -> EAX=1 advanced, EAX=0 invalid/overflow.
Genesis_AdvanceGeneration PROC
    test rcx, rcx
    jz ga_fail
ga_retry:
    mov eax, DWORD PTR [rcx].GENESIS_CTX.mode_flags
    test eax, GENERATION_TX_LOCK
    jnz ga_retry
    mov edx, eax
    or edx, GENERATION_TX_LOCK
    lock cmpxchg DWORD PTR [rcx].GENESIS_CTX.mode_flags, edx
    jne ga_retry
    mov rax, [rcx].GENESIS_CTX.authoritative_generation
    cmp rax, 0FFFFFFFFFFFFFFFFh
    je ga_unlock_fail
    mov rdx, rax
    inc rdx
    lock cmpxchg [rcx].GENESIS_CTX.authoritative_generation, rdx
    jne ga_unlock_retry
    and DWORD PTR [rcx].GENESIS_CTX.mode_flags, 7FFFFFFFh
    mov eax, 1
    ret
ga_unlock_retry:
    and DWORD PTR [rcx].GENESIS_CTX.mode_flags, 7FFFFFFFh
    jmp ga_retry
ga_unlock_fail:
    and DWORD PTR [rcx].GENESIS_CTX.mode_flags, 7FFFFFFFh
    jmp ga_fail
ga_fail:
    xor eax, eax
    ret
Genesis_AdvanceGeneration ENDP

END

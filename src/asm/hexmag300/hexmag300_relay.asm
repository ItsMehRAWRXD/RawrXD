; =============================================================================
; hexmag300_relay.asm — relay unresolved state without dropping fields
; Preserves objective, facts, candidate, missing.
; =============================================================================

INCLUDE hexmag300.inc

PUBLIC HexMag300_Relay
PUBLIC HexMag300_RelayRestore
PUBLIC HexMag300_CopyRelayObjective
PUBLIC HexMag300_CopyRelayFacts
PUBLIC HexMag300_CopyRelayCandidate
PUBLIC HexMag300_CopyRelayMissing

EXTERN g_hm3:BYTE
EXTERN HexMag300_Zero:PROC
EXTERN HexMag300_Copy:PROC

.CODE

copy_cap PROC
    ; RCX=dst, EDX=cap, R8=src, R9D=len
    test    rcx, rcx
    jz      cc_done
    test    edx, edx
    jz      cc_done
    push    rbx
    mov     ebx, r9d
    mov     eax, edx
    dec     eax
    cmp     ebx, eax
    jbe     cc_n
    mov     ebx, eax
cc_n:
    push    rcx
    push    rdx
    mov     rdx, r8
    mov     r8d, ebx
    call    HexMag300_Copy
    pop     rdx
    pop     rcx
    mov     BYTE PTR [rcx+rbx], 0
    pop     rbx
cc_done:
    ret
copy_cap ENDP

HexMag300_Relay PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog
    lea     rbx, g_hm3
    cmp     DWORD PTR [rbx].HM3_STATE.initialized, 1
    jne     rl_ni

    lea     rcx, [rbx].HM3_STATE.relay_obj
    mov     edx, HM3_OBJ_BYTES
    call    HexMag300_Zero
    lea     rcx, [rbx].HM3_STATE.relay_facts
    mov     edx, HM3_FACTS_BYTES
    call    HexMag300_Zero
    lea     rcx, [rbx].HM3_STATE.relay_cand
    mov     edx, HM3_CAND_BYTES
    call    HexMag300_Zero
    lea     rcx, [rbx].HM3_STATE.relay_miss
    mov     edx, HM3_MISS_BYTES
    call    HexMag300_Zero

    mov     eax, DWORD PTR [rbx].HM3_STATE.objective_len
    mov     DWORD PTR [rbx].HM3_STATE.relay_obj_len, eax
    lea     rcx, [rbx].HM3_STATE.relay_obj
    lea     rdx, [rbx].HM3_STATE.objective
    mov     r8d, eax
    call    HexMag300_Copy

    mov     eax, DWORD PTR [rbx].HM3_STATE.facts_len
    mov     DWORD PTR [rbx].HM3_STATE.relay_facts_len, eax
    lea     rcx, [rbx].HM3_STATE.relay_facts
    lea     rdx, [rbx].HM3_STATE.facts
    mov     r8d, eax
    call    HexMag300_Copy

    mov     eax, DWORD PTR [rbx].HM3_STATE.candidate_len
    mov     DWORD PTR [rbx].HM3_STATE.relay_cand_len, eax
    lea     rcx, [rbx].HM3_STATE.relay_cand
    lea     rdx, [rbx].HM3_STATE.candidate
    mov     r8d, eax
    call    HexMag300_Copy

    mov     eax, DWORD PTR [rbx].HM3_STATE.missing_len
    mov     DWORD PTR [rbx].HM3_STATE.relay_miss_len, eax
    lea     rcx, [rbx].HM3_STATE.relay_miss
    lea     rdx, [rbx].HM3_STATE.missing
    mov     r8d, eax
    call    HexMag300_Copy

    ; restore live fields from relay so unresolved state is not dropped
    mov     eax, DWORD PTR [rbx].HM3_STATE.relay_obj_len
    mov     DWORD PTR [rbx].HM3_STATE.objective_len, eax
    lea     rcx, [rbx].HM3_STATE.objective
    mov     edx, HM3_OBJ_BYTES
    call    HexMag300_Zero
    lea     rcx, [rbx].HM3_STATE.objective
    lea     rdx, [rbx].HM3_STATE.relay_obj
    mov     r8d, DWORD PTR [rbx].HM3_STATE.objective_len
    call    HexMag300_Copy

    mov     eax, DWORD PTR [rbx].HM3_STATE.relay_facts_len
    mov     DWORD PTR [rbx].HM3_STATE.facts_len, eax
    lea     rcx, [rbx].HM3_STATE.facts
    mov     edx, HM3_FACTS_BYTES
    call    HexMag300_Zero
    lea     rcx, [rbx].HM3_STATE.facts
    lea     rdx, [rbx].HM3_STATE.relay_facts
    mov     r8d, DWORD PTR [rbx].HM3_STATE.facts_len
    call    HexMag300_Copy

    mov     eax, DWORD PTR [rbx].HM3_STATE.relay_cand_len
    mov     DWORD PTR [rbx].HM3_STATE.candidate_len, eax
    lea     rcx, [rbx].HM3_STATE.candidate
    mov     edx, HM3_CAND_BYTES
    call    HexMag300_Zero
    lea     rcx, [rbx].HM3_STATE.candidate
    lea     rdx, [rbx].HM3_STATE.relay_cand
    mov     r8d, DWORD PTR [rbx].HM3_STATE.candidate_len
    call    HexMag300_Copy

    mov     eax, DWORD PTR [rbx].HM3_STATE.relay_miss_len
    mov     DWORD PTR [rbx].HM3_STATE.missing_len, eax
    lea     rcx, [rbx].HM3_STATE.missing
    mov     edx, HM3_MISS_BYTES
    call    HexMag300_Zero
    lea     rcx, [rbx].HM3_STATE.missing
    lea     rdx, [rbx].HM3_STATE.relay_miss
    mov     r8d, DWORD PTR [rbx].HM3_STATE.missing_len
    call    HexMag300_Copy

    xor     eax, eax
    jmp     rl_done
rl_ni:
    mov     eax, HM3_ERR_NOT_INIT
rl_done:
    add     rsp, 20h
    pop     rbx
    ret
HexMag300_Relay ENDP

HexMag300_RelayRestore PROC
    jmp     HexMag300_Relay
HexMag300_RelayRestore ENDP

relay_copy_out PROC
    ; RCX=dst EDX=cap R8=src R9D=len
    jmp     copy_cap
relay_copy_out ENDP

HexMag300_CopyRelayObjective PROC
    lea     rax, g_hm3
    mov     r8, rax
    add     r8, HM3_STATE.relay_obj
    mov     r9d, DWORD PTR [rax].HM3_STATE.relay_obj_len
    jmp     copy_cap
HexMag300_CopyRelayObjective ENDP

HexMag300_CopyRelayFacts PROC
    lea     rax, g_hm3
    mov     r8, rax
    add     r8, HM3_STATE.relay_facts
    mov     r9d, DWORD PTR [rax].HM3_STATE.relay_facts_len
    jmp     copy_cap
HexMag300_CopyRelayFacts ENDP

HexMag300_CopyRelayCandidate PROC
    lea     rax, g_hm3
    mov     r8, rax
    add     r8, HM3_STATE.relay_cand
    mov     r9d, DWORD PTR [rax].HM3_STATE.relay_cand_len
    jmp     copy_cap
HexMag300_CopyRelayCandidate ENDP

HexMag300_CopyRelayMissing PROC
    lea     rax, g_hm3
    mov     r8, rax
    add     r8, HM3_STATE.relay_miss
    mov     r9d, DWORD PTR [rax].HM3_STATE.relay_miss_len
    jmp     copy_cap
HexMag300_CopyRelayMissing ENDP

END

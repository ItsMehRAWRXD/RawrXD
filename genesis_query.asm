OPTION CASEMAP:NONE

EXTERN GenesisConvSessionCreate:PROC
EXTERN GenesisConvSubmit:PROC
EXTERN GenesisConvResponseRead:PROC
EXTERN GenesisConvSessionDestroy:PROC
EXTERN PrintA:PROC
EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC

PUBLIC Genesis_Query
PUBLIC GenesisConceptLookup

.CODE

; Genesis_Query(RCX=pCtx, RDX=pQueryW) -> EAX=0
; Builds a conversation session bound to pCtx, submits the query, and prints
; the graph response. Does not change learning.
Genesis_Query PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    sub     rsp, 2060h
    .allocstack 2060h
    .endprolog

    mov     rbx, rcx
    mov     rsi, rdx
    test    rbx, rbx
    jz      gq_fail
    test    rsi, rsi
    jz      gq_fail

    xor     r12d, r12d
gq_len:
    cmp     WORD PTR [rsi + r12*2], 0
    je      gq_len_done
    inc     r12d
    cmp     r12d, 4096
    jb      gq_len
gq_len_done:

    lea     rcx, [rsp + 40h]
    mov     edx, 1000h
    call    GenesisConvSessionCreate
    test    rax, rax
    jz      gq_fail
    mov     r13, rax
    mov     QWORD PTR [r13 + 48h], rbx

    mov     rcx, r13
    mov     rdx, rsi
    mov     r8d, r12d
    call    GenesisConvSubmit
    test    eax, eax
    jnz     gq_destroy_fail

    mov     rcx, r13
    lea     rdx, [rsp + 1100h]
    mov     r8d, 0F00h
    call    GenesisConvResponseRead

    mov     rcx, [rbx + 0A8h]
    lea     rdx, [rsp + 1100h]
    call    PrintA

    mov     rcx, r13
    call    GenesisConvSessionDestroy
    xor     eax, eax
    jmp     gq_ret

gq_destroy_fail:
    mov     rcx, r13
    call    GenesisConvSessionDestroy
gq_fail:
    mov     eax, 1
gq_ret:
    add     rsp, 2060h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_Query ENDP

GenesisConceptLookup PROC
    push    rbx
    push    rsi
    push    rdi
    push    r12
    push    r13
    sub     rsp, 20h

    test    rcx, rcx
    jz      gcl_not_found
    test    rdx, rdx
    jz      gcl_not_found
    test    r8d, r8d
    jz      gcl_not_found

    mov     rbx, rcx
    mov     rsi, rdx
    mov     r12d, r8d
    xor     r13d, r13d

gcl_scan:
    cmp     r13d, 1024
    jae     gcl_not_found
    mov     rax, r13
    shl     rax, 5
    lea     rdi, [rbx + 8256 + rax]
    movzx   eax, BYTE PTR [rdi]
    test    eax, eax
    jz      gcl_next
    cmp     eax, r12d
    jne     gcl_next
    inc     rdi
    xor     ecx, ecx

gcl_cmp:
    cmp     ecx, r12d
    jae     gcl_found
    movzx   eax, BYTE PTR [rsi + rcx]
    movzx   edx, BYTE PTR [rdi + rcx]
    cmp     al, 'A'
    jb      gcl_a_ok
    cmp     al, 'Z'
    ja      gcl_a_ok
    add     al, 20h
gcl_a_ok:
    cmp     dl, 'A'
    jb      gcl_d_ok
    cmp     dl, 'Z'
    ja      gcl_d_ok
    add     dl, 20h
gcl_d_ok:
    cmp     al, dl
    jne     gcl_next
    inc     ecx
    jmp     gcl_cmp

gcl_found:
    mov     eax, r13d
    jmp     gcl_done

gcl_next:
    inc     r13d
    jmp     gcl_scan

gcl_not_found:
    mov     eax, -1

gcl_done:
    add     rsp, 20h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GenesisConceptLookup ENDP

END

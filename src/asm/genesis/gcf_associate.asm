; gcf_associate.asm - DS004/DS007 association
; Pure x64 MASM | Zero-CRT | Kernel32 only

INCLUDE genesis_gcf.inc
OPTION CASEMAP:NONE

EXTERNDEF GenesisTraverseNeighbors:PROC
EXTERNDEF GenesisEdgeAdd:PROC
EXTERNDEF GCF_FindNovelty:PROC

.CODE

; GCF_FindAssociations(pState, concept_id, out_pairs, cap) -> count
GCF_ENTER GCF_FindAssociations
GCF_CORE GCF_FindAssociations, rcx
    test    rdi, rdi
    jz      GCF_FindAssociations_fail
    mov     edx, esi
    mov     r8, rdi
    mov     r9d, r12d
    call    GenesisTraverseNeighbors
GCF_LEAVE GCF_FindAssociations

; GCF_AssociateCrossDomain(pState, src_id, dst_id) -> shared neighbor count after linking
GCF_ENTER GCF_AssociateCrossDomain
GCF_CORE GCF_AssociateCrossDomain, r13
    cmp     esi, 1024
    jae     GCF_AssociateCrossDomain_fail
    cmp     edi, 1024
    jae     GCF_AssociateCrossDomain_fail
    cmp     esi, edi
    je      GCF_AssociateCrossDomain_fail
    mov     rcx, r13
    mov     edx, esi
    lea     r8, [rsp + 40h]
    mov     r9d, 8
    call    GenesisTraverseNeighbors
    mov     r14d, eax
    mov     rcx, r13
    mov     edx, edi
    lea     r8, [rsp + 80h]
    mov     r9d, 8
    call    GenesisTraverseNeighbors
    mov     r15d, eax
    xor     r12d, r12d
    xor     ecx, ecx
ac_i:
    cmp     ecx, r14d
    jae     ac_link
    mov     eax, DWORD PTR [rsp + 40h + rcx*8]
    xor     edx, edx
ac_j:
    cmp     edx, r15d
    jae     ac_ni
    cmp     eax, DWORD PTR [rsp + 80h + rdx*8]
    jne     ac_nj
    inc     r12d
ac_nj:
    inc     edx
    jmp     ac_j
ac_ni:
    inc     ecx
    jmp     ac_i
ac_link:
    mov     rcx, r13
    mov     edx, esi
    mov     r8d, edi
    lea     r9d, [r12d + 1]
    call    GenesisEdgeAdd
    cmp     rax, -1
    je      GCF_AssociateCrossDomain_fail
    mov     rcx, rbx
    mov     edx, esi
    call    GCF_FindNovelty
    test    rax, rax
    jz      ac_ret
    inc     DWORD PTR [rax].GCF_NOVELTY_REC.association_count
ac_ret:
    mov     eax, r12d
GCF_LEAVE GCF_AssociateCrossDomain

END

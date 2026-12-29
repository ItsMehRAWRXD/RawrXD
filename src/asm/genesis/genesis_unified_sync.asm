; GC02 candidate projection construction over the authoritative GENESIS_CTX.
; RCX = unified owner (UB_G19 at +0), RDX = initialized candidate descriptor.
OPTION CASEMAP:NONE

PUBLIC Genesis_UnifiedSync

UB_G19 EQU 0
UB_ACTIVE EQU 40h
G19_CONCEPTS EQU 00h
G19_LEXICON EQU 20h
G19_CONCEPT_COUNT EQU 60h
G19_EDGE_COUNT EQU 64h
G19_PROV_COUNT EQU 68h
G19_ROWPTR EQU 08h
G19_EDGES EQU 10h
G19_PROVENANCE EQU 18h
G19_GENERATION EQU 0B8h

P_ARENA EQU 00h
P_MAPF EQU 10h
P_MAPR EQU 18h
P_PROV EQU 20h
P_PROVBYTES EQU 28h
P_SOURCEGEN EQU 30h
P_PUBGEN EQU 38h
P_FLAGS EQU 40h
P_EDGEPROV EQU 58h
P_EDGEPROVCOUNT EQU 60h
GENERATION_TX_LOCK EQU 80000000h

CR_CONCEPT_ID EQU 00h
CR_LEX_OFFSET EQU 08h
CR_LEX_LEN EQU 0Ch
CR_SIZE EQU 20h

EXTERN GenesisInit:PROC
EXTERN GenesisDictIntern:PROC
EXTERN GenesisEdgeAdd:PROC
EXTERN Genesis_UnifiedProjectionValidate:PROC
EXTERN Genesis_UnifiedProjectionPublish:PROC

.code

; Builds the candidate dictionary from exact authoritative lexicon bytes.
; No active projection fields are modified.  Lengths over the cognitive
; dictionary limit are rejected rather than truncated.
Genesis_UnifiedSync PROC FRAME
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
    push r15
    .pushreg r15
    sub rsp, 40h
    .allocstack 40h
    .endprolog
    mov rbx, rcx
    mov rdi, rdx
    test rbx, rbx
    jz us_bad
    test rdi, rdi
    jz us_bad
    mov rsi, [rbx+UB_G19]
    test rsi, rsi
    jz us_bad
    cmp QWORD PTR [rsi+G19_GENERATION], 0
    je us_stale
    mov rax, [rsi+G19_GENERATION]
    mov [rsp+30h], rax
    mov rcx, rdi
    call Genesis_UnifiedProjectionValidate
    test eax, eax
    jz us_bad
    mov r12, [rdi+P_ARENA]
    mov rcx, r12
    call GenesisInit
    cmp eax, 1
    jne us_bad
    mov r13d, [rsi+G19_CONCEPT_COUNT]
    mov rax, [rsi+G19_CONCEPTS]
    mov [rsp], rax
    mov rax, [rsi+G19_LEXICON]
    mov [rsp+8], rax
    xor r12d, r12d
us_concept_loop:
    cmp r12d, r13d
    jae us_commit_candidate
    mov rax, [rsp]
    mov r11, r12
    imul r11, CR_SIZE
    mov [rsp+10h], r11
    add rax, r11
    mov ecx, DWORD PTR [rax+CR_CONCEPT_ID]
    cmp ecx, 1024
    jae us_capacity
    movzx edx, WORD PTR [rax+CR_LEX_LEN]
    cmp edx, 31
    ja us_unsupported
    mov r8d, DWORD PTR [rax+CR_LEX_OFFSET]
    mov rax, [rsp+8]
    add rax, r8
    mov r8, rax
    mov rcx, [rdi+P_ARENA]
    mov rdx, r8
    mov r8d, edx
    ; Reload the length after pointer arithmetic; the source record remains
    ; authoritative and cannot be inferred from the candidate hash.
    mov rax, [rsp]
    mov r11, [rsp+10h]
    movzx r8d, WORD PTR [rax+r11+CR_LEX_LEN]
    call GenesisDictIntern
    cmp rax, -1
    je us_capacity
    mov rdx, [rdi+P_MAPF]
    mov rcx, [rsp]
    ; Store by authoritative concept id; exact identity is preserved.
    mov r11, [rsp+10h]
    mov r8d, DWORD PTR [rcx+r11+CR_CONCEPT_ID]
    mov DWORD PTR [rdx+r8*4], eax
    mov rdx, [rdi+P_MAPR]
    mov DWORD PTR [rdx+rax*4], r8d
    inc r12d
    jmp us_concept_loop
us_commit_candidate:
    xor r14d, r14d
us_source_loop:
    cmp r14d, r13d
    jae us_publish_candidate
    mov rax, [rsi+G19_ROWPTR]
    test rax, rax
    jz us_integrity
    mov ecx, DWORD PTR [rax+r14*4]
    mov edx, DWORD PTR [rax+r14*4+4]
    cmp ecx, edx
    ja us_integrity
    cmp edx, DWORD PTR [rsi+G19_EDGE_COUNT]
    ja us_integrity
    mov DWORD PTR [rsp+18h], edx
    mov r15d, ecx
us_edge_loop:
    cmp r15d, DWORD PTR [rsp+18h]
    jae us_next_source
    mov rax, [rsi+G19_EDGES]
    test rax, rax
    jz us_integrity
    mov r11, r15
    imul r11, 24
    add rax, r11
    mov ecx, DWORD PTR [rax]
    cmp ecx, r13d
    jae us_integrity
    mov r8d, DWORD PTR [rax+8]
    mov r9d, DWORD PTR [rax+4]
    mov DWORD PTR [rsp+1Ch], r9d
    mov r9d, DWORD PTR [rax+0Ch]
    mov DWORD PTR [rsp+24h], r9d
    mov r10, [rdi+P_MAPF]
    mov r11d, DWORD PTR [r10+r14*4]
    cmp r11d, 0FFFFFFFFh
    je us_integrity
    mov r10d, DWORD PTR [r10+rcx*4]
    cmp r10d, 0FFFFFFFFh
    je us_integrity
    mov rcx, [rdi+P_ARENA]
    mov rdx, r11
    mov r8, r10
    call GenesisEdgeAdd
    cmp rax, -1
    je us_capacity
    mov r10, [rdi+P_EDGEPROV]
    test r10, r10
    jz us_integrity
    cmp rax, [rdi+P_EDGEPROVCOUNT]
    jae us_capacity
    mov r9d, DWORD PTR [rsp+24h]
    mov DWORD PTR [r10+rax*4], r9d
    mov r11, [rdi+P_ARENA]
    imul rax, 12
    add r11, 43072
    mov r9d, DWORD PTR [rsp+1Ch]
    mov WORD PTR [r11+rax+8], r9w
    inc r15d
    jmp us_edge_loop
us_next_source:
    inc r14d
    jmp us_source_loop
us_integrity:
    mov eax, -5
    jmp us_done
us_publish_candidate:
    ; Build and validate provenance before taking the short publication lock.
    mov rax, [rsi+G19_GENERATION]
    cmp rax, [rsp+30h]
    jne us_unlock_stale
    mov [rsp+20h], rdi
    mov [rsp+28h], rsi
    mov eax, DWORD PTR [rsi+G19_PROV_COUNT]
    imul rax, 64
    cmp rax, [rdi+P_PROVBYTES]
    ja us_capacity
    test rax, rax
    jz us_provenance_done
    mov r11, [rsi+G19_PROVENANCE]
    test r11, r11
    jz us_integrity
    mov r10, [rdi+P_PROV]
    test r10, r10
    jz us_integrity
    mov rcx, r10
    mov rdx, r11
    mov r8, rax
    mov rdi, rcx
    mov rsi, rdx
    mov rcx, r8
    cld
    rep movsb
    mov rdi, [rsp+20h]
    mov rsi, [rsp+28h]
us_provenance_done:
    mov rdi, [rsp+20h]
    mov rsi, [rsp+28h]
    mov eax, DWORD PTR [rsi+78h]
    test eax, GENERATION_TX_LOCK
    jnz us_stale
    mov edx, eax
    or edx, GENERATION_TX_LOCK
    lock cmpxchg DWORD PTR [rsi+78h], edx
    jne us_stale
    mov rax, [rsp+30h]
    mov [rdi+P_SOURCEGEN], rax
    mov [rdi+P_PUBGEN], rax
    mov rcx, [rbx+UB_ACTIVE]
    test rcx, rcx
    jz us_sync_complete
    mov rdx, rdi
    call Genesis_UnifiedProjectionPublish
    cmp eax, 1
    jne us_unlock_done
us_sync_complete:
    and DWORD PTR [rsi+78h], 7FFFFFFFh
    mov eax, 1
    jmp us_done
us_unlock_stale:
    and DWORD PTR [rsi+78h], 7FFFFFFFh
    jmp us_stale
us_unlock_done:
    and DWORD PTR [rsi+78h], 7FFFFFFFh
    jmp us_done
us_capacity:
    mov eax, -2
    jmp us_done
us_unsupported:
    mov eax, -3
    jmp us_done
us_stale:
    mov eax, -4
    jmp us_done
us_bad:
    mov eax, -1
us_done:
    add rsp, 40h
    pop r13
    pop r12
    pop r15
    pop r14
    pop rdi
    pop rsi
    pop rbx
    ret
Genesis_UnifiedSync ENDP

END

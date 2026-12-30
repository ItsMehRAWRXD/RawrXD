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
; Locals: [rsp+20h] edge end, [rsp+24h] provenance, [rsp+28h] relation,
;         [rsp+30h] generation.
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
    cmp DWORD PTR [rbx+18h], 1
    jne us_bad
    mov rsi, [rbx+UB_G19]
    test rsi, rsi
    jz us_bad
    mov rax, [rsi+G19_GENERATION]
    test rax, rax
    jz us_stale
    mov [rsp+30h], rax
    cmp DWORD PTR [rsi+74h], 0
    jne us_integrity
    mov rcx, rdi
    call Genesis_UnifiedProjectionValidate
    test eax, eax
    jz us_bad
    mov rcx, [rdi+P_ARENA]
    call GenesisInit
    cmp eax, 1
    jne us_bad
    mov r13d, [rsi+G19_CONCEPT_COUNT]
    cmp r13d, 1024
    ja us_capacity
    xor ecx, ecx
    mov r8, [rdi+P_MAPF]
    mov r9, [rdi+P_MAPR]
us_clear:
    mov DWORD PTR [r8+rcx*4], 0FFFFFFFFh
    mov DWORD PTR [r9+rcx*4], 0FFFFFFFFh
    inc ecx
    cmp ecx, 1024
    jb us_clear
    xor r12d, r12d
us_concept_loop:
    cmp r12d, r13d
    jae us_commit_candidate
    mov rax, r12
    shl rax, 5
    add rax, [rsi+G19_CONCEPTS]
    cmp DWORD PTR [rax+CR_CONCEPT_ID], r12d
    jne us_integrity
    movzx r8d, WORD PTR [rax+CR_LEX_LEN]
    cmp r8d, 31
    ja us_unsupported
    mov edx, DWORD PTR [rax+CR_LEX_OFFSET]
    add rdx, [rsi+G19_LEXICON]
    mov rcx, [rdi+P_ARENA]
    call GenesisDictIntern
    cmp rax, -1
    je us_capacity
    mov rdx, [rdi+P_MAPF]
    mov DWORD PTR [rdx+r12*4], eax
    mov rdx, [rdi+P_MAPR]
    mov DWORD PTR [rdx+rax*4], r12d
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
    mov DWORD PTR [rsp+20h], edx
    mov r15d, ecx
us_edge_loop:
    cmp r15d, DWORD PTR [rsp+20h]
    jae us_next_source
    mov rax, [rsi+G19_EDGES]
    test rax, rax
    jz us_integrity
    imul r11, r15, 24
    add rax, r11
    mov ecx, DWORD PTR [rax]
    cmp ecx, r13d
    jae us_integrity
    movzx r9d, WORD PTR [rax+4]
    mov DWORD PTR [rsp+28h], r9d
    mov r9d, DWORD PTR [rax+0Ch]
    mov DWORD PTR [rsp+24h], r9d
    mov r9d, DWORD PTR [rax+8]
    mov r10, [rdi+P_MAPF]
    mov edx, DWORD PTR [r10+r14*4]
    mov r8d, DWORD PTR [r10+rcx*4]
    mov rcx, [rdi+P_ARENA]
    call GenesisEdgeAdd
    cmp rax, -1
    je us_capacity
    mov r10, [rdi+P_EDGEPROV]
    test r10, r10
    jz us_integrity
    cmp rax, [rdi+P_EDGEPROVCOUNT]
    jae us_capacity
    mov r11, [rdi+P_ARENA]
    imul r8, rax, 12
    cmp DWORD PTR [r11+r8+43072+8], 0
    jne us_edge_next
    mov r9d, DWORD PTR [rsp+24h]
    mov DWORD PTR [r10+rax*4], r9d
    mov r9d, DWORD PTR [rsp+28h]
    mov DWORD PTR [r11+r8+43072+8], r9d
us_edge_next:
    inc r15d
    jmp us_edge_loop
us_next_source:
    inc r14d
    jmp us_source_loop
us_integrity:
    mov eax, -5
    jmp us_done
us_publish_candidate:
    mov rax, [rsi+G19_GENERATION]
    cmp rax, [rsp+30h]
    jne us_stale
    mov eax, DWORD PTR [rsi+G19_PROV_COUNT]
    shl rax, 6
    cmp rax, [rdi+P_PROVBYTES]
    ja us_capacity
    test rax, rax
    jz us_provenance_done
    mov r11, [rsi+G19_PROVENANCE]
    test r11, r11
    jz us_integrity
    mov r10, [rdi+P_PROV]
    xor ecx, ecx
us_copy:
    mov rdx, [r11+rcx]
    mov [r10+rcx], rdx
    add rcx, 8
    cmp rcx, rax
    jb us_copy
us_provenance_done:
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
    mov eax, 1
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
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
Genesis_UnifiedSync ENDP

END

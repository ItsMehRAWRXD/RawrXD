; ==============================================================================
; gcf_skill.asm — GCF Knowledge-to-Skill Integration (DS016, DS017)
; Pure x64 MASM | Zero-CRT | Kernel32 Only
; Integrates with: genesis_g19.inc, genesis_gcf.inc
; ==============================================================================

INCLUDE genesis_gcf.inc

OPTION CASEMAP:NONE

PUBLIC GCF_AcquireSkill
PUBLIC GCF_KnowledgeToSkill

EXTERNDEF PrintA:PROC

.CONST
GCF_SKILL_KIND_UNKNOWN   EQU 0
GCF_SKILL_KIND_TRANSFORM EQU 1
GCF_SKILL_KIND_REASON    EQU 2
GCF_SKILL_KIND_INGEST    EQU 3

szSkillOk    BYTE "[GCF] Skill acquired",13,10,0
szNewline    BYTE 13,10,0

.CODE

; ------------------------------------------------------------------------------
; GCF_AcquireSkill(RCX = pState, RDX = concept_id) -> RAX = skill_id / err
; Acquires a skill from a concept, registering it in the skill table
; ==============================================================================
GCF_AcquireSkill PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 32
    .ALLOCSTACK 32
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args

    mov     rsi, QWORD PTR [rbx + 30h] ; pSkillTable
    test    rsi, rsi
    jz      @@fail_state

    mov     eax, DWORD PTR [rbx + 54h] ; skill_count
    cmp     eax, GCF_CAP_SKILLS
    jae     @@fail_capacity

    ; skill_id = current count
    mov     ecx, eax

    ; Write skill record
    mov     rdi, rsi
    imul    rcx, rax, 48               ; skill_id * sizeof(GCF_SKILL_REC)
    add     rdi, rcx                   ; rdi = &pSkillTable[skill_id]

    xor     rax, rax
    mov     rcx, 48 / 8
    rep     stosq                      ; zero the record

    mov     DWORD PTR [rdi], ecx               ; skill_id
    mov     DWORD PTR [rdi + 4], edx           ; concept_id
    mov     WORD PTR [rdi + 8], GCF_SKILL_KIND_TRANSFORM ; skill_kind
    mov     WORD PTR [rdi + 10], 4000h           ; reliability_q16 = 0.25
    mov     DWORD PTR [rdi + 12], 0              ; invocation_count
    mov     DWORD PTR [rdi + 16], 0              ; success_count
    mov     QWORD PTR [rdi + 24], 0              ; last_invocation
    mov     DWORD PTR [rdi + 32], 0              ; skill_name_offset
    mov     DWORD PTR [rdi + 36], 0              ; skill_name_length
    mov     DWORD PTR [rdi + 40], 0              ; provenance_id
    mov     DWORD PTR [rdi + 44], 0              ; reserved

    ; Increment skill count
    inc     DWORD PTR [rbx + 54h]

    ; Report
    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx -> hStdOut
    test    rcx, rcx
    jz      @@no_stdout_skill
    mov     rcx, QWORD PTR [rcx + 0A8h]
    test    rcx, rcx
    jz      @@no_stdout_skill
    lea     rdx, szSkillOk
    call    PrintA
@@no_stdout_skill:

    mov     eax, ecx                 ; return skill_id
    jmp     @@done_skill

@@fail_args:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_skill

@@fail_state:
    mov     eax, GCF_ERR_STATE
    jmp     @@done_skill

@@fail_capacity:
    mov     eax, GCF_ERR_CAPACITY
    jmp     @@done_skill

@@done_skill:
    add     rsp, 32
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GCF_AcquireSkill ENDP

; ------------------------------------------------------------------------------
; GCF_KnowledgeToSkill(RCX = pState, RDX = skill_buf, R8D = skillLen) -> RAX = skill_id / err
; Converts a knowledge buffer into an executable skill
; ==============================================================================
GCF_KnowledgeToSkill PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 32
    .ALLOCSTACK 32
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState
    mov     rsi, rdx                 ; rsi = skill_buf
    mov     r12d, r8d                ; r12d = skillLen

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args_k

    test    rsi, rsi
    jz      @@fail_args_k
    test    r12d, r12d
    jz      @@fail_args_k

    mov     rsi, QWORD PTR [rbx + 30h] ; pSkillTable
    test    rsi, rsi
    jz      @@fail_state_k

    mov     eax, DWORD PTR [rbx + 54h] ; skill_count
    cmp     eax, GCF_CAP_SKILLS
    jae     @@fail_capacity_k

    ; skill_id = current count
    mov     ecx, eax

    ; Write skill record
    mov     rdi, rsi
    imul    rcx, rax, 48
    add     rdi, rcx

    xor     rax, rax
    mov     rcx, 48 / 8
    rep     stosq

    mov     DWORD PTR [rdi], ecx               ; skill_id
    mov     DWORD PTR [rdi + 4], 0               ; concept_id = 0 (buffer-based)
    mov     WORD PTR [rdi + 8], GCF_SKILL_KIND_TRANSFORM ; skill_kind
    mov     WORD PTR [rdi + 10], 4000h           ; reliability_q16
    mov     DWORD PTR [rdi + 12], 0              ; invocation_count
    mov     DWORD PTR [rdi + 16], 0              ; success_count
    mov     QWORD PTR [rdi + 24], 0              ; last_invocation
    mov     DWORD PTR [rdi + 32], 0              ; skill_name_offset
    mov     DWORD PTR [rdi + 36], r12d           ; skill_name_length
    mov     DWORD PTR [rdi + 40], 0              ; provenance_id
    mov     DWORD PTR [rdi + 44], 0              ; reserved

    inc     DWORD PTR [rbx + 54h]         ; increment skill count

    mov     eax, ecx                 ; return skill_id
    jmp     @@done_skill_k

@@fail_args_k:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_skill_k

@@fail_state_k:
    mov     eax, GCF_ERR_STATE
    jmp     @@done_skill_k

@@fail_capacity_k:
    mov     eax, GCF_ERR_CAPACITY
    jmp     @@done_skill_k

@@done_skill_k:
    add     rsp, 32
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GCF_KnowledgeToSkill ENDP

END

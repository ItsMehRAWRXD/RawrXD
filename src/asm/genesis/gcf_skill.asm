; gcf_skill.asm - DS016/DS017 skills
; Pure x64 MASM | Zero-CRT | Kernel32 only

INCLUDE genesis_gcf.inc
OPTION CASEMAP:NONE

EXTERNDEF GenesisDictIntern:PROC
EXTERNDEF GCF_FindNovelty:PROC

.CODE

; GCF_AcquireSkill(pState, concept_id) -> skill_id
GCF_ENTER GCF_AcquireSkill
cmp     esi, 1024
    jae     GCF_AcquireSkill_fail
    mov     r13, [rbx].GCF_STATE.pSkillTable
    xor     ecx, ecx
as_find:
    cmp     ecx, [rbx].GCF_STATE.skill_count
    jae     as_new
    cmp     [r13].GCF_SKILL_REC.concept_id, esi
    je      as_have
    add     r13, SIZEOF GCF_SKILL_REC
    inc     ecx
    jmp     as_find
as_have:
    mov     eax, ecx
    jmp     GCF_AcquireSkill_done
as_new:
    cmp     ecx, GCF_CAP_SKILLS
    jae     GCF_AcquireSkill_fail
    mov     [r13].GCF_SKILL_REC.skill_id, ecx
    mov     [r13].GCF_SKILL_REC.concept_id, esi
    mov     WORD PTR [r13].GCF_SKILL_REC.skill_kind, 2
    mov     WORD PTR [r13].GCF_SKILL_REC.reliability_q16, CONF_MEDIUM
    inc     DWORD PTR [rbx].GCF_STATE.skill_count
    mov     eax, ecx
GCF_LEAVE GCF_AcquireSkill

; GCF_KnowledgeToSkill(pState, name, len) -> skill_id
GCF_ENTER GCF_KnowledgeToSkill
GCF_CORE GCF_KnowledgeToSkill, rcx
    test    rsi, rsi
    jz      GCF_KnowledgeToSkill_fail
    test    edi, edi
    jz      GCF_KnowledgeToSkill_fail
    mov     rdx, rsi
    mov     r8d, edi
    call    GenesisDictIntern
    cmp     rax, -1
    je      GCF_KnowledgeToSkill_fail
    mov     rcx, rbx
    mov     edx, eax
    call    GCF_AcquireSkill
    cmp     eax, GCF_FAIL
    je      GCF_KnowledgeToSkill_fail
    mov     r14d, eax
    imul    r13, r14, SIZEOF GCF_SKILL_REC
    add     r13, [rbx].GCF_STATE.pSkillTable
    mov     ecx, [rbx].GCF_STATE.lexicon_used
    mov     edx, edi
    lea     rax, [rcx + rdx + 1]
    cmp     rax, GCF_CAP_LEXICON
    ja      GCF_KnowledgeToSkill_fail
    mov     [rbx].GCF_STATE.lexicon_used, eax
    mov     [r13].GCF_SKILL_REC.skill_name_offset, ecx
    mov     [r13].GCF_SKILL_REC.skill_name_length, edx
    mov     rdi, [rbx].GCF_STATE.pLexicon
    add     rdi, rcx
    mov     ecx, edx
    rep     movsb
    mov     WORD PTR [r13].GCF_SKILL_REC.skill_kind, 1
    inc     DWORD PTR [r13].GCF_SKILL_REC.invocation_count
    mov     eax, r14d
GCF_LEAVE GCF_KnowledgeToSkill

END

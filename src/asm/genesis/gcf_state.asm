INCLUDE genesis_gcf.inc
OPTION CASEMAP:NONE

EXTERNDEF VirtualAlloc:PROC
EXTERNDEF VirtualFree:PROC

PUBLIC GCF_StateSize
PUBLIC GCF_StateInit
PUBLIC GCF_StateDestroy
PUBLIC GCF_AllocArena
PUBLIC GCF_FreeArena
PUBLIC GCF_StateValidate

MEM_COMMIT      EQU 1000h
MEM_RESERVE     EQU 2000h
MEM_RELEASE     EQU 8000h
PAGE_READWRITE  EQU 04h

.CODE

GCF_StateSize PROC
    mov eax, SIZEOF GCF_STATE
    ret
GCF_StateSize ENDP

GCF_AllocArena PROC
    ; RCX = byte count, RAX = allocated zeroed arena or NULL.
    test rcx, rcx
    jz  short alloc_fail
    mov rdx, rcx
    xor ecx, ecx
    mov r8d, MEM_RESERVE or MEM_COMMIT
    mov r9d, PAGE_READWRITE
    jmp VirtualAlloc
alloc_fail:
    xor eax, eax
    ret
GCF_AllocArena ENDP

GCF_FreeArena PROC
    ; RCX = arena, safe for NULL.
    sub rsp, 20h
    test rcx, rcx
    jz  short free_done
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
free_done:
    add rsp, 20h
    ret
GCF_FreeArena ENDP

GCF_StateDestroy PROC FRAME
    push rbx
    push rdi
    .PUSHREG rbx
    .PUSHREG rdi
    sub rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG
    test rcx, rcx
    jz short destroy_done
    mov rbx, rcx
    mov rcx, [rbx].GCF_STATE.pLexicon
    call GCF_FreeArena
    mov rcx, [rbx].GCF_STATE.pBudget
    call GCF_FreeArena
    mov rcx, [rbx].GCF_STATE.pSkillTable
    call GCF_FreeArena
    mov rcx, [rbx].GCF_STATE.pHypothesisTable
    call GCF_FreeArena
    mov rcx, [rbx].GCF_STATE.pGapTable
    call GCF_FreeArena
    mov rcx, [rbx].GCF_STATE.pNoveltyTable
    call GCF_FreeArena
    mov rcx, [rbx].GCF_STATE.pSrcTable
    call GCF_FreeArena
    xor eax, eax
    mov ecx, SIZEOF GCF_STATE
    mov rdi, rbx
    xor eax, eax
    rep stosb
destroy_done:
    xor eax, eax
    add rsp, 20h
    pop rdi
    pop rbx
    ret
GCF_StateDestroy ENDP

GCF_StateValidate PROC
    test rcx, rcx
    jz short validate_fail
    cmp dword ptr [rcx].GCF_STATE.magic, GCF_MAGIC
    jne short validate_fail
    cmp dword ptr [rcx].GCF_STATE.version, GCF_VERSION
    jne short validate_fail
    cmp qword ptr [rcx].GCF_STATE.pSrcTable, 0
    je short validate_fail
    cmp qword ptr [rcx].GCF_STATE.pNoveltyTable, 0
    je short validate_fail
    cmp qword ptr [rcx].GCF_STATE.pGapTable, 0
    je short validate_fail
    cmp qword ptr [rcx].GCF_STATE.pHypothesisTable, 0
    je short validate_fail
    cmp qword ptr [rcx].GCF_STATE.pSkillTable, 0
    je short validate_fail
    cmp qword ptr [rcx].GCF_STATE.pBudget, 0
    je short validate_fail
    cmp qword ptr [rcx].GCF_STATE.pLexicon, 0
    je short validate_fail
    mov eax, 1
    ret
validate_fail:
    xor eax, eax
    ret
GCF_StateValidate ENDP

GCF_StateInit PROC FRAME
    push rbx
    push rsi
    push rdi
    .PUSHREG rbx
    .PUSHREG rsi
    .PUSHREG rdi
    sub rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG
    test rcx, rcx
    jz init_bad
    mov rbx, rcx
    mov rdi, rbx
    xor eax, eax
    mov ecx, SIZEOF GCF_STATE
    rep stosb
    mov dword ptr [rbx].GCF_STATE.magic, GCF_MAGIC
    mov dword ptr [rbx].GCF_STATE.version, GCF_VERSION

    mov ecx, GCF_CAP_SOURCES
    imul rcx, SIZEOF GCF_SRC_REC
    call GCF_AllocArena
    test rax, rax
    jz init_rollback
    mov [rbx].GCF_STATE.pSrcTable, rax

    mov ecx, GCF_CAP_NOVELTY
    imul rcx, SIZEOF GCF_NOVELTY_REC
    call GCF_AllocArena
    test rax, rax
    jz init_rollback
    mov [rbx].GCF_STATE.pNoveltyTable, rax

    mov ecx, GCF_CAP_GAPS
    imul rcx, SIZEOF GCF_GAP_REC
    call GCF_AllocArena
    test rax, rax
    jz init_rollback
    mov [rbx].GCF_STATE.pGapTable, rax

    mov ecx, GCF_CAP_HYPOTHESES
    imul rcx, SIZEOF GCF_HYPOTHESIS_REC
    call GCF_AllocArena
    test rax, rax
    jz init_rollback
    mov [rbx].GCF_STATE.pHypothesisTable, rax

    mov ecx, GCF_CAP_SKILLS
    imul rcx, SIZEOF GCF_SKILL_REC
    call GCF_AllocArena
    test rax, rax
    jz init_rollback
    mov [rbx].GCF_STATE.pSkillTable, rax

    mov ecx, SIZEOF GCF_BUDGET_REC
    call GCF_AllocArena
    test rax, rax
    jz init_rollback
    mov [rbx].GCF_STATE.pBudget, rax

    mov ecx, GCF_CAP_LEXICON
    call GCF_AllocArena
    test rax, rax
    jz init_rollback
    mov [rbx].GCF_STATE.pLexicon, rax
    mov rax, [rbx].GCF_STATE.pBudget
    mov dword ptr [rax].GCF_BUDGET_REC.budget_mb, GCF_BUDGET_MB
    mov dword ptr [rbx].GCF_STATE.state_flags, GCF_FLAG_TEACHERLESS_MODE
    xor eax, eax
    add rsp, 20h
    pop rdi
    pop rsi
    pop rbx
    ret

init_rollback:
    mov rcx, rbx
    call GCF_StateDestroy
    mov eax, GCF_ERR_OOM
    add rsp, 20h
    pop rdi
    pop rsi
    pop rbx
    ret
init_bad:
    mov eax, GCF_ERR_ARGS
    add rsp, 20h
    pop rdi
    pop rsi
    pop rbx
    ret
GCF_StateInit ENDP
END

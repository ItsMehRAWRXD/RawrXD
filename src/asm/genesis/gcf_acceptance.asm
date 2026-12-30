; gcf_acceptance.asm - DS001-DS020 GCF acceptance gates
; Each gate checks an exact expected result. Gates run in order on one state.

INCLUDE genesis_gcf.inc
OPTION CASEMAP:NONE

EXTERNDEF GenesisDictIntern:PROC
EXTERNDEF GCF_RegisterSource:PROC
EXTERNDEF PrintA:PROC
EXTERNDEF PrintU32:PROC
EXTERNDEF GetStdHandle:PROC

.CONST
szDoc   DB "alpha beta gamma alpha"
szDocLen EQU $ - szDoc
szAlpha DB "alpha"
szBeta  DB "beta"
szEval  DB "alpha omega"
szEvalLen EQU $ - szEval
szPass  DB "[GCF] PASS ", 0
szFail  DB "[GCF] FAIL ", 0
szNl    DB 13, 10, 0
ALIGN 8
g_Gates LABEL QWORD
    DQ gate1
    DQ gate2
    DQ gate3
    DQ gate4
    DQ gate5
    DQ gate6
    DQ gate7
    DQ gate8
    DQ gate9
    DQ gate10
    DQ gate11
    DQ gate12
    DQ gate13
    DQ gate14
    DQ gate15
    DQ gate16
    DQ gate17
    DQ gate18
    DQ gate19
    DQ gate20

.DATA?
g_Src DD ?
g_A DD ?
g_B DD ?
g_H DD ?

.CODE

; GCF_AcceptanceRunGate(RCX = pState, EDX = gate_id) -> GCF_GATE_PASS / GCF_GATE_FAIL
GCF_ENTER GCF_AcceptanceRunGate
    cmp     esi, 1
    jb      fail
    cmp     esi, GCF_GATE_COUNT
    ja      fail
    cmp     QWORD PTR [rbx].GCF_STATE.pCtx, 0
    je      fail
    lea     rax, g_Gates
    jmp     QWORD PTR [rax + rsi*8 - 8]
gate1::
    mov rcx, rbx
    xor edx, edx
    call GCF_StreamOpen
    cmp eax, GCF_ERR_ARGS
    jne fail
    mov rcx, rbx
    lea rdx, szDoc
    mov r8d, szDocLen
    call GCF_RegisterSource
    cmp eax, GCF_FAIL
    je fail
    mov [g_Src], eax
    mov rcx, rbx
    mov edx, eax
    call GCF_StreamRead
    cmp eax, 1
    jne fail
    jmp     pass
gate2::
    mov rcx, [rbx].GCF_STATE.pCtx
    lea rdx, szAlpha
    mov r8d, 5
    call GenesisDictIntern
    mov [g_A], eax
    mov rcx, rbx
    mov edx, eax
    call GCF_IsNovel
    cmp eax, 1
    jne fail
    mov rcx, [rbx].GCF_STATE.pCtx
    lea rdx, szBeta
    mov r8d, 4
    call GenesisDictIntern
    mov [g_B], eax
    jmp     pass
gate3::
    mov rcx, rbx
    lea rdx, szDoc
    mov r8d, szDocLen
    call GCF_ExtractConcepts
    cmp eax, 4
    jne fail
    mov rcx, rbx
    mov edx, [g_A]
    call GCF_Deduplicate
    cmp eax, 1
    jne fail
    mov rcx, rbx
    mov edx, [g_A]
    call GCF_NoveltyScore
    cmp eax, GCF_Q_FULL
    jae fail
    jmp     pass
gate4::
    mov rcx, rbx
    mov edx, [g_A]
    lea r8, [rsp + GCF_SCRATCH]
    mov r9d, 8
    call GCF_FindAssociations
    cmp eax, 1
    jb fail
    cmp eax, GCF_FAIL
    je fail
    jmp     pass
gate5::
    mov rcx, rbx
    mov edx, [g_A]
    mov r8d, REL_CAUSES
    call GCF_IdentifyGap
    cmp eax, GCF_FAIL
    je fail
    mov rcx, rbx
    mov edx, eax
    call GCF_GapScore
    cmp eax, GCF_Q_FULL
    jae fail
    jmp     pass
gate6::
    mov rcx, rbx
    call GCF_SelectNextSource
    cmp eax, [g_Src]
    jne fail
    jmp     pass
gate7::
    mov rcx, rbx
    mov edx, [g_B]
    mov r8d, [g_A]
    call GCF_AssociateCrossDomain
    cmp eax, GCF_FAIL
    je fail
    mov rcx, rbx
    mov edx, [g_B]
    lea r8, [rsp + GCF_SCRATCH]
    mov r9d, 8
    call GCF_FindAssociations
    cmp eax, 2
    jb fail
    jmp     pass
gate8::
    mov rcx, rbx
    lea rdx, szAlpha
    mov r8d, 5
    call GCF_AbstractPattern
    cmp eax, [g_A]
    jne fail
    mov rcx, rbx
    mov edx, eax
    call GCF_ExtractPattern
    cmp eax, GCF_FAIL
    je fail
    jmp     pass
gate9::
    mov rcx, rbx
    mov edx, [g_A]
    mov r8d, REL_CONTRADICTS
    mov r9d, [g_B]
    call GCF_GenerateHypothesis
    mov [g_H], eax
    mov rcx, rbx
    mov edx, [g_A]
    mov r8d, [g_B]
    call GCF_DetectContradiction
    cmp eax, 1
    jne fail
    mov rcx, rbx
    mov edx, [g_H]
    call GCF_ContradictionScore
    cmp eax, CONF_MEDIUM
    jne fail
    jmp     pass
gate10::
    mov rcx, rbx
    mov edx, [g_Src]
    call GCF_ReliabilityScore
    cmp eax, CONF_MEDIUM
    jne fail
    mov rcx, rbx
    mov edx, [g_Src]
    call GCF_SourceWeight
    test eax, eax
    jz fail
    cmp eax, CONF_MEDIUM
    ja fail
    jmp     pass
gate11::
    mov rcx, rbx
    mov edx, [g_A]
    mov r8d, EVID_OBSERVED
    call GCF_ReviseBelief
    cmp eax, CONF_LOW + 2000h
    jne fail
    mov rcx, rbx
    mov edx, [g_H]
    xor r8d, r8d
    call GCF_BeliefUpdate
    cmp eax, EPI_REFUTED
    jne fail
    jmp     pass
gate12::
    mov rcx, rbx
    call GCF_ConsolidateMemory
    cmp eax, 3
    jne fail
    jmp     pass
gate13::
    mov rcx, rbx
    mov edx, [g_A]
    mov r8d, REL_CONTRADICTS
    mov r9d, [g_B]
    call GCF_GenerateHypothesis
    mov rcx, rbx
    call GCF_EliminateRedundancy
    cmp eax, 1
    jne fail
    jmp     pass
gate14::
    mov rcx, rbx
    mov edx, [g_A]
    mov r8d, REL_CAUSES
    mov r9d, [g_B]
    call GCF_GenerateHypothesis
    cmp eax, 1
    jne fail
    mov [g_H], eax
    jmp     pass
gate15::
    mov rcx, rbx
    mov edx, [g_H]
    call GCF_VerifyHypothesis
    cmp eax, 1
    jne fail
    jmp     pass
gate16::
    mov rcx, rbx
    mov edx, [g_A]
    call GCF_AcquireSkill
    cmp eax, 0
    jne fail
    mov rcx, rbx
    mov edx, [g_A]
    call GCF_AcquireSkill
    cmp eax, 0
    jne fail
    jmp     pass
gate17::
    mov rcx, rbx
    lea rdx, szBeta
    mov r8d, 4
    call GCF_KnowledgeToSkill
    cmp eax, 1
    jne fail
    jmp     pass
gate18::
    mov rcx, rbx
    mov edx, 1
    call GCF_BudgetCheck
    cmp eax, 1
    jne fail
    mov rcx, rbx
    mov edx, GCF_BUDGET_MB + 1
    call GCF_BudgetCheck
    test eax, eax
    jnz fail
    mov rcx, rbx
    call GCF_BudgetRemaining
    cmp eax, GCF_BUDGET_MB
    jne fail
    jmp     pass
gate19::
    mov rcx, rbx
    call GCF_MeasureImprovement
    cmp eax, 3
    jne fail
    mov rcx, rbx
    mov edx, 4
    call GCF_DispatchLoop
    cmp eax, 1
    jne fail
    jmp     pass
gate20::
    mov rcx, rbx
    lea rdx, szEval
    mov r8d, szEvalLen
    call GCF_EvaluateCapability
    cmp eax, GCF_Q_FULL / 2
    jne fail
    jmp     pass
pass:
    mov     eax, GCF_GATE_PASS
    jmp     GCF_AcceptanceRunGate_done
fail:
    mov     eax, GCF_GATE_FAIL
GCF_LEAVE GCF_AcceptanceRunGate

; GCF_AcceptanceRunAll(RCX = pState) -> number of gates passed
GCF_ENTER GCF_AcceptanceRunAll
    mov     ecx, -11
    call    GetStdHandle
    mov     r14, rax
    xor     r13d, r13d
    mov     r15d, 1
all_loop:
    mov     rcx, rbx
    mov     edx, r15d
    call    GCF_AcceptanceRunGate
    lea     rdx, szFail
    cmp     eax, GCF_GATE_PASS
    jne     all_say
    inc     r13d
    lea     rdx, szPass
all_say:
    mov     rcx, r14
    call    PrintA
    mov     ecx, r15d
    call    PrintU32
    mov     rcx, r14
    lea     rdx, szNl
    call    PrintA
    inc     r15d
    cmp     r15d, GCF_GATE_COUNT
    jbe     all_loop
    mov     eax, r13d
GCF_LEAVE GCF_AcceptanceRunAll

END

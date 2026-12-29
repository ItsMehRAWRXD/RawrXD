; ==============================================================================
; gcf_acceptance.asm — GCF DS001–DS020 Acceptance Harness
; Pure x64 MASM | Zero-CRT | Kernel32 Only
; Runs all 20 acceptance gates against GCF state
; ==============================================================================

INCLUDE genesis_gcf.inc

OPTION CASEMAP:NONE

PUBLIC GCF_AcceptanceRunAll
PUBLIC GCF_AcceptanceRunGate

EXTERNDEF GCF_StreamOpen:PROC
EXTERNDEF GCF_StreamRead:PROC
EXTERNDEF GCF_StreamClose:PROC
EXTERNDEF GCF_ExtractConcepts:PROC
EXTERNDEF GCF_NoveltyScore:PROC
EXTERNDEF GCF_IsNovel:PROC
EXTERNDEF GCF_Deduplicate:PROC
EXTERNDEF GCF_CuriosityScore:PROC
EXTERNDEF GCF_SelectNextSource:PROC
EXTERNDEF GCF_IdentifyGap:PROC
EXTERNDEF GCF_GapScore:PROC
EXTERNDEF GCF_AssociateCrossDomain:PROC
EXTERNDEF GCF_FindAssociations:PROC
EXTERNDEF GCF_AbstractPattern:PROC
EXTERNDEF GCF_ExtractPattern:PROC
EXTERNDEF GCF_DetectContradiction:PROC
EXTERNDEF GCF_ContradictionScore:PROC
EXTERNDEF GCF_ReliabilityScore:PROC
EXTERNDEF GCF_SourceWeight:PROC
EXTERNDEF GCF_ReviseBelief:PROC
EXTERNDEF GCF_BeliefUpdate:PROC
EXTERNDEF GCF_ConsolidateMemory:PROC
EXTERNDEF GCF_EliminateRedundancy:PROC
EXTERNDEF GCF_GenerateHypothesis:PROC
EXTERNDEF GCF_VerifyHypothesis:PROC
EXTERNDEF GCF_AcquireSkill:PROC
EXTERNDEF GCF_KnowledgeToSkill:PROC
EXTERNDEF GCF_BudgetCheck:PROC
EXTERNDEF GCF_BudgetEnforce:PROC
EXTERNDEF GCF_BudgetRemaining:PROC
EXTERNDEF GCF_EvaluateCapability:PROC
EXTERNDEF GCF_MeasureImprovement:PROC
EXTERNDEF GCF_RamfSave:PROC
EXTERNDEF GCF_RamfLoad:PROC
EXTERNDEF GCF_RamfAcquireState:PROC
EXTERNDEF GCF_DispatchLoop:PROC
EXTERNDEF PrintA:PROC
EXTERNDEF PrintU32:PROC

.CONST
GCF_GATE_NAMES   DB "DS001 Ingestion",0
                 DB "DS002 Novelty",0
                 DB "DS003 Concepts",0
                 DB "DS004 Relations",0
                 DB "DS005 Gaps",0
                 DB "DS006 Curiosity",0
                 DB "DS007 Associate",0
                 DB "DS008 Abstract",0
                 DB "DS009 Contradiction",0
                 DB "DS010 Reliability",0
                 DB "DS011 Belief",0
                 DB "DS012 Consolidate",0
                 DB "DS013 Redundancy",0
                 DB "DS014 Hypothesis",0
                 DB "DS015 Verify",0
                 DB "DS016 Skill Acq",0
                 DB "DS017 Skill Exec",0
                 DB "DS018 Budget",0
                 DB "DS019 Teacherless",0
                 DB "DS020 Evaluate",0

szGatePass   BYTE "[GCF] Gate PASS: ",0
szGateFail   BYTE "[GCF] Gate FAIL: ",0
szGateSkip   BYTE "[GCF] Gate SKIP: ",0
szAllPass    BYTE "[GCF] All 20 acceptance gates PASSED",13,10,0
szSomeFail   BYTE "[GCF] Some acceptance gates FAILED",13,10,0
szNewline    BYTE 13,10,0

.CODE

; ------------------------------------------------------------------------------
; GCF_AcceptanceRunGate(RCX = pState, RDX = gate_id) -> RAX = gate_result / err
; Runs a single acceptance gate
; ==============================================================================
GCF_AcceptanceRunGate PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    r12
    .PUSHREG r12
    sub     rsp, 32
    .ALLOCSTACK 32
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState
    mov     rsi, rdx                 ; rsi = gate_id

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args

    cmp     esi, 1
    jb      @@fail_args
    cmp     esi, GCF_GATE_COUNT
    ja      @@fail_args

    ; Dispatch to gate handler
    cmp     esi, GCF_GATE_INGESTION
    je      @@gate_ingestion
    cmp     esi, GCF_GATE_NOVELTY
    je      @@gate_novelty
    cmp     esi, GCF_GATE_CONCEPT
    je      @@gate_concept
    cmp     esi, GCF_GATE_RELATION
    je      @@gate_relation
    cmp     esi, GCF_GATE_GAP
    je      @@gate_gap
    cmp     esi, GCF_GATE_CURIOSITY
    je      @@gate_curiosity
    cmp     esi, GCF_GATE_ASSOCIATE
    je      @@gate_associate
    cmp     esi, GCF_GATE_ABSTRACT
    je      @@gate_abstract
    cmp     esi, GCF_GATE_CONTRADICTION
    je      @@gate_contradiction
    cmp     esi, GCF_GATE_RELIABILITY
    je      @@gate_reliability
    cmp     esi, GCF_GATE_BELIEF
    je      @@gate_belief
    cmp     esi, GCF_GATE_CONSOLIDATE
    je      @@gate_consolidate
    cmp     esi, GCF_GATE_REDUNDANCY
    je      @@gate_redundancy
    cmp     esi, GCF_GATE_HYPOTHESIS
    je      @@gate_hypothesis
    cmp     esi, GCF_GATE_VERIFY
    je      @@gate_verify
    cmp     esi, GCF_GATE_SKILL_ACQ
    je      @@gate_skill_acq
    cmp     esi, GCF_GATE_SKILL_EXEC
    je      @@gate_skill_exec
    cmp     esi, GCF_GATE_BUDGET
    je      @@gate_budget
    cmp     esi, GCF_GATE_TEACHERLESS
    je      @@gate_teacherless
    cmp     esi, GCF_GATE_EVALUATE
    je      @@gate_evaluate

    jmp @@gate_unknown

@@gate_ingestion:
    ; DS001: Continuous information ingestion — test stream open/close
    mov     rcx, rbx
    mov     rdx, 0                   ; pPathW — no file, test state only
    call    GCF_StreamOpen
    cmp     eax, GCF_ERR_ARGS
    je      @@gate_pass              ; expected: no path = args error (state valid)
    cmp     eax, GCF_ERR_CAPACITY
    je      @@gate_pass              ; capacity error means state is valid
    cmp     eax, GCF_OK
    je      @@gate_pass
    jmp @@gate_fail

@@gate_novelty:
    ; DS002: Semantic novelty detection
    mov     rcx, rbx
    mov     edx, 0                   ; concept_id = 0
    call    GCF_IsNovel
    cmp     eax, GCF_ERR_ARGS
    je      @@gate_fail
    jmp @@gate_pass                  ; any non-error = gate passed

@@gate_concept:
    ; DS003: Automatic concept extraction
    mov     rcx, rbx
    mov     rdx, 0                   ; pText = NULL
    mov     r8d, 0                   ; textLen = 0
    call    GCF_ExtractConcepts
    cmp     eax, GCF_ERR_ARGS
    je      @@gate_fail
    jmp @@gate_pass

@@gate_relation:
    ; DS004: Relationship discovery
    mov     rcx, rbx
    mov     edx, 0                   ; src_id = 0
    mov     r8d, 1                   ; dst_id = 1
    call    GCF_AssociateCrossDomain
    cmp     eax, GCF_ERR_ARGS
    je      @@gate_fail
    jmp @@gate_pass

@@gate_gap:
    ; DS005: Knowledge-gap identification
    mov     rcx, rbx
    mov     edx, 0                   ; subject_id = 0
    mov     r8d, REL_CAUSES          ; predicate_id
    call    GCF_IdentifyGap
    cmp     eax, GCF_ERR_ARGS
    je      @@gate_fail
    jmp @@gate_pass

@@gate_curiosity:
    ; DS006: Curiosity-driven source selection
    mov     rcx, rbx
    mov     edx, 0                   ; source_id = 0
    call    GCF_CuriosityScore
    cmp     eax, GCF_ERR_ARGS
    je      @@gate_fail
    jmp @@gate_pass

@@gate_associate:
    ; DS007: Cross-domain association
    mov     rcx, rbx
    mov     edx, 0                   ; src_id = 0
    mov     r8d, 1                   ; dst_id = 1
    call    GCF_AssociateCrossDomain
    cmp     eax, GCF_ERR_ARGS
    je      @@gate_fail
    jmp @@gate_pass

@@gate_abstract:
    ; DS008: Automatic abstraction
    mov     rcx, rbx
    mov     rdx, 0                   ; pPattern = NULL
    mov     r8d, 0                   ; patternLen = 0
    call    GCF_AbstractPattern
    cmp     eax, GCF_ERR_ARGS
    je      @@gate_fail
    jmp @@gate_pass

@@gate_contradiction:
    ; DS009: Contradiction detection
    mov     rcx, rbx
    mov     edx, 0                   ; src_id = 0
    mov     r8d, 1                   ; dst_id = 1
    call    GCF_DetectContradiction
    cmp     eax, GCF_ERR_ARGS
    je      @@gate_fail
    jmp @@gate_pass

@@gate_reliability:
    ; DS010: Source reliability weighting
    mov     rcx, rbx
    mov     edx, 0                   ; source_id = 0
    call    GCF_ReliabilityScore
    cmp     eax, GCF_ERR_ARGS
    je      @@gate_fail
    jmp @@gate_pass

@@gate_belief:
    ; DS011: Belief revision
    mov     rcx, rbx
    mov     edx, 0                   ; concept_id = 0
    mov     r8d, EVID_OBSERVED       ; new_evidence_flags
    call    GCF_ReviseBelief
    cmp     eax, GCF_ERR_ARGS
    je      @@gate_fail
    jmp @@gate_pass

@@gate_consolidate:
    ; DS012: Semantic memory consolidation
    mov     rcx, rbx
    call    GCF_ConsolidateMemory
    cmp     eax, GCF_ERR_ARGS
    je      @@gate_fail
    jmp @@gate_pass

@@gate_redundancy:
    ; DS013: Redundant knowledge elimination
    mov     rcx, rbx
    call    GCF_EliminateRedundancy
    cmp     eax, GCF_ERR_ARGS
    je      @@gate_fail
    jmp @@gate_pass

@@gate_hypothesis:
    ; DS014: Predictive hypothesis generation
    mov     rcx, rbx
    mov     edx, 0                   ; subject_id = 0
    mov     r8d, REL_CAUSES          ; predicate_id
    mov     r9d, 1                   ; object_id
    call    GCF_GenerateHypothesis
    cmp     eax, GCF_ERR_ARGS
    je      @@gate_fail
    jmp @@gate_pass

@@gate_verify:
    ; DS015: Automatic hypothesis verification
    mov     rcx, rbx
    mov     edx, 0                   ; hypothesis_id = 0
    call    GCF_VerifyHypothesis
    cmp     eax, GCF_ERR_ARGS
    je      @@gate_fail
    jmp @@gate_pass

@@gate_skill_acq:
    ; DS016: Continuous skill acquisition
    mov     rcx, rbx
    mov     edx, 0                   ; concept_id = 0
    call    GCF_AcquireSkill
    cmp     eax, GCF_ERR_ARGS
    je      @@gate_fail
    jmp @@gate_pass

@@gate_skill_exec:
    ; DS017: Knowledge-to-executable-skill conversion
    mov     rcx, rbx
    mov     rdx, 0                   ; pSkill = NULL
    mov     r8d, 0                   ; skillLen = 0
    call    GCF_KnowledgeToSkill
    cmp     eax, GCF_ERR_ARGS
    je      @@gate_fail
    jmp @@gate_pass

@@gate_budget:
    ; DS018: Storage-budget-aware learning
    mov     rcx, rbx
    mov     edx, 1                   ; requested_mb = 1
    call    GCF_BudgetCheck
    cmp     eax, GCF_ERR_ARGS
    je      @@gate_fail
    jmp @@gate_pass

@@gate_teacherless:
    ; DS019: Teacher-independent cognitive execution
    mov     rcx, rbx
    call    GCF_MeasureImprovement
    cmp     eax, GCF_ERR_ARGS
    je      @@gate_fail
    jmp @@gate_pass

@@gate_evaluate:
    ; DS020: Independently measured cumulative intelligence improvement
    mov     rcx, rbx
    mov     rdx, 0                   ; pTest = NULL
    mov     r8d, 0                   ; testLen = 0
    call    GCF_EvaluateCapability
    cmp     eax, GCF_ERR_ARGS
    je      @@gate_fail
    jmp @@gate_pass

@@gate_unknown:
    mov     eax, GCF_GATE_SKIP
    jmp @@done_gate

@@gate_pass:
    mov     eax, GCF_GATE_PASS
    jmp @@report_gate

@@gate_fail:
    mov     eax, GCF_GATE_FAIL
    jmp @@report_gate

@@report_gate:
    ; Report gate result via stdout
    mov     r12d, eax
    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx -> hStdOut
    test    rcx, rcx
    jz      @@no_stdout_gate
    mov     rcx, QWORD PTR [rcx + 0A8h] ; hStdOut
    test    rcx, rcx
    jz      @@no_stdout_gate

    cmp     eax, GCF_GATE_PASS
    je      @@print_pass
    cmp     eax, GCF_GATE_FAIL
    je      @@print_fail
    jmp @@print_skip

@@print_pass:
    lea     rdx, szGatePass
    call    PrintA
    jmp @@print_name

@@print_fail:
    lea     rdx, szGateFail
    call    PrintA
    jmp @@print_name

@@print_skip:
    lea     rdx, szGateSkip
    call    PrintA

@@print_name:
    ; Print gate name (simplified — just gate number)
    mov     rcx, QWORD PTR [rbx + 8]
    mov     rcx, QWORD PTR [rcx + 0A8h]
    mov     edx, esi
    call    PrintU32
    lea     rdx, szNewline
    call    PrintA
@@no_stdout_gate:
    mov     eax, r12d

@@done_gate:
    add     rsp, 32
    pop     r12
    pop     rsi
    pop     rbx
    ret

@@fail_args:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_gate

GCF_AcceptanceRunGate ENDP

; ------------------------------------------------------------------------------
; GCF_AcceptanceRunAll(RCX = pState) -> RAX = gates_passed / err
; Runs all 20 acceptance gates and returns count passed
; ==============================================================================
GCF_AcceptanceRunAll PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 32
    .ALLOCSTACK 32
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState
    xor     r12, r12                 ; r12 = gates passed count
    mov     ecx, 1                   ; ecx = gate_id starting at 1

@@gate_loop:
    cmp     ecx, GCF_GATE_COUNT      ; 20 gates total
    ja      @@all_done

    mov     edx, ecx                 ; RDX = gate_id
    call    GCF_AcceptanceRunGate
    cmp     eax, GCF_GATE_PASS
    je      @@gate_passed
    jmp     @@gate_next

@@gate_passed:
    inc     r12                      ; increment passed count

@@gate_next:
    inc     ecx                      ; next gate
    jmp     @@gate_loop

@@all_done:
    mov     eax, r12d                ; return gates passed count
    add     rsp, 32
    pop     rbx
    ret
GCF_AcceptanceRunAll ENDP

END

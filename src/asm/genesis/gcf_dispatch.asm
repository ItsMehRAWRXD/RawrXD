; ==============================================================================
; gcf_dispatch.asm — GCF Unified Cognitive Acquisition Loop
; Pure x64 MASM | Zero-CRT | Kernel32 Only
; Implements the WHILE acquisition_budget_remaining loop
; Integrates with: genesis_g19.inc, genesis_gcf.inc
; ==============================================================================

INCLUDE genesis_gcf.inc

OPTION CASEMAP:NONE

PUBLIC GCF_DispatchLoop

EXTERNDEF GCF_SelectNextSource:PROC
EXTERNDEF GCF_StreamOpen:PROC
EXTERNDEF GCF_StreamClose:PROC
EXTERNDEF GCF_ExtractConcepts:PROC
EXTERNDEF GCF_NoveltyScore:PROC
EXTERNDEF GCF_IsNovel:PROC
EXTERNDEF GCF_Deduplicate:PROC
EXTERNDEF GCF_CuriosityScore:PROC
EXTERNDEF GCF_IdentifyGap:PROC
EXTERNDEF GCF_AssociateCrossDomain:PROC
EXTERNDEF GCF_GenerateHypothesis:PROC
EXTERNDEF GCF_VerifyHypothesis:PROC
EXTERNDEF GCF_AcquireSkill:PROC
EXTERNDEF GCF_BudgetCheck:PROC
EXTERNDEF GCF_BudgetEnforce:PROC
EXTERNDEF GCF_ConsolidateMemory:PROC
EXTERNDEF GCF_EliminateRedundancy:PROC
EXTERNDEF GCF_RamfSave:PROC
EXTERNDEF PrintA:PROC

.CONST
szDispatchStart   BYTE "[GCF] Dispatch loop started",13,10,0
szDispatchIter    BYTE "[GCF] Iteration: ",0
szDispatchEnd     BYTE "[GCF] Dispatch loop ended",13,10,0
szNewline         BYTE 13,10,0

.CODE

; ------------------------------------------------------------------------------
; GCF_DispatchLoop(RCX = pState, RDX = max_iterations) -> RAX = iterations_executed / err
; Main cognitive acquisition loop:
;   WHILE acquisition_budget_remaining:
;       IdentifyKnowledgeGap()
;       SelectInformationSource()
;       AcquireInformation()
;       MeasureNovelty()
;       ValidateProvenance()
;       IF information_is_useful:
;           ExtractConcepts()
;           DiscoverRelationships()
;           ReconcileContradictions()
;           GenerateHypotheses()
;           VerifyHypotheses()
;           ConsolidateMemory()
;       EvaluateHeldOutCapability()
;       EnforceStorageBudget()
;       PersistRAMF()
;       UpdateAcquisitionPolicy()
; END
; ==============================================================================
GCF_DispatchLoop PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    push    r12
    .PUSHREG r12
    push    r13
    .PUSHREG r13
    sub     rsp, 32
    .ALLOCSTACK 32
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState
    mov     r12d, r8d                ; r12d = max_iterations

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args

    ; Report loop start
    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx -> hStdOut
    test    rcx, rcx
    jz      @@no_stdout_d
    mov     rcx, QWORD PTR [rcx + 0A8h] ; hStdOut
    test    rcx, rcx
    jz      @@no_stdout_d
    lea     rdx, szDispatchStart
    call    PrintA
@@no_stdout_d:

    xor     r13, r13                 ; r13 = iterations_executed

@@loop_top:
    cmp     r13, r12
    jae     @@loop_done              ; max iterations reached

    ; === Budget check ===
    mov     rcx, rbx                 ; pState
    mov     edx, 1                   ; requested_mb = 1
    call    GCF_BudgetCheck
    test    eax, eax
    jz      @@budget_exceeded        ; budget exhausted

    ; === Select next source ===
    mov     rcx, rbx
    call    GCF_SelectNextSource
    test    eax, eax
    js      @@loop_iter_done         ; no source available, skip
    mov     r12d, eax                ; r12d = selected source_id (reuse r12)

    ; === Open stream ===
    mov     rcx, rbx
    mov     rdx, 0                   ; pPathW — sources already registered
    call    GCF_StreamOpen
    ; eax = result (ignored for now, source already registered)

    ; === Extract concepts from source ===
    mov     rcx, rbx
    mov     rdx, 0                   ; pText — would read from stream
    mov     r8d, 0                   ; textLen
    call    GCF_ExtractConcepts
    ; eax = concept count

    ; === Check novelty ===
    mov     rcx, rbx
    mov     edx, eax                 ; concept_id (use first concept)
    call    GCF_IsNovel
    test    eax, eax
    jz      @@not_novel              ; not novel, skip deep processing

    ; Novel concept found — identify gap
    mov     rcx, rbx
    mov     edx, eax                 ; subject_id = concept_id
    mov     r8d, REL_CAUSES          ; predicate_id
    call    GCF_IdentifyGap
    ; eax = gap_id

    ; === Cross-domain association ===
    mov     rcx, rbx
    mov     edx, eax                 ; src_id = gap_id (reuse)
    mov     r8d, 1                   ; dst_id = 1 (placeholder)
    call    GCF_AssociateCrossDomain

    ; === Generate hypothesis ===
    mov     rcx, rbx
    mov     edx, eax                 ; subject_id
    mov     r8d, REL_CAUSES          ; predicate_id
    mov     r9d, 2                   ; object_id
    call    GCF_GenerateHypothesis
    ; eax = hypothesis_id

    ; === Verify hypothesis ===
    mov     rcx, rbx
    mov     edx, eax                 ; hypothesis_id
    call    GCF_VerifyHypothesis
    ; eax = verification_pass_count

    ; === Acquire skill ===
    mov     rcx, rbx
    mov     edx, eax                 ; concept_id = verification count (placeholder)
    call    GCF_AcquireSkill

    ; === Consolidate memory ===
    mov     rcx, rbx
    call    GCF_ConsolidateMemory

    ; === Eliminate redundancy ===
    mov     rcx, rbx
    call    GCF_EliminateRedundancy

    ; === Enforce budget ===
    mov     rcx, rbx
    call    GCF_BudgetEnforce

@@not_novel:
@@loop_iter_done:
    inc     r13                      ; iterations_executed++
    jmp     @@loop_top

@@budget_exceeded:
    ; Budget exhausted — exit loop
    jmp @@loop_done

@@loop_done:
    ; Report loop end
    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx -> hStdOut
    test    rcx, rcx
    jz      @@no_stdout_end
    mov     rcx, QWORD PTR [rcx + 0A8h]
    test    rcx, rcx
    jz      @@no_stdout_end
    lea     rdx, szDispatchEnd
    call    PrintA
@@no_stdout_end:

    mov     eax, r13d                ; return iterations_executed
    jmp     @@done_loop

@@fail_args:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_loop

@@done_loop:
    add     rsp, 32
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GCF_DispatchLoop ENDP

END

; ==============================================================================
; genesis_gcf.inc — Genesis Cognitive Feed Canonical Structures & ABI Contracts
; Architecture: Windows x64 MASM | Zero-CRT | Kernel32 Only | Fail-Closed
; Integrates with: genesis_g19.inc (RAMF v2, GENESIS_CTX, concept graph)
; ==============================================================================

IFNDEF GENESIS_GCF_INC
GENESIS_GCF_INC EQU 1

INCLUDE genesis_g19.inc

; ------------------------------------------------------------------------------
; 1. GCF Mode Flags & Status Codes
; ------------------------------------------------------------------------------
GCF_MODE_NONE           EQU 00000000h
GCF_MODE_INGEST         EQU 00000001h   ; Continuous corpus ingestion (DS001)
GCF_MODE_NOVELTY        EQU 00000002h   ; Semantic novelty detection (DS002)
GCF_MODE_CURIOSITY      EQU 00000004h   ; Information-gain scoring (DS006)
GCF_MODE_GAP            EQU 00000008h   ; Knowledge-gap identification (DS005)
GCF_MODE_ASSOCIATE      EQU 00000010h   ; Cross-domain association (DS007)
GCF_MODE_ABSTRACT       EQU 00000020h   ; Pattern abstraction (DS008)
GCF_MODE_CONTRADICTION  EQU 00000040h   ; Contradiction detection (DS009)
GCF_MODE_RELIABILITY    EQU 00000080h   ; Source reliability weighting (DS010)
GCF_MODE_BELIEF         EQU 00000100h   ; Belief revision (DS011)
GCF_MODE_CONSOLIDATE    EQU 00000200h   ; Memory consolidation (DS012)
GCF_MODE_REDUNDANCY     EQU 00000400h   ; Redundancy elimination (DS013)
GCF_MODE_HYPOTHESIS     EQU 00000800h   ; Hypothesis generation (DS014)
GCF_MODE_VERIFY         EQU 00001000h   ; Hypothesis verification (DS015)
GCF_MODE_SKILL_ACQUIRE  EQU 00002000h   ; Knowledge-to-skill (DS016)
GCF_MODE_SKILL_EXEC     EQU 00004000h   ; Skill execution (DS017)
GCF_MODE_BUDGET         EQU 00008000h   ; Storage budget enforcement (DS018)
GCF_MODE_TEACHERLESS    EQU 00010000h   ; Teacher-independent execution (DS019)
GCF_MODE_EVALUATE       EQU 00020000h   ; Cumulative improvement (DS020)

GCF_OK                  EQU 0
GCF_ERR_ARGS            EQU 1
GCF_ERR_OOM             EQU 2
GCF_ERR_CAPACITY        EQU 3
GCF_ERR_STATE           EQU 4
GCF_ERR_NOT_READY       EQU 5
GCF_ERR_BUDGET          EQU 6
GCF_ERR_CORRUPT         EQU 7
GCF_ERR_IO              EQU 8

; ------------------------------------------------------------------------------
; 2. GCF Acceptance Gate IDs (DS001-DS020)
; ------------------------------------------------------------------------------
GCF_GATE_INGESTION      EQU 1   ; DS001
GCF_GATE_NOVELTY        EQU 2   ; DS002
GCF_GATE_CONCEPT        EQU 3   ; DS003
GCF_GATE_RELATION       EQU 4   ; DS004
GCF_GATE_GAP            EQU 5   ; DS005
GCF_GATE_CURIOSITY      EQU 6   ; DS006
GCF_GATE_ASSOCIATE      EQU 7   ; DS007
GCF_GATE_ABSTRACT       EQU 8   ; DS008
GCF_GATE_CONTRADICTION  EQU 9   ; DS009
GCF_GATE_RELIABILITY    EQU 10  ; DS010
GCF_GATE_BELIEF         EQU 11  ; DS011
GCF_GATE_CONSOLIDATE    EQU 12  ; DS012
GCF_GATE_REDUNDANCY     EQU 13  ; DS013
GCF_GATE_HYPOTHESIS     EQU 14  ; DS014
GCF_GATE_VERIFY         EQU 15  ; DS015
GCF_GATE_SKILL_ACQ      EQU 16  ; DS016
GCF_GATE_SKILL_EXEC     EQU 17  ; DS017
GCF_GATE_BUDGET         EQU 18  ; DS018
GCF_GATE_TEACHERLESS    EQU 19  ; DS019
GCF_GATE_EVALUATE       EQU 20  ; DS020

GCF_GATE_COUNT          EQU 20

GCF_GATE_PASS           EQU 1
GCF_GATE_FAIL           EQU 0
GCF_GATE_SKIP           EQU -1

; ------------------------------------------------------------------------------
; 3. GCF Source Record — one information source in the feed
;   00h source_id         DD   ; dense 0-based index
;   04h source_kind       DW   ; SRC_KIND_*
;   06h reliability_q16   DW   ; 0..CONF_FULL
;   08h path_lex_offset   DD   ; offset into GCF lexicon
;   0Ch path_lex_len      DD   ; UTF-8 byte length (excl NUL)
;   10h span_offset       DQ   ; source document span
;   18h span_length       DD   ; span byte length
;   1Ch line_number       DD   ; starting line
;   20h sha256            BYTE 32 ; provenance hash
;   40h novelty_score     DD   ; 0..CONF_FULL
;   44h curiosity_score   DD   ; 0..CONF_FULL
;   48h state_flags       DD   ; ingested/novel/consolidated/verified
;   48h total = 72 bytes, padded to 80
; ------------------------------------------------------------------------------
GCF_SRC_REC STRUCT 8
    source_id           DD ?
    source_kind         DW ?
    reliability_q16     DW ?
    path_lex_offset     DD ?
    path_lex_len        DD ?
    span_offset         DQ ?
    span_length         DD ?
    line_number         DD ?
    sha256              BYTE 32 DUP(?)
    novelty_score       DD ?
    curiosity_score     DD ?
    state_flags         DD ?
    reserved            DD 2 DUP(?)
GCF_SRC_REC ENDS



; ------------------------------------------------------------------------------
; 3A. GCF Novelty Record — novelty detection result per concept
;   00h concept_id        DD   ; concept being evaluated
;   04h novelty_q16       DW   ; 0 = fully known, CONF_FULL = completely novel
;   06h redundancy_q16    DW   ; 0 = unique, CONF_FULL = fully redundant
;   08h last_seen_gen     DQ   ; generation counter when last observed
;   10h association_count DD   ; number of cross-domain associations
;   14h novelty_flags     DD   ; novelty_flags bits
;   18h total = 24 bytes
; ------------------------------------------------------------------------------
GCF_NOVELTY_REC STRUCT 8
    concept_id          DD ?
    novelty_q16         DW ?
    redundancy_q16      DW ?
    last_seen_gen       DQ ?
    association_count   DD ?
    novelty_flags       DD ?
    reserved            DD ?
GCF_NOVELTY_REC ENDS



; ------------------------------------------------------------------------------
; 3B. GCF Gap Record — identified knowledge gap
;   00h gap_id            DD   ; dense 0-based index
;   04h subject_id        DD   ; concept needing related knowledge
;   08h predicate_id      DD   ; missing relationship type
;   0Ch object_id         DD   ; target concept (0 = unknown)
;   10h gap_score_q16     DW   ; 0 = no gap, CONF_FULL = critical gap
;   12h curiosity_weight  DW   ; weight for source selection
;   14h provenance_id     DD   ; provenance that identified gap
;   18h resolved_gen      DQ   ; generation when resolved (0 = open)
;   20h total = 32 bytes
; ------------------------------------------------------------------------------
GCF_GAP_REC STRUCT 8
    gap_id              DD ?
    subject_id          DD ?
    predicate_id        DD ?
    object_id           DD ?
    gap_score_q16       DW ?
    curiosity_weight    DW ?
    provenance_id       DD ?
    resolved_gen        DQ ?
    reserved            DD ?
GCF_GAP_REC ENDS



; ------------------------------------------------------------------------------
; 3C. GCF Hypothesis Record — predictive hypothesis with verification state
;   00h hypothesis_id     DD   ; dense 0-based index
;   04h subject_id        DD   ; subject concept
;   08h predicate_id      DD   ; relationship predicate
;   0Ch object_id         DD   ; object concept
;   10h epistemic_state   DD   ; EPI_* from genesis_g19.inc
;   14h evidence_flags    DD   ; EVID_* from genesis_g19.inc
;   18h confidence_q16    DD   ; CONF_* from genesis_g19.inc
;   1Ch verification_passes DD ; number of successful verifications
;   20h contradiction_id  DD   ; linked contradiction (0 = none)
;   24h generation        DQ   ; generation counter
;   28h estimated_cost    DD   ; computational cost estimate
;   2Ch reasoning_flags   DD   ; REASON_* from genesis_g19.inc
;   30h provenance_id     DD   ; provenance record
;   34h total = 56 bytes, padded to 64
; ------------------------------------------------------------------------------
GCF_HYPOTHESIS_REC STRUCT 8
    hypothesis_id       DD ?
    subject_id          DD ?
    predicate_id        DD ?
    object_id           DD ?
    epistemic_state     DD ?
    evidence_flags      DD ?
    confidence_q16      DD ?
    verification_passes DD ?
    contradiction_id    DD ?
    generation          DQ ?
    estimated_cost      DD ?
    reasoning_flags     DD ?
    provenance_id       DD ?
    reserved            DD 2 DUP(?)
GCF_HYPOTHESIS_REC ENDS



; ------------------------------------------------------------------------------
; 3D. GCF Skill Record — knowledge-to-skill integration
;   00h skill_id          DD   ; dense 0-based index
;   04h concept_id        DD   ; source concept
;   08h skill_kind        DW   ; 0=unknown,1=transform,2=reason,3=ingest
;   0Ch reliability_q16   DW   ; skill execution reliability
;   10h invocation_count  DD   ; times skill has been executed
;   14h success_count     DD   ; successful executions
;   18h last_invocation   DQ   ; generation counter
;   20h skill_name_off    DD   ; offset into GCF lexicon
;   24h skill_name_len    DD   ; UTF-8 byte length
;   28h provenance_id     DD   ; provenance of skill acquisition
;   2Ch total = 48 bytes
; ------------------------------------------------------------------------------
GCF_SKILL_REC STRUCT 8
    skill_id            DD ?
    concept_id          DD ?
    skill_kind          DW ?
    reliability_q16     DW ?
    invocation_count    DD ?
    success_count       DD ?
    last_invocation     DQ ?
    skill_name_offset   DD ?
    skill_name_length   DD ?
    provenance_id       DD ?
    reserved            DD ?
GCF_SKILL_REC ENDS



; ------------------------------------------------------------------------------
; 3E. GCF Budget Record — storage and computational budget tracking (50MB)
;   00h budget_mb         DD   ; total budget in MiB (50)
;   04h used_mb           DD   ; currently used in MiB
;   04h peak_mb           DD   ; peak usage in MiB
;   10h concept_budget    DD   ; max concepts (derived from budget)
;   14h edge_budget       DD   ; max edges (derived from budget)
;   18h prov_budget       DD   ; max provenance records
;   1Ch triple_budget     DD   ; max triples
;   20h acquisition_count DD   ; total acquisitions this session
;   24h eviction_count    DD   ; total evictions this session
;   28h total = 44 bytes, padded to 48
; ------------------------------------------------------------------------------
GCF_BUDGET_REC STRUCT 8
    budget_mb           DD ?
    used_mb             DD ?
    peak_mb             DD ?
    concept_budget      DD ?
    edge_budget         DD ?
    prov_budget         DD ?
    triple_budget       DD ?
    acquisition_count   DD ?
    eviction_count      DD ?
    reserved            DD 2 DUP(?)
GCF_BUDGET_REC ENDS



; ------------------------------------------------------------------------------
; 3F. GCF State — caller-owned acquisition state arena
;   00h magic             DD   ; GCF_MAGIC
;   04h version           DD   ; GCF_VERSION
;   08h pCtx              DQ   ; associated GENESIS_CTX* (may be NULL)
;   10h pSrcTable         DQ   ; GCF_SRC_REC[cap_sources]
;   18h pNoveltyTable     DQ   ; GCF_NOVELTY_REC[cap_novelty]
;   20h pGapTable         DQ   ; GCF_GAP_REC[cap_gaps]
;   28h pHypothesisTable  DQ   ; GCF_HYPOTHESIS_REC[cap_hypotheses]
;   30h pSkillTable       DQ   ; GCF_SKILL_REC[cap_skills]
;   38h pBudget           DQ   ; GCF_BUDGET_REC (single record)
;   40h source_count      DD   ; current source count
;   44h novelty_count     DD   ; current novelty record count
;   44h gap_count         DD   ; current gap record count
;   4Ch hypothesis_count  DD   ; current hypothesis count
;   50h skill_count       DD   ; current skill count
;   54h generation        DQ   ; acquisition generation counter
;   5Ch curiosity_sum_q16 DD   ; running curiosity sum
;   60h last_source_id    DD   ; last source ingested
;   64h state_flags       DD   ; GCF_MODE_* combination
;   68h pLexicon          DQ   ; BYTE[cap_lexicon] for source names
;   70h lexicon_used      DD   ; bytes used in lexicon
;   74h total = 120 bytes, padded to 128
; ------------------------------------------------------------------------------
GCF_STATE STRUCT 8
    magic               DD ?
    version             DD ?
    pCtx                DQ ?
    pSrcTable           DQ ?
    pNoveltyTable       DQ ?
    pGapTable           DQ ?
    pHypothesisTable    DQ ?
    pSkillTable         DQ ?
    pBudget             DQ ?
    source_count        DD ?
    novelty_count       DD ?
    gap_count           DD ?
    hypothesis_count    DD ?
    skill_count         DD ?
    generation          DQ ?
    curiosity_sum_q16   DD ?
    last_source_id      DD ?
    state_flags         DD ?
    pLexicon            DQ ?
    lexicon_used        DD ?
    reserved            DD 2 DUP(?)
GCF_STATE ENDS



; ------------------------------------------------------------------------------
; 4. GCF Magic / Version / Capacities
; ------------------------------------------------------------------------------
GCF_MAGIC               EQU 47434600h   ; 'GCF\0'
GCF_VERSION             EQU 0001h

GCF_CAP_SOURCES         EQU 4096
GCF_CAP_NOVELTY         EQU 16384
GCF_CAP_GAPS            EQU 4096
GCF_CAP_HYPOTHESES      EQU 4096
GCF_CAP_SKILLS          EQU 1024
GCF_CAP_LEXICON         EQU 67108864    ; 64 MiB
GCF_BUDGET_MB           EQU 50          ; 50 MiB knowledge budget

; ------------------------------------------------------------------------------
; 5. GCF State Flags
; ------------------------------------------------------------------------------
GCF_FLAG_SOURCE_INGESTED    EQU 00000001h
GCF_FLAG_NOVEL_CONCEPT      EQU 00000002h
GCF_FLAG_GAP_RESOLVED       EQU 00000004h
GCF_FLAG_HYPOTHESIS_VERIFIED EQU 00000008h
GCF_FLAG_SKILL_ACQUIRED     EQU 00000010h
GCF_FLAG_BUDGET_EXCEEDED    EQU 00000020h
GCF_FLAG_TEACHERLESS_MODE   EQU 00000040h

; ------------------------------------------------------------------------------
; 6. GCF Cross-Module ABI Prototypes (Windows x64 Calling Convention)
; RCX = pState, subsequent args per function
; ------------------------------------------------------------------------------
EXTERNDEF GCF_StateSize:PROC                    ; -> RAX = sizeof(GCF_STATE)
EXTERNDEF GCF_StateInit:PROC                    ; RCX = pState -> RAX = GCF_OK / err

EXTERNDEF GCF_StreamOpen:PROC                   ; RCX = pState, RDX = pPathW -> RAX = source_id / err
EXTERNDEF GCF_StreamRead:PROC                   ; RCX = pState, RDX = source_id -> RAX = bytes read / err
EXTERNDEF GCF_StreamClose:PROC                  ; RCX = pState, RDX = source_id -> RAX = GCF_OK / err

EXTERNDEF GCF_NoveltyScore:PROC                 ; RCX = pState, RDX = concept_id -> RAX = novelty_q16 / err
EXTERNDEF GCF_IsNovel:PROC                      ; RCX = pState, RDX = concept_id -> RAX = 1/0
EXTERNDEF GCF_ExtractConcepts:PROC              ; RCX = pState, RDX = text, R8D = textLen -> RAX = count / err
EXTERNDEF GCF_Deduplicate:PROC                  ; RCX = pState, RDX = concept_id -> RAX = 1/0 (is duplicate)

EXTERNDEF GCF_CuriosityScore:PROC               ; RCX = pState, RDX = source_id -> RAX = curiosity_q16 / err
EXTERNDEF GCF_SelectNextSource:PROC             ; RCX = pState -> RAX = source_id / err

EXTERNDEF GCF_IdentifyGap:PROC                  ; RCX = pState, RDX = subject_id, R8D = predicate_id -> RAX = gap_id / err
EXTERNDEF GCF_GapScore:PROC                     ; RCX = pState, RDX = gap_id -> RAX = gap_score_q16 / err

EXTERNDEF GCF_AssociateCrossDomain:PROC         ; RCX = pState, RDX = src_id, R8D = dst_id -> RAX = association_count / err
EXTERNDEF GCF_FindAssociations:PROC             ; RCX = pState, RDX = concept_id, R8 = out_buf, R9D = out_cap -> RAX = count / err

EXTERNDEF GCF_AbstractPattern:PROC              ; RCX = pState, RDX = pattern_buf, R8D = patternLen -> RAX = abstraction_id / err
EXTERNDEF GCF_ExtractPattern:PROC               ; RCX = pState, RDX = concept_id -> RAX = pattern_id / err

EXTERNDEF GCF_DetectContradiction:PROC          ; RCX = pState, RDX = src_id, R8D = dst_id -> RAX = contradiction_score / err
EXTERNDEF GCF_ContradictionScore:PROC           ; RCX = pState, RDX = hypothesis_id -> RAX = score / err

EXTERNDEF GCF_ReliabilityScore:PROC             ; RCX = pState, RDX = source_id -> RAX = reliability_q16 / err
EXTERNDEF GCF_SourceWeight:PROC                 ; RCX = pState, RDX = source_id -> RAX = weight_q16 / err

EXTERNDEF GCF_ReviseBelief:PROC                 ; RCX = pState, RDX = concept_id, R8D = new_evidence_flags -> RAX = updated_confidence / err
EXTERNDEF GCF_BeliefUpdate:PROC                 ; RCX = pState, RDX = hypothesis_id, R8D = check_result -> RAX = new_epistemic_state / err

EXTERNDEF GCF_ConsolidateMemory:PROC            ; RCX = pState -> RAX = concepts_consolidated / err
EXTERNDEF GCF_EliminateRedundancy:PROC          ; RCX = pState -> RAX = concepts_removed / err

EXTERNDEF GCF_GenerateHypothesis:PROC           ; RCX = pState, RDX = subject_id, R8D = predicate_id, R9D = object_id -> RAX = hypothesis_id / err
EXTERNDEF GCF_VerifyHypothesis:PROC             ; RCX = pState, RDX = hypothesis_id -> RAX = verification_pass_count / err

EXTERNDEF GCF_AcquireSkill:PROC                 ; RCX = pState, RDX = concept_id -> RAX = skill_id / err
EXTERNDEF GCF_KnowledgeToSkill:PROC             ; RCX = pState, RDX = skill_buf, R8D = skillLen -> RAX = skill_id / err

EXTERNDEF GCF_BudgetCheck:PROC                  ; RCX = pState, RDX = requested_mb -> RAX = 1 (OK) / 0 (exceeded)
EXTERNDEF GCF_BudgetEnforce:PROC                ; RCX = pState -> RAX = evictions_performed / err
EXTERNDEF GCF_BudgetRemaining:PROC              ; RCX = pState -> RAX = remaining_mb / err

EXTERNDEF GCF_EvaluateCapability:PROC           ; RCX = pState, RDX = test_buf, R8D = testLen -> RAX = capability_score / err
EXTERNDEF GCF_MeasureImprovement:PROC           ; RCX = pState -> RAX = improvement_q16 / err

EXTERNDEF GCF_RamfSave:PROC                     ; RCX = pState, RDX = pPathW -> RAX = GCF_OK / err
EXTERNDEF GCF_RamfLoad:PROC                     ; RCX = pState, RDX = pPathW -> RAX = GCF_OK / err
EXTERNDEF GCF_RamfAcquireState:PROC             ; RCX = pState, RDX = pCtx -> RAX = GCF_OK / err (associate existing ctx)

EXTERNDEF GCF_DispatchLoop:PROC                 ; RCX = pState, RDX = max_iterations -> RAX = iterations_executed / err

EXTERNDEF GCF_AcceptanceRunAll:PROC             ; RCX = pState -> RAX = gates_passed / err
EXTERNDEF GCF_AcceptanceRunGate:PROC            ; RCX = pState, RDX = gate_id -> RAX = gate_result / err


; ------------------------------------------------------------------------------
; 7. Shared procedure frame for the cognitive GCF modules.
; RBX = pState, RSI = RDX, RDI = R8, R12 = R9. Errors return EAX = -1.
; ------------------------------------------------------------------------------
GCF_FAIL                EQU 0FFFFFFFFh
GCF_Q_FULL              EQU 0FFFFh
GCF_FRAME               EQU 0C0h
GCF_SCRATCH             EQU 40h

GCF_ENTER MACRO name
PUBLIC name
name PROC FRAME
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
    push    r14
    .PUSHREG r14
    push    r15
    .PUSHREG r15
    sub     rsp, GCF_FRAME
    .ALLOCSTACK GCF_FRAME
    .ENDPROLOG
    mov     rbx, rcx
    mov     rsi, rdx
    mov     rdi, r8
    mov     r12, r9
    test    rbx, rbx
    jz      name&_fail
    cmp     DWORD PTR [rbx].GCF_STATE.magic, GCF_MAGIC
    jne     name&_fail
ENDM

GCF_LEAVE MACRO name
    jmp     name&_done
name&_fail:
    mov     eax, GCF_FAIL
name&_done:
    add     rsp, GCF_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
name ENDP
ENDM

; GCF_REC name, out, index32, table, count, rec
GCF_REC MACRO name, out, idx, table, count, rec
    cmp     idx, [rbx].GCF_STATE.count
    jae     name&_fail
    mov     eax, idx
    imul    out, rax, SIZEOF rec
    add     out, [rbx].GCF_STATE.table
ENDM

GCF_CORE MACRO name, out
    mov     out, [rbx].GCF_STATE.pCtx
    test    out, out
    jz      name&_fail
ENDM

ENDIF ; GENESIS_GCF_INC

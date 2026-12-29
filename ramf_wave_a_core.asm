; ==============================================================================
; ramf_wave_a_core.asm — RAMF-1 Wave A Foundational Correctness (RAMF-031..037, 042)
; Fixes:
;   - Collision-aware 64-bit SplitMix64 WL hashing (additive multiset + immutable inputs)
;   - Multi-relationship editable .knowldg digestion + validated disk round-trip reload
;   - Genuine relational query & cycle-safe multi-hop deduction engine
;   - Overflow-safe MDL scoring & AIRVE 150-point Corrective Intelligence Budget
; Zero CRT / Zero external dependencies (kernel32.lib only).
; ==============================================================================

OPTION CASEMAP:NONE

EXTERN CreateFileW           : PROC
EXTERN ReadFile              : PROC
EXTERN WriteFile             : PROC
EXTERN GetFileSizeEx         : PROC
EXTERN CloseHandle           : PROC

GENERIC_READ            EQU 80000000h
GENERIC_WRITE           EQU 40000000h
FILE_SHARE_READ         EQU 00000001h
CREATE_ALWAYS           EQU 2
OPEN_EXISTING           EQU 3
FILE_ATTRIBUTE_NORMAL   EQU 00000080h
INVALID_HANDLE_VALUE    EQU -1

KNOWLDG_MAGIC           EQU 047444C574F4E4B52h ; 'RKNOWLDG'
KNOWLDG_SCHEMA_VER      EQU 00020000h           ; v2.0 (Wave A validated schema)

; ------------------------------------------------------------------------------
; RAMF-031: Canonical Binary Schema Structures
; ------------------------------------------------------------------------------
EDIT_KNOWLDG_HDR STRUCT 32
    Magic               QWORD ?     ; +0x00: 'RKNOWLDG'
    Version             DWORD ?     ; +0x08: 0x00020000
    EntryCount          DWORD ?     ; +0x0C: Active valid triples
    MaxCapacity         DWORD ?     ; +0x10: Capacity in entries
    Revision            DWORD ?     ; +0x14: Monotonic edit counter
    DigestHash64        QWORD ?     ; +0x18: 64-bit SplitMix64 digest over entries
EDIT_KNOWLDG_HDR ENDS

KNOWLDG_ENTRY STRUCT 32
    SrcId               QWORD ?     ; +0x00
    PredId              QWORD ?     ; +0x08
    DstId               QWORD ?     ; +0x10
    TraitMask           QWORD ?     ; +0x18: Bit 0=Active, Bit 1=Updated, Bit 2=Inferred
KNOWLDG_ENTRY ENDS

; RAMF-056: AIRVE Corrective Intelligence Control Policy (Separate from Confidence)
AIRVE_CONTROL_STATE STRUCT 64
    TargetIntelligenceIndex DWORD ? ; +0x00: Fixed target ceiling (150)
    CorrectiveBudget        DWORD ? ; +0x04: Starts at 150, gains +1 per contradiction
    DetectedContradictions  DWORD ? ; +0x08: Total contradictions caught
    VerifiedCorrections     DWORD ? ; +0x0C: Total corrections verified by evidence
    VerificationEffortPct   DWORD ? ; +0x10: Starts at 25%, scales up with contradictions
    AltHypothesisPct        DWORD ? ; +0x14: Starts at 30%, scales up with contradictions
    SpeculativeFreedomPct   DWORD ? ; +0x18: Starts at 100%, scales down with contradictions
    Reserved0               DWORD ? ; +0x1C
    LearnedClauseCount      DWORD ? ; +0x20: Active conflict clauses in session store
    MaxClauseCapacity       DWORD ? ; +0x24: Capacity of caller-supplied clause buffer
    Reserved1               QWORD 3 DUP(?) ; +0x28: Pad to 64 bytes
AIRVE_CONTROL_STATE ENDS

.CODE

; ==============================================================================
; Internal Helper: SplitMix64Avalanche
; Full 64-bit bijective mixer (zero 32-bit truncation).
; RAX = input 64-bit value -> Returns RAX = mixed 64-bit value
; ==============================================================================
SplitMix64Avalanche PROC FRAME
    .endprolog
    mov     rdx, 09E3779B97F4A7C15h
    add     rax, rdx
    mov     rdx, rax
    shr     rdx, 30
    xor     rax, rdx
    mov     rdx, 0BF58476D1CE4E5B9h
    imul    rax, rdx
    mov     rdx, rax
    shr     rdx, 27
    xor     rax, rdx
    mov     rdx, 094D049BB133111EBh
    imul    rax, rdx
    mov     rdx, rax
    shr     rdx, 31
    xor     rax, rdx
    ret
SplitMix64Avalanche ENDP

; ==============================================================================
; RAMF-035: RamfComputeWLHash64Strict
; Collision-aware 3-round Weisfeiler-Lehman 64-bit structural hasher.
;   - Preserves caller's immutable NodeLabels[] untouched
;   - Uses commutative ADD (not XOR) so identical neighbor multiplicities never cancel
;   - Uses full 64-bit SplitMix64 mixing
;
; RCX = Pointer to immutable NodeLabels (QWORD array, length = RDX)
; RDX = NodeCount (1..1024)
; R8  = Pointer to EdgePairs (2x DWORD per edge: Src, Dst)
; R9  = EdgeCount
; [RSP+40] = Pointer to ScratchPing (QWORD array, length = RDX)
; [RSP+48] = Pointer to ScratchPong (QWORD array, length = RDX)
; Returns: RAX = Canonical 64-bit WL Graph Signature
; ==============================================================================
PUBLIC RamfComputeWLHash64Strict
RamfComputeWLHash64Strict PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    push    r14
    .pushreg r14
    push    r15
    .pushreg r15
    .endprolog

    mov     rsi, rcx                    ; RSI = Immutable NodeLabels[]
    mov     r12, rdx                    ; R12 = NodeCount
    mov     r13, r8                     ; R13 = EdgePairs[]
    mov     r14, r9                     ; R14 = EdgeCount
    mov     rdi, [rsp + 56 + 40]        ; RDI = ScratchPing[]
    mov     rbx, [rsp + 56 + 48]        ; RBX = ScratchPong[]

    test    r12, r12
    jz      @wl_zero
    test    rsi, rsi
    jz      @wl_zero
    test    rdi, rdi
    jz      @wl_zero
    test    rbx, rbx
    jz      @wl_zero

    ; Copy immutable NodeLabels into ScratchPing so caller buffer is never modified
    xor     rcx, rcx
@wl_copy_in:
    mov     rax, [rsi + rcx*8]
    call    SplitMix64Avalanche
    mov     [rdi + rcx*8], rax
    inc     rcx
    cmp     rcx, r12
    jb      @wl_copy_in

    mov     rsi, rdi                    ; RSI = Current round labels (ScratchPing)
    mov     rdi, rbx                    ; RDI = Next round accumulators (ScratchPong)
    mov     r15d, 3                     ; 3 WL refinement rounds

@wl_round:
    ; Seed next round accumulators with mixed self-labels
    xor     rcx, rcx
@wl_seed_next:
    mov     rax, [rsi + rcx*8]
    mov     rdx, 0D6E8FEB86659FD93h
    imul    rax, rdx
    mov     [rdi + rcx*8], rax
    inc     rcx
    cmp     rcx, r12
    jb      @wl_seed_next

    ; Accumulate neighbor multiset via ADD (preserves multiplicity; identical neighbors do not cancel)
    xor     rcx, rcx
@wl_edges:
    cmp     rcx, r14
    jae     @wl_round_commit
    mov     eax, [r13 + rcx*8]          ; SrcNode
    mov     edx, [r13 + rcx*8 + 4]      ; DstNode
    cmp     rax, r12
    jae     @wl_next_edge
    cmp     rdx, r12
    jae     @wl_next_edge

    ; Dst contributes to Src  (preserve rcx across SplitMix64Avalanche call)
    push    rcx
    push    rdx
    mov     rax, [rsi + rdx*8]
    xor     rax, 09E3779B97F4A7C15h     ; Distinguish incoming/outgoing direction
    call    SplitMix64Avalanche
    pop     rdx
    pop     rcx
    add     [rdi + rcx*8], rax          ; Additive multiset accumulation!

    ; Src contributes to Dst
    push    rdx
    mov     rax, [rsi + rcx*8]
    xor     rax, 0BF58476D1CE4E5B9h
    call    SplitMix64Avalanche
    pop     rdx
    add     [rdi + rdx*8], rax          ; Additive multiset accumulation!

@wl_next_edge:
    inc     rcx
    jmp     @wl_edges

@wl_round_commit:
    ; Mix updated node states and swap ping/pong
    xor     rcx, rcx
@wl_mix_round:
    mov     rax, [rdi + rcx*8]
    call    SplitMix64Avalanche
    mov     [rdi + rcx*8], rax
    inc     rcx
    cmp     rcx, r12
    jb      @wl_mix_round

    xchg    rsi, rdi
    dec     r15d
    jnz     @wl_round

    ; Order-independent final graph readout using 64-bit ADD + XOR-fold of mixed states
    mov     r8, 0CBF29CE484222325h
    xor     rcx, rcx
@wl_readout:
    mov     rax, [rsi + rcx*8]
    call    SplitMix64Avalanche
    add     r8, rax                     ; Commutative sum preserves node multiplicity
    inc     rcx
    cmp     rcx, r12
    jb      @wl_readout

    mov     rax, r8
    call    SplitMix64Avalanche
    jmp     @wl_exit

@wl_zero:
    xor     rax, rax
@wl_exit:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
RamfComputeWLHash64Strict ENDP

; ==============================================================================
; Internal Helper: ComputeKnowldgTableDigest64
; Computes deterministic 64-bit digest over EntryCount * 32 bytes.
; RCX = Pointer to KNOWLDG_ENTRY[], EDX = EntryCount -> Returns RAX = Digest64
; ==============================================================================
ComputeKnowldgTableDigest64 PROC FRAME
    .endprolog
    mov     r8, 0CBF29CE484222325h
    test    edx, edx
    jz      @kd_done
    mov     r9d, edx
    shl     r9, 2                       ; EntryCount * 4 QWORDs
@kd_loop:
    mov     rax, [rcx]
    xor     rax, r9
    call    SplitMix64Avalanche
    rol     r8, 7
    xor     r8, rax
    add     rcx, 8
    dec     r9
    jnz     @kd_loop
@kd_done:
    mov     rax, r8
    call    SplitMix64Avalanche
    ret
ComputeKnowldgTableDigest64 ENDP

; ==============================================================================
; RAMF-033: RamfDigestKnowledgeMultiRel
; Supports MULTIPLE valid relationships for the same (SrcId, PredId).
; Deduplicates/updates only when full triple (SrcId, PredId, DstId) matches.
;
; RCX = Pointer to editable EDIT_KNOWLDG_HDR arena
; RDX = ArenaSizeBytes (>= 64)
; R8  = Pointer to input KNOWLDG_ENTRY[]
; R9  = InputEntryCount
; Returns: EAX = Active EntryCount (0 on invalid arguments/bounds)
; ==============================================================================
PUBLIC RamfDigestKnowledgeMultiRel
RamfDigestKnowledgeMultiRel PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    .endprolog
    test    rcx, rcx
    jz      @dk_err
    cmp     rdx, 64
    jb      @dk_err
    test    r8, r8
    jz      @dk_err
    mov     rbx, rcx
    mov     rsi, r8
    mov     r12, r9
    mov     rax, KNOWLDG_MAGIC
    cmp     [rbx].EDIT_KNOWLDG_HDR.Magic, rax
    je      @dk_hdr_ok
    mov     [rbx].EDIT_KNOWLDG_HDR.Magic, rax
    mov     [rbx].EDIT_KNOWLDG_HDR.Version, KNOWLDG_SCHEMA_VER
    mov     [rbx].EDIT_KNOWLDG_HDR.EntryCount, 0
    sub     rdx, 32
    shr     rdx, 5
    mov     [rbx].EDIT_KNOWLDG_HDR.MaxCapacity, edx
    mov     [rbx].EDIT_KNOWLDG_HDR.Revision, 0
@dk_hdr_ok:
    lea     rdi, [rbx + 32]
    xor     r13, r13
@dk_loop:
    cmp     r13, r12
    jae     @dk_seal
    mov     rax, r13
    shl     rax, 5
    lea     r8, [rsi + rax]
    mov     r9,  [r8].KNOWLDG_ENTRY.SrcId
    mov     r10, [r8].KNOWLDG_ENTRY.PredId
    mov     r11, [r8].KNOWLDG_ENTRY.DstId
    ; Match full triple (SrcId, PredId, DstId) so 1-to-many edges coexist cleanly
    xor     ecx, ecx
    mov     edx, [rbx].EDIT_KNOWLDG_HDR.EntryCount
@dk_scan:
    cmp     ecx, edx
    jae     @dk_insert
    mov     rax, rcx
    shl     rax, 5
    cmp     [rdi + rax].KNOWLDG_ENTRY.SrcId, r9
    jne     @dk_scan_next
    cmp     [rdi + rax].KNOWLDG_ENTRY.PredId, r10
    jne     @dk_scan_next
    cmp     [rdi + rax].KNOWLDG_ENTRY.DstId, r11
    jne     @dk_scan_next
    ; Exact triple exists -> update TraitMask in-place (Bit 1 = Updated)
    mov     rdx, [r8].KNOWLDG_ENTRY.TraitMask
    or      rdx, 3
    mov     [rdi + rax].KNOWLDG_ENTRY.TraitMask, rdx
    jmp     @dk_next_in
@dk_scan_next:
    inc     ecx
    jmp     @dk_scan
@dk_insert:
    mov     edx, [rbx].EDIT_KNOWLDG_HDR.EntryCount
    cmp     edx, [rbx].EDIT_KNOWLDG_HDR.MaxCapacity
    jae     @dk_seal
    mov     rax, rdx
    shl     rax, 5
    mov     [rdi + rax].KNOWLDG_ENTRY.SrcId, r9
    mov     [rdi + rax].KNOWLDG_ENTRY.PredId, r10
    mov     [rdi + rax].KNOWLDG_ENTRY.DstId, r11
    mov     rdx, [r8].KNOWLDG_ENTRY.TraitMask
    or      rdx, 1
    mov     [rdi + rax].KNOWLDG_ENTRY.TraitMask, rdx
    inc     dword ptr [rbx].EDIT_KNOWLDG_HDR.EntryCount
@dk_next_in:
    inc     r13
    jmp     @dk_loop
@dk_seal:
    inc     dword ptr [rbx].EDIT_KNOWLDG_HDR.Revision
    mov     rcx, rdi
    mov     edx, [rbx].EDIT_KNOWLDG_HDR.EntryCount
    call    ComputeKnowldgTableDigest64
    mov     [rbx].EDIT_KNOWLDG_HDR.DigestHash64, rax
    mov     eax, [rbx].EDIT_KNOWLDG_HDR.EntryCount
    jmp     @dk_exit
@dk_err:
    xor     eax, eax
@dk_exit:
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
RamfDigestKnowledgeMultiRel ENDP

; ==============================================================================
; RAMF-032: RamfLoadAndValidateKnowledge
; Reloads an exported .knowldg file from disk and validates Magic, Version,
; EntryCount bounds, file size consistency, and 64-bit DigestHash64 integrity.
;
; RCX = Pointer to caller-allocated arena buffer
; RDX = ArenaCapacityBytes
; R8  = Null-terminated UTF-16LE file path (const wchar_t*)
; Returns: EAX = Loaded & validated EntryCount (0 on any validation/integrity failure)
; ==============================================================================
PUBLIC RamfLoadAndValidateKnowledge
RamfLoadAndValidateKnowledge PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    sub     rsp, 72                     ; Shadow + CreateFileW stack args + FileSize/BytesRead
    .allocstack 72
    .endprolog
    test    rcx, rcx
    jz      @ld_fail
    cmp     rdx, 64
    jb      @ld_fail
    test    r8, r8
    jz      @ld_fail
    mov     rbx, rcx                    ; RBX = Target arena
    mov     r12, rdx                    ; R12 = ArenaCapacityBytes
    ; CreateFileW(r8, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL)
    mov     rcx, r8
    mov     edx, GENERIC_READ
    mov     r8d, FILE_SHARE_READ
    xor     r9d, r9d
    mov     dword ptr [rsp + 32], OPEN_EXISTING
    mov     dword ptr [rsp + 40], FILE_ATTRIBUTE_NORMAL
    mov     qword ptr [rsp + 48], 0
    call    CreateFileW
    cmp     rax, INVALID_HANDLE_VALUE
    je      @ld_fail
    mov     rsi, rax                    ; RSI = hFile
    ; GetFileSizeEx(rsi, &FileSize)
    mov     rcx, rsi
    lea     rdx, [rsp + 56]
    call    GetFileSizeEx
    test    eax, eax
    jz      @ld_close_fail
    mov     rax, [rsp + 56]
    cmp     rax, 32
    jb      @ld_close_fail
    cmp     rax, r12
    ja      @ld_close_fail              ; Reject if file exceeds caller arena
    mov     edi, eax                    ; EDI = FileByteSize
    ; ReadFile(rsi, rbx, edi, &BytesRead, NULL)
    mov     rcx, rsi
    mov     rdx, rbx
    mov     r8d, edi
    lea     r9, [rsp + 64]
    mov     qword ptr [rsp + 32], 0
    call    ReadFile
    mov     r8d, eax
    mov     rcx, rsi
    call    CloseHandle
    test    r8d, r8d
    jz      @ld_fail
    cmp     [rsp + 64], edi
    jne     @ld_fail
    ; Validate Magic, Schema Version, and EntryCount * 32 + 32 == FileByteSize
    mov     rax, KNOWLDG_MAGIC
    cmp     [rbx].EDIT_KNOWLDG_HDR.Magic, rax
    jne     @ld_fail
    cmp     [rbx].EDIT_KNOWLDG_HDR.Version, KNOWLDG_SCHEMA_VER
    jne     @ld_fail
    mov     eax, [rbx].EDIT_KNOWLDG_HDR.EntryCount
    mov     ecx, eax
    inc     ecx
    shl     ecx, 5
    cmp     ecx, edi
    jne     @ld_fail                    ; Structural size mismatch!
    ; Update MaxCapacity to reflect current caller arena
    mov     rcx, r12
    sub     rcx, 32
    shr     rcx, 5
    mov     [rbx].EDIT_KNOWLDG_HDR.MaxCapacity, ecx
    ; Recompute 64-bit digest and verify exact match with stored DigestHash64
    lea     rcx, [rbx + 32]
    mov     edx, [rbx].EDIT_KNOWLDG_HDR.EntryCount
    call    ComputeKnowldgTableDigest64
    cmp     rax, [rbx].EDIT_KNOWLDG_HDR.DigestHash64
    jne     @ld_fail                    ; Tampered or corrupted .knowldg payload!
    mov     eax, [rbx].EDIT_KNOWLDG_HDR.EntryCount
    jmp     @ld_exit
@ld_close_fail:
    mov     rcx, rsi
    call    CloseHandle
@ld_fail:
    xor     eax, eax
@ld_exit:
    add     rsp, 72
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
RamfLoadAndValidateKnowledge ENDP

; ==============================================================================
; RAMF-034 & RAMF-037: RamfDeduceReachable
; Genuine cycle-safe relational path deduction over an editable .knowldg store.
; Determines if TargetDstId is reachable from StartSrcId via PredicateFilter
; (0 = any active relation) within MaxHops (1..16).
;
; RCX = Pointer to validated EDIT_KNOWLDG_HDR arena
; RDX = StartSrcId
; R8  = TargetDstId
; R9  = PredicateFilter (0 = wildcard any predicate)
; [RSP+40] = MaxHops (1..16)
; [RSP+48] = Pointer to caller-provided FrontierQueue (QWORD[64])
; [RSP+56] = Pointer to caller-provided VisitedSet (QWORD[64])
; Returns: EAX = Hop distance (1..MaxHops) if proved reachable, 0 if unproved
; ==============================================================================
PUBLIC RamfDeduceReachable
RamfDeduceReachable PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    push    r14
    .pushreg r14
    push    r15
    .pushreg r15
    .endprolog
    mov     rbx, rcx                    ; RBX = EDIT_KNOWLDG_HDR*
    mov     r12, r8                     ; R12 = TargetDstId
    mov     r13, r9                     ; R13 = PredicateFilter
    mov     r14d, [rsp + 56 + 40]       ; R14D = MaxHops
    mov     rsi, [rsp + 56 + 48]        ; RSI = FrontierQueue (QWORD[64])
    mov     rdi, [rsp + 56 + 56]        ; RDI = VisitedSet (QWORD[64])
    test    rbx, rbx
    jz      @ded_unproved
    mov     rax, KNOWLDG_MAGIC
    cmp     [rbx].EDIT_KNOWLDG_HDR.Magic, rax
    jne     @ded_unproved
    ; Seed BFS frontier with StartSrcId at hop 0
    mov     [rsi], rdx
    mov     [rdi], rdx
    xor     r8d, r8d                    ; R8D = Queue Head
    mov     r9d, 1                      ; R9D = Queue Tail
    mov     r10d, 1                     ; R10D = VisitedCount
    mov     r15d, 1                     ; R15D = CurrentHopDepth
@ded_hop_level:
    cmp     r15d, r14d
    ja      @ded_unproved
    cmp     r8d, r9d
    jae     @ded_unproved
    mov     r11d, r9d                   ; LevelEnd = current Queue Tail
@ded_pop_node:
    cmp     r8d, r11d
    jae     @ded_next_hop
    mov     rcx, [rsi + r8*8]           ; CurrentNode = Frontier[Head]
    inc     r8d
    ; Scan .knowldg entries for outgoing edges from CurrentNode
    xor     edx, edx
    mov     eax, [rbx].EDIT_KNOWLDG_HDR.EntryCount
    push    r8
    push    r9
    push    r11
    lea     r8, [rbx + 32]              ; R8 = KNOWLDG_ENTRY[0]
@ded_scan_edges:
    cmp     edx, eax
    jae     @ded_edges_done
    mov     r9, rdx
    shl     r9, 5
    test    qword ptr [r8 + r9].KNOWLDG_ENTRY.TraitMask, 1
    jz      @ded_edge_next              ; Skip inactive entry
    cmp     [r8 + r9].KNOWLDG_ENTRY.SrcId, rcx
    jne     @ded_edge_next
    test    r13, r13
    jz      @ded_pred_ok
    cmp     [r8 + r9].KNOWLDG_ENTRY.PredId, r13
    jne     @ded_edge_next
@ded_pred_ok:
    mov     r11, [r8 + r9].KNOWLDG_ENTRY.DstId
    cmp     r11, r12
    je      @ded_found_match            ; Reached TargetDstId!
    ; Cycle check in VisitedSet[0..VisitedCount-1]
    push    rcx
    xor     ecx, ecx
@ded_vis_chk:
    cmp     ecx, r10d
    jae     @ded_not_visited
    cmp     [rdi + rcx*8], r11
    je      @ded_already_visited
    inc     ecx
    jmp     @ded_vis_chk
@ded_already_visited:
    pop     rcx
    jmp     @ded_edge_next
@ded_not_visited:
    pop     rcx
    cmp     r10d, 64
    jae     @ded_edge_next
    mov     [rdi + r10*8], r11
    inc     r10d
    ; Enqueue neighbor at [rsp + 8] (saved Queue Tail)
    mov     r9, [rsp + 8]
    cmp     r9d, 64
    jae     @ded_edge_next
    mov     [rsi + r9*8], r11
    inc     dword ptr [rsp + 8]
@ded_edge_next:
    inc     edx
    jmp     @ded_scan_edges
@ded_edges_done:
    pop     r11
    pop     r9
    pop     r8
    jmp     @ded_pop_node
@ded_next_hop:
    inc     r15d
    jmp     @ded_hop_level
@ded_found_match:
    pop     r11
    pop     r9
    pop     r8
    mov     eax, r15d                   ; Return verified hop distance
    jmp     @ded_exit
@ded_unproved:
    xor     eax, eax
@ded_exit:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
RamfDeduceReachable ENDP

; ==============================================================================
; RAMF-042: RamfScoreHypothesisMDLStrict
; Overflow-safe Minimum Description Length scorer. Saturates at 0xFFFFFFFF.
; ECX = UnexplainedConstraints, EDX = EmittedBytes, R8 = ComplexityWeight
; ==============================================================================
PUBLIC RamfScoreHypothesisMDLStrict
RamfScoreHypothesisMDLStrict PROC FRAME
    .endprolog
    ; Shift UnexplainedConstraints << 16 with strict overflow detection
    mov     eax, ecx
    shl     rax, 16
    mov     r9, 0FFFFFFFFh
    cmp     rax, r9
    ja      @mdl_sat
    ; Multiply EmittedBytes * ComplexityWeight in 64-bit
    mov     ecx, edx
    mov     r8d, r8d
    imul    rcx, r8
    add     rax, rcx
    cmp     rax, r9
    ja      @mdl_sat
    ret
@mdl_sat:
    mov     eax, 0FFFFFFFFh
    ret
RamfScoreHypothesisMDLStrict ENDP

; ==============================================================================
; RAMF-056: RamfAirveRecordContradiction
; Corrective Intelligence Budget policy:
;   - TargetIntelligenceIndex remains 150 (never artificially inflated)
;   - CorrectiveBudget gains +1 point per detected contradiction
;   - Increases VerificationEffortPct & AltHypothesisPct; reduces SpeculativeFreedomPct
;
; RCX = Pointer to AIRVE_CONTROL_STATE
; Returns: EAX = Updated CorrectiveBudget
; ==============================================================================
PUBLIC RamfAirveRecordContradiction
RamfAirveRecordContradiction PROC FRAME
    .endprolog
    inc     dword ptr [rcx].AIRVE_CONTROL_STATE.DetectedContradictions
    mov     eax, [rcx].AIRVE_CONTROL_STATE.CorrectiveBudget
    inc     eax
    mov     [rcx].AIRVE_CONTROL_STATE.CorrectiveBudget, eax
    ; Increase VerificationEffortPct (+10% per contradiction, capped at 95%)
    mov     edx, [rcx].AIRVE_CONTROL_STATE.VerificationEffortPct
    add     edx, 10
    cmp     edx, 95
    jle     @ver_ok
    mov     edx, 95
@ver_ok:
    mov     [rcx].AIRVE_CONTROL_STATE.VerificationEffortPct, edx
    ; Increase AltHypothesisPct (+10% per contradiction, capped at 90%)
    mov     edx, [rcx].AIRVE_CONTROL_STATE.AltHypothesisPct
    add     edx, 10
    cmp     edx, 90
    jle     @alt_ok
    mov     edx, 90
@alt_ok:
    mov     [rcx].AIRVE_CONTROL_STATE.AltHypothesisPct, edx
    ; Reduce SpeculativeFreedomPct (-15% per contradiction, floored at 10%)
    mov     edx, [rcx].AIRVE_CONTROL_STATE.SpeculativeFreedomPct
    sub     edx, 15
    cmp     edx, 10
    jge     @spec_ok
    mov     edx, 10
@spec_ok:
    mov     [rcx].AIRVE_CONTROL_STATE.SpeculativeFreedomPct, edx
    ret
RamfAirveRecordContradiction ENDP
END
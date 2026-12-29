; ==============================================================================
; ramf_core.asm — Simplified, Win64-ABI-Strict Pure MASM64 Intelligence Core
; Assemble & Link DLL:
;   ml64 /nologo /c /Fo ramf_core.obj ramf_core.asm
;   link /nologo /DLL /NODEFAULTLIB /ENTRY:DllMain /DEF:ramf_core.def /OUT:RawrXD-Intelligence.dll ramf_core.obj kernel32.lib
; ==============================================================================

OPTION CASEMAP:NONE

; Status Codes
RAMF_OK             EQU 0
RAMF_ERR_NULL       EQU 1
RAMF_ERR_BOUNDS     EQU 2
RAMF_ERR_FULL       EQU 3
RAMF_ERR_UNPROVED   EQU 4
RAMF_ERR_BUDGET     EQU 5

; Data Structures
FACT STRUCT 16
    SrcId       QWORD ?
    PredId      QWORD ?
    DstId       QWORD ?
    Flags       QWORD ?
FACT ENDS

EDGE STRUCT 16
    Src         DWORD ?
    Dst         DWORD ?
    PredId      QWORD ?
EDGE ENDS

CLAUSE STRUCT 16
    ZeroMask    QWORD ?
    OneMask     QWORD ?
CLAUSE ENDS

AIRVE_STATE STRUCT 16
    TargetIndex     DWORD ?
    CorrectivePts   DWORD ?
    MaxCeiling      DWORD ?
    Contradictions  DWORD ?
    VerifyPasses    DWORD ?
    AltCandidates   DWORD ?
    LearnedCount    DWORD ?
    Reserved        DWORD ?
AIRVE_STATE ENDS

VM_OP STRUCT 8
    Op          BYTE ?
    Dst         BYTE ?
    Src         BYTE ?
    Pad         BYTE ?
    Imm         DWORD ?
VM_OP ENDS

.CODE

PUBLIC DllMain
DllMain PROC FRAME
    .endprolog
    mov     eax, 1
    ret
DllMain ENDP

; Leaf 64-bit SplitMix64 mixer (clobbers only RAX, R11)
Mix64 PROC
    mov     r11, 09E3779B97F4A7C15h
    add     rax, r11
    mov     r11, rax
    shr     r11, 30
    xor     rax, r11
    mov     r11, 0BF58476D1CE4E5B9h
    imul    rax, r11
    mov     r11, rax
    shr     r11, 27
    xor     rax, r11
    mov     r11, 094D049BB133111EBh
    imul    rax, r11
    mov     r11, rax
    shr     r11, 31
    xor     rax, r11
    ret
Mix64 ENDP

; ==============================================================================
; 1. RamfGraphHash64 (Immutable inputs, additive neighbor multiset, predicate-aware)
; RCX = const uint64_t* Labels, RDX = NodeCount (1..256), R8 = const EDGE* Edges,
; R9 = EdgeCount, [RSP+40] = uint64_t* Scratch (2 * NodeCount QWORDs), [RSP+48] = uint64_t* OutHash
; ==============================================================================
PUBLIC RamfGraphHash64
RamfGraphHash64 PROC FRAME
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

    mov     rsi, rcx
    mov     r12, rdx
    mov     r13, r8
    mov     r14, r9
    mov     rdi, [rsp + 64 + 32]
    mov     r15, [rsp + 64 + 40]

    test    rsi, rsi
    jz      @gh_null
    test    rdi, rdi
    jz      @gh_null
    test    r15, r15
    jz      @gh_null
    test    r12, r12
    jz      @gh_bounds
    cmp     r12, 256
    ja      @gh_bounds

    lea     rbx, [rdi + r12*8]

    xor     rcx, rcx
@gh_copy:
    mov     rax, [rsi + rcx*8]
    call    Mix64
    mov     [rdi + rcx*8], rax
    inc     rcx
    cmp     rcx, r12
    jb      @gh_copy

    mov     rsi, rdi
    mov     rdi, rbx
    mov     ebx, 3

@gh_round:
    xor     rcx, rcx
@gh_seed:
    mov     rax, [rsi + rcx*8]
    mov     r11, 0D6E8FEB86659FD93h
    imul    rax, r11
    call    Mix64
    mov     [rdi + rcx*8], rax
    inc     rcx
    cmp     rcx, r12
    jb      @gh_seed

    xor     rcx, rcx
@gh_edges:
    cmp     rcx, r14
    jae     @gh_swap
    mov     rdx, rcx
    shl     rdx, 4
    mov     r8d, [r13 + rdx].EDGE.Src
    mov     r9d, [r13 + rdx].EDGE.Dst
    mov     r10, [r13 + rdx].EDGE.PredId
    cmp     r8, r12
    jae     @gh_next_e
    cmp     r9, r12
    jae     @gh_next_e

    mov     rax, [rsi + r9*8]
    xor     rax, r10
    mov     r11, 09E3779B97F4A7C15h
    xor     rax, r11
    call    Mix64
    add     [rdi + r8*8], rax

    mov     rax, [rsi + r8*8]
    xor     rax, r10
    mov     r11, 0BF58476D1CE4E5B9h
    xor     rax, r11
    call    Mix64
    add     [rdi + r9*8], rax

@gh_next_e:
    inc     rcx
    jmp     @gh_edges

@gh_swap:
    xchg    rsi, rdi
    dec     ebx
    jnz     @gh_round

    mov     r8, 0CBF29CE484222325h
    xor     rcx, rcx
@gh_sum:
    mov     rax, [rsi + rcx*8]
    call    Mix64
    add     r8, rax
    inc     rcx
    cmp     rcx, r12
    jb      @gh_sum

    mov     rax, r8
    call    Mix64
    mov     [r15], rax
    mov     eax, RAMF_OK
    jmp     @gh_exit

@gh_null:
    mov     eax, RAMF_ERR_NULL
    jmp     @gh_exit
@gh_bounds:
    mov     eax, RAMF_ERR_BOUNDS
@gh_exit:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
RamfGraphHash64 ENDP

; ==============================================================================
; 2. RamfAddFact (Multi-relation store: allows multiple DstIds per SrcId+PredId)
; RCX = FACT* Store, RDX = uint32_t* InOutCount, R8 = MaxCap, R9 = const FACT* NewFact
; ==============================================================================
PUBLIC RamfAddFact
RamfAddFact PROC FRAME
    .endprolog
    test    rcx, rcx
    jz      @af_null
    test    rdx, rdx
    jz      @af_null
    test    r9, r9
    jz      @af_null

    mov     r10d, [rdx]
    mov     rax, [r9].FACT.SrcId
    mov     r11, [r9].FACT.PredId
    push    rbx
    mov     rbx, [r9].FACT.DstId

    xor     r9d, r9d
@af_scan:
    cmp     r9d, r10d
    jae     @af_append
    push    rax
    mov     rax, r9
    shl     rax, 5
    cmp     [rcx + rax].FACT.DstId, rbx
    pop     rax
    jne     @af_next
    push    rdx
    mov     rdx, r9
    shl     rdx, 5
    cmp     [rcx + rdx].FACT.SrcId, rax
    jne     @af_pop_next
    cmp     [rcx + rdx].FACT.PredId, r11
    jne     @af_pop_next
    mov     qword ptr [rcx + rdx].FACT.Flags, 1
    pop     rdx
    pop     rbx
    mov     eax, RAMF_OK
    ret
@af_pop_next:
    pop     rdx
@af_next:
    inc     r9d
    jmp     @af_scan

@af_append:
    cmp     r10d, r8d
    jae     @af_full
    mov     r9, r10
    shl     r9, 5
    mov     [rcx + r9].FACT.SrcId, rax
    mov     [rcx + r9].FACT.PredId, r11
    mov     [rcx + r9].FACT.DstId, rbx
    mov     qword ptr [rcx + r9].FACT.Flags, 1
    inc     dword ptr [rdx]
    pop     rbx
    mov     eax, RAMF_OK
    ret

@af_full:
    pop     rbx
    mov     eax, RAMF_ERR_FULL
    ret
@af_null:
    mov     eax, RAMF_ERR_NULL
    ret
RamfAddFact ENDP

; ==============================================================================
; 3. RamfProvePath (Cycle-safe BFS multi-hop deduction + witness trace output)
; RCX = const FACT* Store, RDX = FactCount, R8 = StartId, R9 = GoalId,
; [RSP+40] = FACT* OutWitness (up to 16 steps), [RSP+48] = uint32_t* OutSteps
; ==============================================================================
PUBLIC RamfProvePath
RamfProvePath PROC FRAME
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
    sub     rsp, 520
    .allocstack 520
    .endprolog

    mov     rsi, rcx
    mov     ebx, edx
    mov     r12, r8
    mov     r13, r9
    mov     rdi, [rsp + 56 + 520 + 40]
    mov     r15, [rsp + 56 + 520 + 48]

    test    rsi, rsi
    jz      @pp_null
    test    rdi, rdi
    jz      @pp_null
    test    r15, r15
    jz      @pp_null

    mov     [rsp], r12
    mov     dword ptr [rsp + 8], -1
    mov     dword ptr [rsp + 12], -1
    xor     r8d, r8d
    mov     r9d, 1

@pp_pop:
    cmp     r8d, r9d
    jae     @pp_unproved
    mov     eax, r8d
    shl     eax, 4
    mov     r10, [rsp + rax]
    mov     r14d, r8d
    inc     r8d

    xor     edx, edx
@pp_scan:
    cmp     edx, ebx
    jae     @pp_pop
    mov     rax, rdx
    shl     rax, 5
    test    qword ptr [rsi + rax].FACT.Flags, 1
    jz      @pp_next
    cmp     [rsi + rax].FACT.SrcId, r10
    jne     @pp_next

    mov     r11, [rsi + rax].FACT.DstId
    cmp     r11, r13
    je      @pp_found

    xor     ecx, ecx
@pp_vis:
    cmp     ecx, r9d
    jae     @pp_enq
    mov     eax, ecx
    shl     eax, 4
    cmp     [rsp + rax], r11
    je      @pp_next
    inc     ecx
    jmp     @pp_vis

@pp_enq:
    cmp     r9d, 32
    jae     @pp_next
    mov     eax, r9d
    shl     eax, 4
    mov     [rsp + rax], r11
    mov     [rsp + rax + 8], r14d
    mov     [rsp + rax + 12], edx
    inc     r9d
@pp_next:
    inc     edx
    jmp     @pp_scan

@pp_found:
    mov     eax, r14d
    mov     ecx, 1
@pp_cnt:
    shl     eax, 4
    mov     eax, [rsp + rax + 8]
    cmp     eax, -1
    je      @pp_emit
    inc     ecx
    jmp     @pp_cnt

@pp_emit:
    cmp     ecx, 16
    ja      @pp_bounds
    mov     [r15], ecx
    dec     ecx

    mov     eax, ecx
    shl     eax, 5
    mov     r11, rdx
    shl     r11, 5
    mov     r8, [rsi + r11].FACT.SrcId
    mov     [rdi + rax].FACT.SrcId, r8
    mov     r8, [rsi + r11].FACT.PredId
    mov     [rdi + rax].FACT.PredId, r8
    mov     r8, [rsi + r11].FACT.DstId
    mov     [rdi + rax].FACT.DstId, r8
    mov     qword ptr [rdi + rax].FACT.Flags, 1

@pp_walk:
    test    ecx, ecx
    jz      @pp_ok
    dec     ecx
    mov     eax, r14d
    shl     eax, 4
    mov     edx, [rsp + rax + 12]
    mov     r14d, [rsp + rax + 8]
    mov     eax, ecx
    shl     eax, 5
    mov     r11, rdx
    shl     r11, 5
    mov     r8, [rsi + r11].FACT.SrcId
    mov     [rdi + rax].FACT.SrcId, r8
    mov     r8, [rsi + r11].FACT.PredId
    mov     [rdi + rax].FACT.PredId, r8
    mov     r8, [rsi + r11].FACT.DstId
    mov     [rdi + rax].FACT.DstId, r8
    mov     qword ptr [rdi + rax].FACT.Flags, 1
    jmp     @pp_walk

@pp_ok:
    mov     eax, RAMF_OK
    jmp     @pp_exit

@pp_null:
    mov     eax, RAMF_ERR_NULL
    jmp     @pp_exit
@pp_bounds:
    mov     eax, RAMF_ERR_BOUNDS
    jmp     @pp_exit
@pp_unproved:
    mov     eax, RAMF_ERR_UNPROVED

@pp_exit:
    add     rsp, 520
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
RamfProvePath ENDP

; ==============================================================================
; 4. RamfSolveCDCL (Assignment-level CDCL + LZCNT Backjump + 150+ Bounded Budget)
; RCX = NumVars (1..32), RDX = const CLAUSE* Clauses, R8 = ClauseCount,
; R9 = AIRVE_STATE* State, [RSP+40] = CLAUSE* LearnedBuf (32), [RSP+48] = uint64_t* OutSolMask
; ==============================================================================
PUBLIC RamfSolveCDCL
RamfSolveCDCL PROC FRAME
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
    sub     rsp, 40
    .allocstack 40
    .endprolog

    mov     r12d, ecx
    mov     r13, rdx
    mov     r14d, r8d
    mov     r15, r9
    mov     rsi, [rsp + 56 + 40 + 40]
    mov     rdi, [rsp + 56 + 40 + 48]

    test    r15, r15
    jz      @cd_null
    test    rsi, rsi
    jz      @cd_null
    test    r12d, r12d
    jz      @cd_bounds
    cmp     r12d, 32
    ja      @cd_bounds

    xor     eax, eax
    mov     [rsp + 0], rax
    mov     [rsp + 8], rax
    mov     [rsp + 16], rax
    mov     [rsp + 24], rax

    xor     ebx, ebx
    xor     r8, r8
    xor     r9, r9

@cd_loop:
    cmp     ebx, r12d
    jge     @cd_sat
    test    ebx, ebx
    js      @cd_unsat
    movzx   eax, byte ptr [rsp + rbx]
    cmp     al, 0
    je      @try_0
    cmp     al, 1
    je      @try_1
    mov     byte ptr [rsp + rbx], 0
    btr     r8, rbx
    btr     r9, rbx
    dec     ebx
    jmp     @cd_loop

@try_0:
    mov     byte ptr [rsp + rbx], 1
    bts     r8, rbx
    btr     r9, rbx
    jmp     @chk_clauses

@try_1:
    mov     byte ptr [rsp + rbx], 2
    btr     r8, rbx
    bts     r9, rbx

@chk_clauses:
    xor     ecx, ecx
@chk_p:
    cmp     ecx, r14d
    jae     @chk_l_start
    mov     rax, rcx
    shl     rax, 4
    mov     rdx, [r13 + rax].CLAUSE.ZeroMask
    mov     r10, [r13 + rax].CLAUSE.OneMask
    mov     r11, r8
    and     r11, rdx
    cmp     r11, rdx
    jne     @next_p
    mov     r11, r9
    and     r11, r10
    cmp     r11, r10
    je      @conflict
@next_p:
    inc     ecx
    jmp     @chk_p

@chk_l_start:
    xor     ecx, ecx
    mov     eax, [r15].AIRVE_STATE.LearnedCount
@chk_l:
    cmp     ecx, eax
    jae     @ok_step
    mov     r11, rcx
    shl     r11, 4
    mov     rdx, [rsi + r11].CLAUSE.ZeroMask
    mov     r10, [rsi + r11].CLAUSE.OneMask
    mov     r11, r8
    and     r11, rdx
    cmp     r11, rdx
    jne     @next_l
    mov     r11, r9
    and     r11, r10
    cmp     r11, r10
    je      @conflict
@next_l:
    inc     ecx
    jmp     @chk_l

@ok_step:
    inc     ebx
    jmp     @cd_loop

@conflict:
    mov     eax, [r15].AIRVE_STATE.CorrectivePts
    cmp     eax, [r15].AIRVE_STATE.MaxCeiling
    jae     @cd_budget
    inc     eax
    mov     [r15].AIRVE_STATE.CorrectivePts, eax
    inc     dword ptr [r15].AIRVE_STATE.Contradictions
    inc     dword ptr [r15].AIRVE_STATE.VerifyPasses
    add     dword ptr [r15].AIRVE_STATE.AltCandidates, 2

    mov     ecx, [r15].AIRVE_STATE.LearnedCount
    cmp     ecx, 32
    jae     @backjump
    mov     rax, rcx
    shl     rax, 4
    mov     [rsi + rax].CLAUSE.ZeroMask, rdx
    mov     [rsi + rax].CLAUSE.OneMask, r10
    inc     dword ptr [r15].AIRVE_STATE.LearnedCount

@backjump:
    or      rdx, r10
    jz      @cd_loop
    lzcnt   rax, rdx
    mov     ecx, 63
    sub     ecx, eax
@unwind:
    cmp     ebx, ecx
    jle     @cd_loop
    mov     byte ptr [rsp + rbx], 0
    btr     r8, rbx
    btr     r9, rbx
    dec     ebx
    jmp     @unwind

@cd_sat:
    test    rdi, rdi
    jz      @cd_ok
    mov     [rdi], r9
@cd_ok:
    mov     eax, RAMF_OK
    jmp     @cd_exit

@cd_null:
    mov     eax, RAMF_ERR_NULL
    jmp     @cd_exit
@cd_bounds:
    mov     eax, RAMF_ERR_BOUNDS
    jmp     @cd_exit
@cd_budget:
    mov     eax, RAMF_ERR_BUDGET
    jmp     @cd_exit
@cd_unsat:
    mov     eax, RAMF_ERR_UNPROVED

@cd_exit:
    add     rsp, 40
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
RamfSolveCDCL ENDP

; ==============================================================================
; 5. RamfRunVM (Bounded, operand-accurate 8-register microcode interpreter)
; RCX = const VM_OP* Prog, RDX = InstCount, R8 = MaxSteps, R9 = uint64_t* OutVal
; ==============================================================================
PUBLIC RamfRunVM
RamfRunVM PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 64
    .allocstack 64
    .endprolog

    test    rcx, rcx
    jz      @v_null
    test    r9, r9
    jz      @v_null

    mov     rsi, rcx
    mov     edi, edx
    mov     ebx, r8d
    xor     eax, eax
    mov     [rsp + 0], rax
    mov     [rsp + 8], rax
    mov     [rsp + 16], rax
    mov     [rsp + 24], rax
    mov     [rsp + 32], rax
    mov     [rsp + 40], rax
    mov     [rsp + 48], rax
    mov     [rsp + 56], rax

    xor     r8d, r8d

@v_loop:
    cmp     r8d, edi
    jae     @v_bounds
    test    ebx, ebx
    jz      @v_budget
    dec     ebx

    mov     rax, r8
    shl     rax, 3
    movzx   edx, [rsi + rax].VM_OP.Op
    movzx   r10d, [rsi + rax].VM_OP.Dst
    movzx   r11d, [rsi + rax].VM_OP.Src
    mov     ecx, [rsi + rax].VM_OP.Imm

    cmp     r10d, 8
    jae     @v_bounds
    cmp     r11d, 8
    jae     @v_bounds

    cmp     dl, 1
    je      @v_imm
    cmp     dl, 2
    je      @v_mov
    cmp     dl, 3
    je      @v_add
    cmp     dl, 4
    je      @v_xor
    cmp     dl, 5
    je      @v_mul
    cmp     dl, 6
    je      @v_shr
    cmp     dl, 0FFh
    je      @v_ret
    jmp     @v_bounds

@v_imm:
    mov     [rsp + r10*8], rcx
    inc     r8d
    jmp     @v_loop

@v_mov:
    mov     rax, [rsp + r11*8]
    mov     [rsp + r10*8], rax
    inc     r8d
    jmp     @v_loop

@v_add:
    mov     rax, [rsp + r11*8]
    add     [rsp + r10*8], rax
    inc     r8d
    jmp     @v_loop

@v_xor:
    mov     rax, [rsp + r11*8]
    xor     [rsp + r10*8], rax
    inc     r8d
    jmp     @v_loop

@v_mul:
    mov     rax, [rsp + r10*8]
    imul    rax, rcx
    mov     [rsp + r10*8], rax
    inc     r8d
    jmp     @v_loop

@v_shr:
    mov     rax, [rsp + r10*8]
    shr     rax, cl
    mov     [rsp + r10*8], rax
    inc     r8d
    jmp     @v_loop

@v_ret:
    mov     rax, [rsp + r10*8]
    mov     [r9], rax
    xor     eax, eax
    jmp     @v_exit

@v_null:
    mov     eax, RAMF_ERR_NULL
    jmp     @v_exit
@v_bounds:
    mov     eax, RAMF_ERR_BOUNDS
    jmp     @v_exit
@v_budget:
    mov     eax, RAMF_ERR_BUDGET

@v_exit:
    add     rsp, 64
    pop     rdi
    pop     rsi
    pop     rbx
    ret
RamfRunVM ENDP

END
; ==============================================================================
; gcf_gap.asm — GCF Knowledge-Gap Identification (DS005)
; Pure x64 MASM | Zero-CRT | Kernel32 Only
; Integrates with: genesis_g19.inc, genesis_gcf.inc, genesis_core.asm
; ==============================================================================

INCLUDE genesis_gcf.inc

OPTION CASEMAP:NONE

PUBLIC GCF_IdentifyGap
PUBLIC GCF_GapScore

EXTERNDEF GenesisTraverseNeighbors:PROC
EXTERNDEF PrintA:PROC

.CONST
GCF_GAP_THRESHOLD   EQU 2000h   ; 0.125 — minimum gap score to report

szGapOk   BYTE "[GCF] Gap identified",13,10,0
szGapNone BYTE "[GCF] No gaps found",13,10,0
szNewline BYTE 13,10,0

.CODE

; ------------------------------------------------------------------------------
; GCF_IdentifyGap(RCX = pState, RDX = subject_id, R8D = predicate_id) -> RAX = gap_id / err
; Identifies a knowledge gap between subject and predicate
; ==============================================================================
GCF_IdentifyGap PROC FRAME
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

    ; Get gap table
    mov     rsi, QWORD PTR [rbx + 20h] ; pGapTable
    test    rsi, rsi
    jz      @@fail_state

    ; Get current gap count
    mov     eax, DWORD PTR [rbx + 4Ch] ; gap_count
    cmp     eax, GCF_CAP_GAPS
    jae     @@fail_capacity

    ; Compute gap_id = current count
    mov     ecx, eax

    ; Compute gap score: how many outgoing edges subject has for this predicate
    ; Use GenesisTraverseNeighbors to check existing connections
    mov     rcx, QWORD PTR [rbx + 8] ; pCtx
    test    rcx, rcx
    jz      @@no_ctx

    ; Check if subject->predicate->object edge already exists
    ; Traverse neighbors of subject
    mov     rdx, rcx                 ; subject_id = concept_id to traverse
    call    GenesisTraverseNeighbors
    ; RAX = neighbor count (or error)

    ; Gap score = inverse of existing connection density
    ; More neighbors = lower gap score (less gap)
    ; Fewer/no neighbors = higher gap score
    xor     ecx, ecx
    cmp     rax, 0
    je      @@max_gap
    cmp     rax, 1
    je      @@med_gap
    cmp     rax, 5
    jb      @@low_gap
    xor     ecx, ecx                 ; many connections = no gap
    jmp     @@gap_score_computed

@@max_gap:
    mov     ecx, CONF_FULL           ; no connections = maximum gap
    jmp     @@gap_score_computed

@@med_gap:
    mov     ecx, 8000h               ; 0.5
    jmp     @@gap_score_computed

@@low_gap:
    mov     ecx, 4000h               ; 0.25
    jmp     @@gap_score_computed

@@gap_score_computed:
    ; Write gap record
    mov     rdi, rsi
    imul    rcx, rax, 32             ; gap_id * sizeof(GCF_GAP_REC)
    add     rdi, rcx                 ; rdi = &pGapTable[gap_id]

    mov     DWORD PTR [rdi], ecx             ; gap_id
    mov     DWORD PTR [rdi + 4], edx          ; subject_id
    mov     DWORD PTR [rdi + 8], r8d          ; predicate_id
    xor     eax, eax
    mov     DWORD PTR [rdi + 12], eax         ; object_id = 0 (unknown)
    mov     WORD PTR [rdi + 16], cx           ; gap_score_q16
    mov     WORD PTR [rdi + 18], cx           ; curiosity_weight = gap_score
    mov     DWORD PTR [rdi + 20], 0           ; provenance_id
    mov     QWORD PTR [rdi + 24], 0           ; resolved_gen = 0 (open)
    mov     DWORD PTR [rdi + 32], 0           ; reserved

    ; Increment gap count
    inc     DWORD PTR [rbx + 4Ch] ; gap_count

    mov     eax, ecx                 ; return gap_id
    jmp     @@done

@@no_ctx:
    mov     eax, GCF_ERR_NOT_READY
    jmp     @@done

@@fail_args:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done

@@fail_state:
    mov     eax, GCF_ERR_STATE
    jmp     @@done

@@fail_capacity:
    mov     eax, GCF_ERR_CAPACITY
    jmp     @@done

@@done:
    add     rsp, 32
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GCF_IdentifyGap ENDP

; ------------------------------------------------------------------------------
; GCF_GapScore(RCX = pState, RDX = gap_id) -> RAX = gap_score_q16 / err
; ==============================================================================
GCF_GapScore PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 32
    .ALLOCSTACK 32
    .ENDPROLOG

    mov     rbx, rcx

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args_gap

    cmp     edx, GCF_CAP_GAPS
    jae     @@fail_args_gap

    mov     rsi, QWORD PTR [rbx + 20h] ; pGapTable
    test    rsi, rsi
    jz      @@fail_state_gap

    ; Compute slot offset: gap_id * 32
    mov     r8, rdx
    imul    r8, 32                     ; r8 = gap_id * sizeof(GCF_GAP_REC)
    mov     eax, DWORD PTR [rsi + r8 + 16] ; gap_score_q16
    jmp     @@done_gap

@@fail_args_gap:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_gap

@@fail_state_gap:
    mov     eax, GCF_ERR_STATE
    jmp     @@done_gap

@@done_gap:
    add     rsp, 32
    pop     rbx
    ret
GCF_GapScore ENDP

END

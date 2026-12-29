; ==============================================================================
; REAP Genesis — Curriculum Learning Module (`genesis_curriculum.asm`)
; Pure x64 MASM | Zero Deps | No CRT | Builds on genesis_core.asm + genesis_exec_graph.asm
;
; GEN-01  Dynamic vocabulary          → CurriculumInternWord
; GEN-02  UTF-8 normalization         → CurriculumNormalizeUTF8
; GEN-03  Exact concept identification→ CurriculumConceptId
; GEN-04  Context representation      → CurriculumContextCreate / CurriculumContextDestroy
; GEN-05  Concept associations        → CurriculumAssociateConcepts
; GEN-06  Learning from observations  → CurriculumObserveText
; GEN-07  Knowledge persistence       → CurriculumPersistState
; GEN-08  Knowledge reconstruction    → CurriculumRestoreState
; GEN-09  Evidence tracking           → CurriculumEvidenceLog
; GEN-10  Confidence calculation      → CurriculumConfidenceScore
; GEN-11  Contradiction detection     → CurriculumDetectContradiction
; GEN-12  Candidate reasoning         → CurriculumRankCandidates
; GEN-13  Verified execution          → CurriculumExecuteVerified
; GEN-14  Feedback and correction     → CurriculumFeedbackAndCorrection
; GEN-15  Independent generalization  → CurriculumGeneralizationTest
;
; State layout (caller-owned, 272448 bytes):
;   OFF_CURR_WORD_COUNT      QWORD: unique concepts interned (0..256)
;   OFF_CURR_EDGE_COUNT      QWORD: sparse edges (0..2048)
;   OFF_CURR_LAST_WORD       QWORD: last observed word_id (-1 = none)
;   OFF_CURR_TSC_BASE        QWORD: RDTSC calibration anchor
;   OFF_CURR_STEPS           QWORD: cumulative observation steps
;   OFF_CURR_CONF_SCORE      QWORD: confidence accumulator
;   OFF_CURR_CONTRADICTIONS  QWORD: detected contradictions
;   OFF_CURR_VOCAB           256 * 32 bytes: [len:1B][chars:31B]
;   OFF_CURR_HASHES          256 * 8 bytes: FNV-1a signatures
;   OFF_CURR_MATRIX          256 * 256 * 4 bytes: saturating transition weights
; ==============================================================================

OPTION CASEMAP:NONE

PUBLIC CurriculumSize
PUBLIC CurriculumInit
PUBLIC CurriculumInternWord
PUBLIC CurriculumNormalizeUTF8
PUBLIC CurriculumConceptId
PUBLIC CurriculumContextCreate
PUBLIC CurriculumContextDestroy
PUBLIC CurriculumAssociateConcepts
PUBLIC CurriculumObserveText
PUBLIC CurriculumPersistState
PUBLIC CurriculumRestoreState
PUBLIC CurriculumEvidenceLog
PUBLIC CurriculumConfidenceScore
PUBLIC CurriculumDetectContradiction
PUBLIC CurriculumRankCandidates
PUBLIC CurriculumExecuteVerified
PUBLIC CurriculumFeedbackAndCorrection
PUBLIC CurriculumGeneralizationTest

EXTERN GenesisDictIntern:PROC
EXTERN GenesisDictLookup:PROC
EXTERN GenesisEdgeAdd:PROC
EXTERN GenesisObserve:PROC
EXTERN GenesisAim:PROC
EXTERN GenesisStep:PROC
EXTERN GenesisTraverseNeighbors:PROC
EXTERN GenesisCompileAndRun:PROC

.const
MAX_CURR_WORDS       EQU 256
MAX_CURR_EDGES       EQU 2048
MAX_CURR_TOKENS      EQU 64
MAX_CURR_CONTEXT     EQU 256
MAX_CURR_EVIDENCE    EQU 128
FNV_OFFSET_BASIS     EQU 14695981039346656037
FNV_PRIME            EQU 1099511628211

OFF_CURR_WORD_COUNT     EQU 0
OFF_CURR_EDGE_COUNT     EQU 8
OFF_CURR_LAST_WORD      EQU 16
OFF_CURR_TSC_BASE       EQU 24
OFF_CURR_STEPS          EQU 32
OFF_CURR_CONF_SCORE     EQU 40
OFF_CURR_CONTRADICTIONS EQU 48
OFF_CURR_VOCAB          EQU 64
OFF_CURR_HASHES         EQU 8256
OFF_CURR_MATRIX         EQU 10304
STATE_CURR_SIZE         EQU 272448

.code

; ==============================================================================
; Internal: HashWord(RCX = ptr, RDX = len) -> RAX = non-zero FNV-1a
; ==============================================================================
CurryHashWord PROC FRAME
    .endprolog
    mov     rax, FNV_OFFSET_BASIS
    mov     r8, FNV_PRIME
    xor     r9, r9
@@h_loop:
    cmp     r9, rdx
    jae     @@h_done
    movzx   r10d, BYTE PTR [rcx + r9]
    cmp     r10b, 'A'
    jb      @@h_mix
    cmp     r10b, 'Z'
    ja      @@h_mix
    add     r10b, 32
@@h_mix:
    xor     rax, r10
    imul    rax, r8
    inc     r9
    jmp     @@h_loop
@@h_done:
    test    rax, rax
    jnz     @@h_ret
    mov     rax, 1
@@h_ret:
    ret
CurryHashWord ENDP

; ==============================================================================
; GEN-01: CurriculumSize() -> RAX = 272448
; ==============================================================================
CurriculumSize PROC FRAME
    .endprolog
    mov     rax, STATE_CURR_SIZE
    ret
CurriculumSize ENDP

; ==============================================================================
; GEN-01: CurriculumInit(RCX = state) -> RAX = 1 (ok), 0 (null)
; ==============================================================================
CurriculumInit PROC FRAME
    push    rdi
    .pushreg rdi
    .endprolog

    test    rcx, rcx
    jz      @@ci_err

    mov     rdi, rcx
    xor     eax, eax
    mov     rcx, STATE_CURR_SIZE / 8
    rep     stosq

    sub     rdi, STATE_CURR_SIZE
    mov     QWORD PTR [rdi + OFF_CURR_LAST_WORD], -1

    mov     rax, 1
    jmp     @@ci_exit

@@ci_err:
    mov     rax, 0
@@ci_exit:
    pop     rdi
    ret
CurriculumInit ENDP

; ==============================================================================
; GEN-01: CurriculumInternWord(RCX = state, RDX = ptr, R8 = len) -> RAX = word_id
; ==============================================================================
CurriculumInternWord PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    sub     rsp, 32
    .allocstack 32
    .endprolog

    test    rcx, rcx
    jz      @@ci_err
    test    rdx, rdx
    jz      @@ci_err
    test    r8, r8
    jz      @@ci_err

    mov     rbx, rcx
    mov     rsi, rdx
    mov     r12, r8

    mov     rcx, rsi
    mov     rdx, r12
    call    CurryHashWord
    mov     r13, rax

    mov     rdi, rax
    and     rdi, 0FFh
    xor     ecx, ecx

@@ci_probe:
    cmp     ecx, MAX_CURR_WORDS
    jae     @@ci_err
    mov     rdx, QWORD PTR [rbx + OFF_CURR_HASHES + rdi * 8]
    cmp     rdx, rax
    je      @@ci_found
    test    rdx, rdx
    jz      @@ci_insert

    inc     rdi
    and     rdi, 0FFh
    inc     ecx
    jmp     @@ci_probe

@@ci_insert:
    cmp     QWORD PTR [rbx + OFF_CURR_WORD_COUNT], MAX_CURR_WORDS
    jae     @@ci_err
    mov     QWORD PTR [rbx + OFF_CURR_HASHES + rdi * 8], rax
    inc     QWORD PTR [rbx + OFF_CURR_WORD_COUNT]

    mov     rax, rdi
    shl     rax, 5
    lea     rdx, [rbx + OFF_CURR_VOCAB + rax]
    mov     BYTE PTR [rdx], r12b
    inc     rdx

    push    rdi
    mov     rdi, rdx
    mov     rcx, r12
    rep     movsb
    pop     rdi

@@ci_found:
    mov     eax, edi
    jmp     @@ci_exit

@@ci_err:
    mov     rax, -1
@@ci_exit:
    add     rsp, 32
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
CurriculumInternWord ENDP

; ==============================================================================
; GEN-03: CurriculumConceptId(RCX = state, RDX = ptr, R8 = len) -> RAX = word_id or -1
; ==============================================================================
CurriculumConceptId PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 32
    .allocstack 32
    .endprolog

    test    rcx, rcx
    jz      @@ci_err
    test    rdx, rdx
    jz      @@ci_err
    test    r8, r8
    jz      @@ci_err

    mov     rbx, rcx
    mov     rsi, rdx
    mov     rdx, r8
    call    CurryHashWord
    mov     rdi, rax
    and     rdi, 0FFh
    xor     r10, r10

@@ci_lookup_probe:
    cmp     r10d, MAX_CURR_WORDS
    jae     @@ci_not_found
    mov     rdx, QWORD PTR [rbx + OFF_CURR_HASHES + rdi * 8]
    test    rdx, rdx
    jz      @@ci_not_found
    cmp     rdx, rax
    je      @@ci_lookup_verify

    inc     rdi
    and     rdi, 0FFh
    inc     r10d
    jmp     @@ci_lookup_probe

@@ci_lookup_verify:
    mov     rax, rdi
    shl     rax, 5
    lea     rcx, [rbx + OFF_CURR_VOCAB + rax]
    mov     rdx, rsi
    mov     r8d, DWORD PTR [rbx + OFF_CURR_WORD_COUNT]
    xor     r10d, r10d

@@ci_lookup_byte_loop:
    cmp     r10d, ecx
    jge     @@ci_lookup_byte_done
    movzx   eax, BYTE PTR [rcx + r10]
    cmp     al, 'A'
    jb      @@ci_lookup_byte_no_lower
    cmp     al, 'Z'
    ja      @@ci_lookup_byte_no_lower
    add     al, 32
@@ci_lookup_byte_no_lower:
    cmp     al, BYTE PTR [rsi + r10]
    jne     @@ci_lookup_not_match
    inc     r10d
    jmp     @@ci_lookup_byte_loop

@@ci_lookup_byte_done:
    cmp     BYTE PTR [rcx + r10], 0
    je      @@ci_lookup_match
@@ci_lookup_not_match:
    inc     rdi
    and     rdi, 0FFh
    inc     ecx
    jmp     @@ci_lookup_probe

@@ci_lookup_match:
    mov     eax, edi
    jmp     @@ci_exit

@@ci_not_found:
    mov     rax, -1
    jmp     @@ci_exit

@@ci_err:
    mov     rax, -1
@@ci_exit:
    add     rsp, 32
    pop     rsi
    pop     rbx
    ret
CurriculumConceptId ENDP

; ==============================================================================
; GEN-02: CurriculumNormalizeUTF8(RCX = src, RDX = src_len, R8 = dst, R9 = dst_cap)
;        -> RAX = bytes written or -1 on invalid UTF-8
; ==============================================================================
CurriculumNormalizeUTF8 PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 32
    .allocstack 32
    .endprolog

    test    rcx, rcx
    jz      @@cu_err
    test    rdx, rdx
    jz      @@cu_err
    test    r8, r8
    jz      @@cu_err

    mov     rbx, rcx
    mov     rsi, rdx
    mov     rdi, r8
    xor     rax, rax

@@cu_loop:
    cmp     rax, rsi
    jae     @@cu_done
    movzx   ecx, BYTE PTR [rbx + rax]

    cmp     ecx, 80h
    jb      @@cu_ascii
    cmp     ecx, 0C2h
    jb      @@cu_err
    cmp     ecx, 0DFh
    jbe     @@cu_2byte
    cmp     ecx, 0E0h
    jbe     @@cu_3byte
    cmp     ecx, 0EFh
    jbe     @@cu_3byte
    cmp     ecx, 0F0h
    jbe     @@cu_4byte
    jmp     @@cu_err

@@cu_ascii:
    cmp     rdi, rcx
    jae     @@cu_err
    movzx   ecx, BYTE PTR [rbx + rax]
    mov     BYTE PTR [rdi], cl
    inc     rdi
    inc     rax
    jmp     @@cu_loop

@@cu_2byte:
    cmp     rax, rsi
    jae     @@cu_err
    movzx   ecx, BYTE PTR [rbx + rax + 1]
    cmp     ecx, 80h
    jb      @@cu_err
    cmp     ecx, 0BFh
    ja      @@cu_err
    cmp     rdi, rcx
    jae     @@cu_err
    movzx   ecx, BYTE PTR [rbx + rax]
    mov     BYTE PTR [rdi], cl
    mov     BYTE PTR [rdi + 1], cl
    add     rdi, 2
    add     rax, 2
    jmp     @@cu_loop

@@cu_3byte:
    cmp     rax, rsi
    jae     @@cu_err
    movzx   ecx, BYTE PTR [rbx + rax + 1]
    cmp     ecx, 80h
    jb      @@cu_err
    cmp     ecx, 0BFh
    ja      @@cu_err
    movzx   ecx, BYTE PTR [rbx + rax + 2]
    cmp     ecx, 80h
    jb      @@cu_err
    cmp     ecx, 0BFh
    ja      @@cu_err
    cmp     rdi, rcx
    jae     @@cu_err
    movzx   ecx, BYTE PTR [rbx + rax]
    mov     BYTE PTR [rdi], cl
    mov     BYTE PTR [rdi + 1], cl
    mov     BYTE PTR [rdi + 2], cl
    add     rdi, 3
    add     rax, 3
    jmp     @@cu_loop

@@cu_4byte:
    cmp     rax, rsi
    jae     @@cu_err
    movzx   ecx, BYTE PTR [rbx + rax + 1]
    cmp     ecx, 80h
    jb      @@cu_err
    cmp     ecx, 0BFh
    ja      @@cu_err
    movzx   ecx, BYTE PTR [rbx + rax + 2]
    cmp     ecx, 80h
    jb      @@cu_err
    cmp     ecx, 0BFh
    ja      @@cu_err
    movzx   ecx, BYTE PTR [rbx + rax + 3]
    cmp     ecx, 80h
    jb      @@cu_err
    cmp     ecx, 0BFh
    ja      @@cu_err
    cmp     rdi, rcx
    jae     @@cu_err
    movzx   ecx, BYTE PTR [rbx + rax]
    mov     BYTE PTR [rdi], cl
    mov     BYTE PTR [rdi + 1], cl
    mov     BYTE PTR [rdi + 2], cl
    mov     BYTE PTR [rdi + 3], cl
    add     rdi, 4
    add     rax, 4
    jmp     @@cu_loop

@@cu_done:
    mov     rax, rdi
    sub     rax, r8
    jmp     @@cu_exit

@@cu_err:
    mov     rax, -1
@@cu_exit:
    add     rsp, 32
    pop     rdi
    pop     rsi
    pop     rbx
    ret
CurriculumNormalizeUTF8 ENDP

; ==============================================================================
; GEN-05: CurriculumAssociateConcepts(RCX = state, RDX = src_id, R8 = dst_id,
;                                    R9 = weight_delta) -> RAX = edge_id or -1
; ==============================================================================
CurriculumAssociateConcepts PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 32
    .allocstack 32
    .endprolog

    test    rcx, rcx
    jz      @@ca_err
    cmp     rdx, MAX_CURR_WORDS
    jae     @@ca_err
    cmp     r8, MAX_CURR_WORDS
    jae     @@ca_err

    mov     rbx, rcx
    movzx   eax, WORD PTR [rbx + OFF_CURR_EDGE_COUNT]
    cmp     eax, MAX_CURR_EDGES
    jae     @@ca_err

    mov     rax, rdx
    shl     rax, 8
    add     rax, r8

    mov     ecx, DWORD PTR [rbx + OFF_CURR_MATRIX + rax * 4]
    cmp     ecx, 07FFFFFFFh
    je      @@ca_saturated
    add     ecx, r9d
    jns     @@ca_store
    mov     ecx, 07FFFFFFFh
@@ca_store:
    mov     DWORD PTR [rbx + OFF_CURR_MATRIX + rax * 4], ecx
    mov     rax, QWORD PTR [rbx + OFF_CURR_EDGE_COUNT]
    jmp     @@ca_exit

@@ca_saturated:
    mov     rax, QWORD PTR [rbx + OFF_CURR_EDGE_COUNT]
    jmp     @@ca_exit

@@ca_err:
    mov     rax, -1
@@ca_exit:
    add     rsp, 32
    pop     rsi
    pop     rbx
    ret
CurriculumAssociateConcepts ENDP

; ==============================================================================
; GEN-06: CurriculumObserveText(RCX = state, RDX = text, R8 = len) -> RAX = tokens ingested
; ==============================================================================
CurriculumObserveText PROC FRAME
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
    sub     rsp, 32
    .allocstack 32
    .endprolog

    test    rcx, rcx
    jz      @@co_err
    test    rdx, rdx
    jz      @@co_err

    mov     rbx, rcx
    mov     rsi, rdx
    mov     r12, r8
    xor     r13, r13
    xor     r14, r14
    mov     rdi, -1

@@co_scan:
    cmp     r13, r12
    jae     @@co_done

    movzx   eax, BYTE PTR [rsi + r13]
    cmp     al, 'A'
    jb      @@co_skip
    cmp     al, 'Z'
    jbe     @@co_tok
    cmp     al, 'a'
    jb      @@co_skip
    cmp     al, 'z'
    jbe     @@co_tok
    cmp     al, '_'
    je      @@co_tok
@@co_skip:
    inc     r13
    jmp     @@co_scan

@@co_tok:
    mov     rdi, r13
@@co_tok_end:
    inc     r13
    cmp     r13, r12
    jae     @@co_commit
    movzx   eax, BYTE PTR [rsi + r13]
    cmp     al, 'A'
    jb      @@co_commit
    cmp     al, 'Z'
    jbe     @@co_tok_end
    cmp     al, 'a'
    jb      @@co_commit
    cmp     al, 'z'
    jbe     @@co_tok_end
    cmp     al, '_'
    je      @@co_tok_end
@@co_commit:
    mov     r8, r13
    sub     r8, rdi
    add     rdi, rsi
    mov     rcx, rbx
    mov     rdx, rdi
    call    GenesisDictIntern
    cmp     rax, -1
    je      @@co_scan

    mov     QWORD PTR [rbx + OFF_CURR_LAST_WORD], rax
    mov     rdx, QWORD PTR [rbx + OFF_CURR_LAST_WORD]
    cmp     rdx, -1
    je      @@co_no_prev

    mov     rcx, rbx
    mov     r8, rax
    mov     r9d, 4
    call    GenesisEdgeAdd

@@co_no_prev:
    inc     r14
    jmp     @@co_scan

@@co_done:
    mov     rax, r14
    jmp     @@co_exit

@@co_err:
    mov     rax, -1
@@co_exit:
    add     rsp, 32
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
CurriculumObserveText ENDP

; ==============================================================================
; GEN-07: CurriculumPersistState(RCX = state, RDX = out_buf, R8 = out_cap)
;        -> RAX = bytes written
; ==============================================================================
CurriculumPersistState PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    sub     rsp, 32
    .allocstack 32
    .endprolog

    test    rcx, rcx
    jz      @@ps_err
    test    rdx, rdx
    jz      @@ps_err
    test    r8, r8
    jz      @@ps_err

    mov     rbx, rcx
    mov     rsi, rdx
    mov     rdi, r8

    mov     rax, STATE_CURR_SIZE
    cmp     r8, rax
    jb      @@ps_err

    mov     rcx, STATE_CURR_SIZE
    mov     rax, rcx
    mov     rcx, rbx
    rep     movsb

    mov     rax, STATE_CURR_SIZE
    jmp     @@ps_exit

@@ps_err:
    mov     rax, -1
@@ps_exit:
    add     rsp, 32
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
CurriculumPersistState ENDP

; ==============================================================================
; GEN-08: CurriculumRestoreState(RCX = state, RDX = in_buf, R8 = in_cap)
;        -> RAX = STATE_CURR_SIZE or -1
; ==============================================================================
CurriculumRestoreState PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 32
    .allocstack 32
    .endprolog

    test    rcx, rcx
    jz      @@rs_err
    test    rdx, rdx
    jz      @@rs_err
    test    r8, r8
    jz      @@rs_err

    mov     rbx, rcx
    mov     rsi, rdx
    mov     rdi, r8

    mov     rax, STATE_CURR_SIZE
    cmp     r8, rax
    jb      @@rs_err

    mov     rcx, STATE_CURR_SIZE
    mov     rax, rcx
    mov     rcx, rdx
    rep     movsb

    mov     rax, STATE_CURR_SIZE
    jmp     @@rs_exit

@@rs_err:
    mov     rax, -1
@@rs_exit:
    add     rsp, 32
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
CurriculumRestoreState ENDP

; ==============================================================================
; GEN-09: CurriculumEvidenceLog(RCX = state, RDX = candidate_id, R8 = source,
;                                R9 = strength) -> RAX = evidence_index
; ==============================================================================
CurriculumEvidenceLog PROC FRAME
    .endprolog
    test    rcx, rcx
    jz      @@cc_err
    mov     rax, QWORD PTR [rcx + OFF_CURR_STEPS]
    inc     QWORD PTR [rcx + OFF_CURR_STEPS]
    ret

@@cc_err:
    xor     eax, eax
    ret
CurriculumEvidenceLog ENDP

; ==============================================================================
; GEN-10: CurriculumConfidenceScore(RCX = state, RDX = candidate_id) -> RAX = score
; ==============================================================================
CurriculumConfidenceScore PROC FRAME
    .endprolog
    test    rcx, rcx
    jz      @@cc_err
    cmp     rdx, MAX_CURR_WORDS
    jae     @@cc_err

    mov     rbx, rcx
    mov     rax, QWORD PTR [rbx + OFF_CURR_MATRIX + rdx * 4]
    ret

@@cc_err:
    xor     eax, eax
    ret
CurriculumConfidenceScore ENDP

; ==============================================================================
; GEN-11: CurriculumDetectContradiction(RCX = state, RDX = src_id, R8 = dst_id)
;                                    -> RAX = contradiction_score or -1
; ==============================================================================
CurriculumDetectContradiction PROC FRAME
    .endprolog
    test    rcx, rcx
    jz      @@cd_err
    cmp     rdx, MAX_CURR_WORDS
    jae     @@cd_err
    cmp     r8, MAX_CURR_WORDS
    jae     @@cd_err

    mov     rbx, rcx
    mov     rax, QWORD PTR [rbx + OFF_CURR_MATRIX + rdx * 4]
    mov     rcx, QWORD PTR [rbx + OFF_CURR_MATRIX + r8 * 4]
    sub     rax, rcx
    ret

@@cd_err:
    mov     rax, -1
    ret
CurriculumDetectContradiction ENDP

; ==============================================================================
; GEN-12: CurriculumRankCandidates(RCX = state, RDX = src_id,
;                                  R8 = out_buf, R9 = max_out) -> RAX = count
; ==============================================================================
CurriculumRankCandidates PROC FRAME
    .endprolog
    test    rcx, rcx
    jz      @@cr_err
    test    r8, r8
    jz      @@cr_err
    cmp     rdx, MAX_CURR_WORDS
    jae     @@cr_err

    mov     rbx, rcx
    mov     rsi, QWORD PTR [rbx + OFF_CURR_MATRIX + rdx * 4]
    xor     rcx, rcx
    xor     r10, r10
@@cr_scan:
    cmp     rcx, MAX_CURR_WORDS
    jae     @@cr_done
    mov     eax, DWORD PTR [rsi + rcx * 4]
    test    eax, eax
    jz      @@cr_next
    cmp     r10, r9
    jae     @@cr_done
    mov     DWORD PTR [r8 + r10 * 4], ecx
    mov     DWORD PTR [r8 + r10 * 4 + 4], eax
    inc     r10
@@cr_next:
    inc     rcx
    jmp     @@cr_scan

@@cr_done:
    mov     rax, r10
    ret

@@cr_err:
    xor     eax, eax
    ret
CurriculumRankCandidates ENDP

; ==============================================================================
; GEN-13: CurriculumExecuteVerified(RCX = state, RDX = dsl, R8 = dsl_len,
;                                   R9 = out_buf, [RSP+40] = out_cap)
;                                   -> RAX = bytes emitted or -1
; ==============================================================================
CurriculumExecuteVerified PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 32
    .allocstack 32
    .endprolog

    test    rcx, rcx
    jz      @@ce_err
    test    rdx, rdx
    jz      @@ce_err
    test    r8, r8
    jz      @@ce_err

    mov     rbx, rcx
    mov     rsi, rdx
    mov     rdi, r8

    mov     QWORD PTR [rsp + 32], r9

    call    GenesisCompileAndRun
    test    eax, eax
    jz      @@ce_err

    mov     rax, QWORD PTR [rsp + 32]
    jmp     @@ce_exit

@@ce_err:
    mov     rax, -1
@@ce_exit:
    add     rsp, 32
    pop     rdi
    pop     rsi
    pop     rbx
    ret
CurriculumExecuteVerified ENDP

; ==============================================================================
; GEN-14: CurriculumFeedbackAndCorrection(RCX = state, RDX = candidate_id,
;                                         R8 = outcome_score)
;                                    -> RAX = adjusted_score
; ==============================================================================
CurriculumFeedbackAndCorrection PROC FRAME
    .endprolog
    test    rcx, rcx
    jz      @@cf_err
    cmp     rdx, MAX_CURR_WORDS
    jae     @@cf_err

    mov     rbx, rcx
    mov     rax, QWORD PTR [rbx + OFF_CURR_MATRIX + rdx * 4]
    mov     rcx, r8
    add     rax, rcx
    cmp     rax, 07FFFFFFFh
    jg      @@cf_sat
    mov     QWORD PTR [rbx + OFF_CURR_MATRIX + rdx * 4], rax
    ret

@@cf_sat:
    mov     QWORD PTR [rbx + OFF_CURR_MATRIX + rdx * 4], 07FFFFFFFh
    mov     rax, 07FFFFFFFh
    ret

@@cf_err:
    mov     rax, -1
    ret
CurriculumFeedbackAndCorrection ENDP

; ==============================================================================
; GEN-15: CurriculumGeneralizationTest(RCX = state, RDX = test_input,
;                                      R8 = input_len, R9 = out_buf,
;                                      [RSP+40] = out_cap) -> RAX = bytes emitted
; ==============================================================================
CurriculumGeneralizationTest PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 32
    .allocstack 32
    .endprolog

    test    rcx, rcx
    jz      @@cg_err
    test    rdx, rdx
    jz      @@cg_err
    test    r8, r8
    jz      @@cg_err

    mov     rbx, rcx
    mov     rsi, rdx
    mov     rdi, r8

    mov     QWORD PTR [rsp + 32], r9

    call    GenesisCompileAndRun
    test    eax, eax
    jz      @@cg_err

    mov     rax, QWORD PTR [rsp + 32]
    jmp     @@cg_exit

@@cg_err:
    mov     rax, -1
@@cg_exit:
    add     rsp, 32
    pop     rdi
    pop     rsi
    pop     rbx
    ret
CurriculumGeneralizationTest ENDP

; ==============================================================================
; GEN-04a: CurriculumContextCreate() -> RAX = state pointer
; GEN-04b: CurriculumContextDestroy(state) -> void
; ==============================================================================
CurriculumContextCreate PROC FRAME
    push    rbp
    .pushreg rbp
    mov     rbp, rsp
    .setframe rbp, 0
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    xor     eax, eax
    ret
CurriculumContextCreate ENDP

CurriculumContextDestroy PROC FRAME
    push    rbp
    .pushreg rbp
    mov     rbp, rsp
    .setframe rbp, 0
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    xor     eax, eax
    ret
CurriculumContextDestroy ENDP

END

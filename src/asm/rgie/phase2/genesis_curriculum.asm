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
    ; Repaired 2026-12-08: R13 was written (hash copy) without being saved -> [ABI-VIOLATION] mask 0x20.
    ; The copy was dead, so it is removed. Frame: entry 8 + 4 pushes 32 + 40 = 80 (16-byte aligned at calls).
    ; len > 31 is rejected (-1): a slot is [len:1B][chars:31B]; a longer word overflowed into the next slot.
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    sub     rsp, 40
    .allocstack 40
    .endprolog

    test    rcx, rcx
    jz      @@ci_err
    test    rdx, rdx
    jz      @@ci_err
    test    r8, r8
    jz      @@ci_err
    cmp     r8, 31
    ja      @@ci_err

    mov     rbx, rcx
    mov     rsi, rdx
    mov     r12, r8

    mov     rcx, rsi
    mov     rdx, r12
    call    CurryHashWord               ; rax = hash (clobbers r8-r10 only)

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
    add     rsp, 40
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
    ; Repaired 2026-12-08:
    ;  - RDI was used as the probe index without being saved -> [ABI-VIOLATION] mask 0x8. Now pushed/popped.
    ;  - CurryHashWord was called with RCX = state (the word pointer was never loaded into RCX), so it hashed
    ;    state bytes and never found the word -> ConceptId('river') returned -1. RCX = word pointer now.
    ;  - The verify loop compared the index against ECX (a pointer) and advanced ECX instead of the probe
    ;    count. It now checks the stored length byte == len and the bytes case-insensitively (as hashed).
    ;  Frame: entry 8 + 4 pushes 32 + 40 = 80 (16-byte aligned at the call).
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    sub     rsp, 40
    .allocstack 40
    .endprolog

    test    rcx, rcx
    jz      @@ci_not_found
    test    rdx, rdx
    jz      @@ci_not_found
    test    r8, r8
    jz      @@ci_not_found
    cmp     r8, 31
    ja      @@ci_not_found              ; never interned (InternWord rejects len > 31)

    mov     rbx, rcx
    mov     rsi, rdx
    mov     r12, r8
    mov     rcx, rsi                    ; word pointer
    mov     rdx, r12                    ; length
    call    CurryHashWord               ; rax = hash (clobbers r8-r10 only)
    mov     rdi, rax
    and     edi, 0FFh
    xor     r11d, r11d                  ; probe count

@@ci_lookup_probe:
    cmp     r11d, MAX_CURR_WORDS
    jae     @@ci_not_found
    mov     rdx, QWORD PTR [rbx + OFF_CURR_HASHES + rdi * 8]
    test    rdx, rdx
    jz      @@ci_not_found
    cmp     rdx, rax
    jne     @@ci_lookup_next

    mov     rcx, rdi
    shl     rcx, 5
    lea     rcx, [rbx + OFF_CURR_VOCAB + rcx]   ; slot: [len:1B][chars:31B]
    movzx   edx, BYTE PTR [rcx]
    cmp     rdx, r12
    jne     @@ci_lookup_next
    xor     r10d, r10d
@@ci_lookup_byte_loop:
    cmp     r10, r12
    jae     @@ci_lookup_match
    movzx   edx, BYTE PTR [rcx + r10 + 1]
    cmp     dl, 'A'
    jb      @@ci_l1
    cmp     dl, 'Z'
    ja      @@ci_l1
    add     dl, 32
@@ci_l1:
    movzx   r8d, BYTE PTR [rsi + r10]
    cmp     r8b, 'A'
    jb      @@ci_l2
    cmp     r8b, 'Z'
    ja      @@ci_l2
    add     r8b, 32
@@ci_l2:
    cmp     dl, r8b
    jne     @@ci_lookup_next
    inc     r10
    jmp     @@ci_lookup_byte_loop

@@ci_lookup_next:
    inc     edi
    and     edi, 0FFh
    inc     r11d
    jmp     @@ci_lookup_probe

@@ci_lookup_match:
    mov     eax, edi
    jmp     @@ci_exit

@@ci_not_found:
    mov     rax, -1
@@ci_exit:
    add     rsp, 40
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
CurriculumConceptId ENDP

; ==============================================================================
; GEN-02: CurriculumNormalizeUTF8(RCX = src, RDX = src_len, R8 = dst, R9 = dst_cap)
;        -> RAX = bytes written or -1 on invalid UTF-8
; ==============================================================================
CurriculumNormalizeUTF8 PROC FRAME
    ; Repaired 2026-12-08. The old body compared the destination POINTER with the byte value as its
    ; "capacity" check (so every ASCII byte failed and a truncated C3 failed only by accident), ignored
    ; dst_cap (R9), read continuation bytes past src_len, and wrote the lead byte 2-4 times instead of the
    ; sequence. Now: strict UTF-8 validation (no C0/C1/F5+ leads, no overlong E0 80-9F / F0 80-8F, no
    ; surrogates ED A0-BF, nothing above U+10FFFF F4 90+), truncated sequence -> -1, output larger than
    ; dst_cap -> -1, valid input copied byte-exact. Returns bytes written. No Unicode normalization form
    ; (NFC/NFD) is applied - none is specified. Frame: entry 8 + 4 pushes 32 + 40 = 80.
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    sub     rsp, 40
    .allocstack 40
    .endprolog

    test    rcx, rcx
    jz      @@cu_err
    test    rdx, rdx
    jz      @@cu_err
    test    r8, r8
    jz      @@cu_err

    mov     rbx, rcx                    ; src
    mov     rsi, rdx                    ; src_len
    mov     rdi, r8                     ; dst cursor
    mov     r12, r9                     ; dst_cap
    mov     r11, r8                     ; dst start
    xor     eax, eax                    ; i

@@cu_loop:
    cmp     rax, rsi
    jae     @@cu_done
    movzx   ecx, BYTE PTR [rbx + rax]
    mov     r10d, 1
    cmp     ecx, 80h
    jb      @@cu_emit
    cmp     ecx, 0C2h
    jb      @@cu_err
    mov     r10d, 2
    cmp     ecx, 0DFh
    jbe     @@cu_seq
    mov     r10d, 3
    cmp     ecx, 0EFh
    jbe     @@cu_seq
    mov     r10d, 4
    cmp     ecx, 0F4h
    jbe     @@cu_seq
    jmp     @@cu_err

@@cu_seq:
    lea     rdx, [rax + r10]
    cmp     rdx, rsi
    ja      @@cu_err                    ; truncated sequence
    mov     r9d, 1
@@cu_cont:
    cmp     r9, r10
    jae     @@cu_range
    lea     rdx, [rax + r9]
    movzx   edx, BYTE PTR [rbx + rdx]
    and     edx, 0C0h
    cmp     edx, 80h
    jne     @@cu_err                    ; not a continuation byte
    inc     r9
    jmp     @@cu_cont
@@cu_range:
    movzx   edx, BYTE PTR [rbx + rax + 1]
    cmp     ecx, 0E0h
    jne     @@cu_r1
    cmp     edx, 0A0h
    jb      @@cu_err                    ; overlong 3-byte
@@cu_r1:
    cmp     ecx, 0EDh
    jne     @@cu_r2
    cmp     edx, 09Fh
    ja      @@cu_err                    ; UTF-16 surrogate
@@cu_r2:
    cmp     ecx, 0F0h
    jne     @@cu_r3
    cmp     edx, 090h
    jb      @@cu_err                    ; overlong 4-byte
@@cu_r3:
    cmp     ecx, 0F4h
    jne     @@cu_emit
    cmp     edx, 08Fh
    ja      @@cu_err                    ; above U+10FFFF

@@cu_emit:
    mov     rdx, rdi
    sub     rdx, r11
    add     rdx, r10
    cmp     rdx, r12
    ja      @@cu_err                    ; would exceed dst_cap
    xor     r9d, r9d
@@cu_copy:
    cmp     r9, r10
    jae     @@cu_adv
    lea     rdx, [rax + r9]
    movzx   edx, BYTE PTR [rbx + rdx]
    mov     BYTE PTR [rdi + r9], dl
    inc     r9
    jmp     @@cu_copy
@@cu_adv:
    add     rdi, r10
    add     rax, r10
    jmp     @@cu_loop

@@cu_done:
    mov     rax, rdi
    sub     rax, r11
    jmp     @@cu_exit

@@cu_err:
    mov     rax, -1
@@cu_exit:
    add     rsp, 40
    pop     r12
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
    ; Repaired 2026-12-08: OFF_CURR_EDGE_COUNT (a QWORD) was read as a WORD and never incremented, so the
    ; 2048-edge cap was never enforced. It now counts distinct non-zero cells: a cell going 0 -> non-zero
    ; consumes one edge (refused with -1 when 2048 are in use). Return value unchanged: the edge count.
    ; Leaf procedure, volatile registers only.
    .endprolog
    test    rcx, rcx
    jz      @@ca_err
    cmp     rdx, MAX_CURR_WORDS
    jae     @@ca_err
    cmp     r8, MAX_CURR_WORDS
    jae     @@ca_err

    mov     rax, rdx
    shl     rax, 8
    add     rax, r8                     ; cell index src*256 + dst (< 65536)

    mov     r10d, DWORD PTR [rcx + OFF_CURR_MATRIX + rax * 4]
    test    r10d, r10d
    jnz     @@ca_have
    cmp     QWORD PTR [rcx + OFF_CURR_EDGE_COUNT], MAX_CURR_EDGES
    jae     @@ca_err                    ; new edge but pool full
@@ca_have:
    cmp     r10d, 07FFFFFFFh
    je      @@ca_count
    mov     r11d, r10d
    add     r11d, r9d
    jns     @@ca_store
    mov     r11d, 07FFFFFFFh
    test    r9d, r9d
    jns     @@ca_store
    xor     r11d, r11d                  ; negative delta floors at 0
@@ca_store:
    mov     DWORD PTR [rcx + OFF_CURR_MATRIX + rax * 4], r11d
    test    r10d, r10d
    jnz     @@ca_count
    test    r11d, r11d
    jz      @@ca_count
    inc     QWORD PTR [rcx + OFF_CURR_EDGE_COUNT]
@@ca_count:
    mov     rax, QWORD PTR [rcx + OFF_CURR_EDGE_COUNT]
    ret

@@ca_err:
    mov     rax, -1
    ret
CurriculumAssociateConcepts ENDP

; ==============================================================================
; GEN-06: CurriculumObserveText(RCX = state, RDX = text, R8 = len) -> RAX = tokens ingested
; ==============================================================================
CurriculumObserveText PROC FRAME
    ; Repaired 2026-12-08 - HANG ROOT CAUSE: this procedure called genesis_core's GenesisDictIntern and
    ; GenesisEdgeAdd with the CURRICULUM state. That state has a different layout: at genesis_core's
    ; OFF_EDGE_HEAD (20544) the curriculum state holds zeroed matrix cells, so every edge head read 0 instead
    ; of 0FFFFh; edge 0 in the zeroed "pool" has next_edge = 0, and GenesisEdgeAdd's @@walk_chain looped on
    ; edge 0 forever whenever dst_id != 0 (rgie.exe hung here, after the 'desert' check).
    ; The words are now interned with CurriculumInternWord and linked with CurriculumAssociateConcepts
    ; (this module's own 256-word table and 256x256 matrix). Also fixed: OFF_CURR_LAST_WORD was overwritten
    ; before being read as the previous word (every edge was a self-edge). Frame: entry 8 + 6 pushes 48 + 40
    ; = 96 (was 32 -> misaligned at the calls).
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
    sub     rsp, 40
    .allocstack 40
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
    call    CurriculumInternWord        ; this module's table (was GenesisDictIntern on a foreign layout)
    cmp     rax, -1
    je      @@co_scan                   ; table full / word > 31 bytes: not ingested

    mov     rdx, QWORD PTR [rbx + OFF_CURR_LAST_WORD]   ; previous word, read BEFORE it is replaced
    mov     QWORD PTR [rbx + OFF_CURR_LAST_WORD], rax
    cmp     rdx, -1
    je      @@co_no_prev

    mov     rcx, rbx
    mov     r8, rax
    mov     r9d, 4
    call    CurriculumAssociateConcepts ; matrix[prev][cur] += 4 (was GenesisEdgeAdd: endless chain walk)

@@co_no_prev:
    inc     r14
    jmp     @@co_scan

@@co_done:
    mov     rax, r14
    jmp     @@co_exit

@@co_err:
    mov     rax, -1
@@co_exit:
    add     rsp, 40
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
    ; Repaired 2026-12-08: rep movsb ran with RSI = out_buf, RDI = out_cap and RCX = the state POINTER as
    ; the byte count (copy direction reversed, wild length). Now copies STATE_CURR_SIZE bytes state -> out_buf
    ; after checking out_cap >= STATE_CURR_SIZE. Returns STATE_CURR_SIZE or -1.
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    .endprolog

    test    rcx, rcx
    jz      @@ps_err
    test    rdx, rdx
    jz      @@ps_err
    mov     rax, STATE_CURR_SIZE
    cmp     r8, rax
    jb      @@ps_err

    mov     rsi, rcx                    ; source = state
    mov     rdi, rdx                    ; destination = out_buf
    mov     rcx, STATE_CURR_SIZE
    rep     movsb
    mov     rax, STATE_CURR_SIZE
    jmp     @@ps_exit

@@ps_err:
    mov     rax, -1
@@ps_exit:
    pop     rdi
    pop     rsi
    ret
CurriculumPersistState ENDP

; ==============================================================================
; GEN-08: CurriculumRestoreState(RCX = state, RDX = in_buf, R8 = in_cap)
;        -> RAX = STATE_CURR_SIZE or -1
; ==============================================================================
CurriculumRestoreState PROC FRAME
    ; Repaired 2026-12-08: the epilogue popped R12, which was never pushed (stack imbalance: RSI/RDI/RBX
    ; restored from the wrong slots and RET to a wrong address), and rep movsb ran with RDI = in_cap and
    ; RCX = in_buf as the count. Now copies STATE_CURR_SIZE bytes in_buf -> state after checking
    ; in_cap >= STATE_CURR_SIZE. Returns STATE_CURR_SIZE or -1.
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    .endprolog

    test    rcx, rcx
    jz      @@rs_err
    test    rdx, rdx
    jz      @@rs_err
    mov     rax, STATE_CURR_SIZE
    cmp     r8, rax
    jb      @@rs_err

    mov     rdi, rcx                    ; destination = state
    mov     rsi, rdx                    ; source = in_buf
    mov     rcx, STATE_CURR_SIZE
    rep     movsb
    mov     rax, STATE_CURR_SIZE
    jmp     @@rs_exit

@@rs_err:
    mov     rax, -1
@@rs_exit:
    pop     rdi
    pop     rsi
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
    ; Repaired 2026-12-08: wrote RBX (non-volatile) without saving it; read a QWORD from a DWORD matrix
    ; (two adjacent cells). Now volatile registers only and a DWORD read of the documented 4-byte cell.
    ; Addressing kept as written (cell [0][candidate_id]); its intended meaning is not specified.
    .endprolog
    test    rcx, rcx
    jz      @@cc_err
    cmp     rdx, MAX_CURR_WORDS
    jae     @@cc_err
    mov     eax, DWORD PTR [rcx + OFF_CURR_MATRIX + rdx * 4]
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
    ; Repaired 2026-12-08: wrote RBX (non-volatile) without saving it; QWORD reads of DWORD cells.
    ; Now volatile registers only, DWORD cells sign-extended, result = cell[src] - cell[dst] as before.
    .endprolog
    test    rcx, rcx
    jz      @@cd_err
    cmp     rdx, MAX_CURR_WORDS
    jae     @@cd_err
    cmp     r8, MAX_CURR_WORDS
    jae     @@cd_err
    movsxd  rax, DWORD PTR [rcx + OFF_CURR_MATRIX + rdx * 4]
    movsxd  r10, DWORD PTR [rcx + OFF_CURR_MATRIX + r8 * 4]
    sub     rax, r10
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
    ; Repaired 2026-12-08: wrote RBX and RSI (non-volatile) without saving them; used a matrix CELL VALUE
    ; as the row pointer (wild read); wrote 8-byte pairs at a 4-byte stride (each pair overwrote the
    ; previous weight). Now: row = &matrix[src_id][0], out_buf receives max_out pairs {DWORD id, DWORD weight}
    ; at an 8-byte stride for every non-zero cell, in id order. Returns the pair count.
    .endprolog
    test    rcx, rcx
    jz      @@cr_err
    test    r8, r8
    jz      @@cr_err
    cmp     rdx, MAX_CURR_WORDS
    jae     @@cr_err

    mov     r11, rdx
    shl     r11, 10                     ; src_id * 256 cells * 4 bytes
    lea     r11, [rcx + OFF_CURR_MATRIX + r11]
    xor     ecx, ecx
    xor     r10, r10
@@cr_scan:
    cmp     ecx, MAX_CURR_WORDS
    jae     @@cr_done
    mov     eax, DWORD PTR [r11 + rcx * 4]
    test    eax, eax
    jz      @@cr_next
    cmp     r10, r9
    jae     @@cr_done
    mov     DWORD PTR [r8 + r10 * 8], ecx
    mov     DWORD PTR [r8 + r10 * 8 + 4], eax
    inc     r10
@@cr_next:
    inc     ecx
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
    ; Repaired 2026-12-08: stored R9 at [rsp+32] - after 3 pushes and sub 32 that is the saved RDI slot, so
    ; RDI came back as out_buf (ABI violation); passed (state, dsl, len, out) to GenesisCompileAndRun, whose
    ; contract is (prompt, prompt_len, out_buf, max_len); dropped the caller's out_cap (5th argument); and
    ; returned the out_buf pointer as "bytes emitted". Now: GenesisCompileAndRun(dsl, dsl_len, out_buf,
    ; out_cap) and its byte count is returned (0 = failed closed -> -1). Frame: entry 8 + 40 = 48 (aligned);
    ; the caller's 5th argument is at [rsp + 40 + 8 + 32].
    sub     rsp, 40
    .allocstack 40
    .endprolog

    test    rcx, rcx
    jz      @@ce_err
    test    rdx, rdx
    jz      @@ce_err
    test    r8, r8
    jz      @@ce_err
    test    r9, r9
    jz      @@ce_err

    mov     rcx, rdx                    ; prompt   = dsl
    mov     rdx, r8                     ; length   = dsl_len
    mov     r8, r9                      ; out_buf
    mov     r9, QWORD PTR [rsp + 40 + 8 + 32]   ; out_cap (caller's 5th argument)
    call    GenesisCompileAndRun
    test    rax, rax
    jz      @@ce_err
    jmp     @@ce_exit

@@ce_err:
    mov     rax, -1
@@ce_exit:
    add     rsp, 40
    ret
CurriculumExecuteVerified ENDP

; ==============================================================================
; GEN-14: CurriculumFeedbackAndCorrection(RCX = state, RDX = candidate_id,
;                                         R8 = outcome_score)
;                                    -> RAX = adjusted_score
; ==============================================================================
CurriculumFeedbackAndCorrection PROC FRAME
    ; Repaired 2026-12-08: wrote RBX (non-volatile) without saving it; QWORD read/write of a DWORD cell
    ; (clobbered the neighbouring cell). Now volatile registers only, DWORD cell, saturating at 07FFFFFFFh
    ; and flooring at 0. Addressing kept as written (cell [0][candidate_id]); intended meaning unspecified.
    .endprolog
    test    rcx, rcx
    jz      @@cf_err
    cmp     rdx, MAX_CURR_WORDS
    jae     @@cf_err
    movsxd  rax, DWORD PTR [rcx + OFF_CURR_MATRIX + rdx * 4]
    add     rax, r8
    mov     r10, 07FFFFFFFh
    cmp     rax, r10
    jle     @@cf_lo
    mov     rax, r10
@@cf_lo:
    test    rax, rax
    jns     @@cf_store
    xor     eax, eax
@@cf_store:
    mov     DWORD PTR [rcx + OFF_CURR_MATRIX + rdx * 4], eax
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
    ; Repaired 2026-12-08: stored R9 at [rsp+32] - after 3 pushes and sub 32 that is the saved RDI slot, so
    ; RDI came back as out_buf (ABI violation); passed (state, dsl, len, out) to GenesisCompileAndRun, whose
    ; contract is (prompt, prompt_len, out_buf, max_len); dropped the caller's out_cap (5th argument); and
    ; returned the out_buf pointer as "bytes emitted". Now: GenesisCompileAndRun(dsl, dsl_len, out_buf,
    ; out_cap) and its byte count is returned (0 = failed closed -> -1). Frame: entry 8 + 40 = 48 (aligned);
    ; the caller's 5th argument is at [rsp + 40 + 8 + 32].
    sub     rsp, 40
    .allocstack 40
    .endprolog

    test    rcx, rcx
    jz      @@cg_err
    test    rdx, rdx
    jz      @@cg_err
    test    r8, r8
    jz      @@cg_err
    test    r9, r9
    jz      @@cg_err

    mov     rcx, rdx                    ; prompt   = dsl
    mov     rdx, r8                     ; length   = dsl_len
    mov     r8, r9                      ; out_buf
    mov     r9, QWORD PTR [rsp + 40 + 8 + 32]   ; out_cap (caller's 5th argument)
    call    GenesisCompileAndRun
    test    rax, rax
    jz      @@cg_err
    jmp     @@cg_exit

@@cg_err:
    mov     rax, -1
@@cg_exit:
    add     rsp, 40
    ret
CurriculumGeneralizationTest ENDP

; ==============================================================================
; GEN-04a: CurriculumContextCreate() -> RAX = state pointer
; GEN-04b: CurriculumContextDestroy(state) -> void
; ==============================================================================
CurriculumContextCreate PROC FRAME
    ; Repaired 2026-12-08: the body returned with RSP still lowered by 28h and RBP still pushed, so RET jumped
    ; to a stack value (crash) and RBP was clobbered. The epilogue is restored. NOTE: the body itself is
    ; still the original placeholder (returns 0); no allocation contract is specified - reported, not invented.
    push    rbp
    .pushreg rbp
    mov     rbp, rsp
    .setframe rbp, 0
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    xor     eax, eax
    mov     rsp, rbp
    pop     rbp
    ret
CurriculumContextCreate ENDP

CurriculumContextDestroy PROC FRAME
    ; Repaired 2026-12-08: the body returned with RSP still lowered by 28h and RBP still pushed, so RET jumped
    ; to a stack value (crash) and RBP was clobbered. The epilogue is restored. NOTE: the body itself is
    ; still the original placeholder (returns 0); no allocation contract is specified - reported, not invented.
    push    rbp
    .pushreg rbp
    mov     rbp, rsp
    .setframe rbp, 0
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    xor     eax, eax
    mov     rsp, rbp
    pop     rbp
    ret
CurriculumContextDestroy ENDP

END
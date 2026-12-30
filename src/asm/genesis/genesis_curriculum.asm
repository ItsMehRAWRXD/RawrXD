; ==============================================================================
; genesis_curriculum.asm — Curriculum Learning Module (GEN-01 .. GEN-15)
; Pure x64 MASM | Zero-CRT | Kernel32 only
;
; Caller-owned state (272448 bytes):
;   header, 256 vocabulary entries [len:1B][chars:31B], 256 FNV-1a hashes,
;   and a 256x256 DWORD transition matrix.
; ==============================================================================

OPTION CASEMAP:NONE

EXTERNDEF GenesisCompileAndRun:PROC
EXTERNDEF VirtualAlloc:PROC
EXTERNDEF VirtualFree:PROC

MAX_CURR_WORDS          EQU 256
MAX_CURR_EDGES          EQU 2048
FNV_OFFSET_BASIS        EQU 14695981039346656037
FNV_PRIME               EQU 1099511628211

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

CENTRY MACRO name
PUBLIC name
name PROC FRAME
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
    sub     rsp, 20h
    .allocstack 20h
    .endprolog
    mov     rbx, rcx
    mov     rsi, rdx
    mov     rdi, r8
    mov     r12, r9
    test    rbx, rbx
    jz      name&_err
ENDM

CEXIT MACRO name
    jmp     name&_out
name&_err:
    mov     rax, -1
name&_out:
    add     rsp, 20h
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

; Fold: EAX -> lowercase ASCII
Fold PROC
    cmp     eax, 'A'
    jb      fold_ret
    cmp     eax, 'Z'
    ja      fold_ret
    add     eax, 32
fold_ret:
    ret
Fold ENDP

; FindSlot: RBX = state, RSI = ptr, RDI = len
; -> R13 = slot, R14 = hash, EAX = 1 found, 0 empty slot, -1 full
FindSlot PROC FRAME
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov     r14, FNV_OFFSET_BASIS
    mov     r8, FNV_PRIME
    xor     ecx, ecx
fs_hash:
    movzx   eax, BYTE PTR [rsi + rcx]
    call    Fold
    xor     r14, rax
    imul    r14, r8
    inc     ecx
    cmp     ecx, edi
    jb      fs_hash
    test    r14, r14
    jnz     fs_start
    inc     r14
fs_start:
    movzx   r13d, r14b
    mov     r9d, MAX_CURR_WORDS
fs_probe:
    mov     rax, QWORD PTR [rbx + OFF_CURR_HASHES + r13*8]
    test    rax, rax
    jz      fs_ret
    cmp     rax, r14
    jne     fs_next
    mov     r10, r13
    shl     r10, 5
    lea     r10, [rbx + OFF_CURR_VOCAB + r10]
    movzx   eax, BYTE PTR [r10]
    cmp     eax, edi
    jne     fs_next
    xor     ecx, ecx
fs_cmp:
    movzx   eax, BYTE PTR [rsi + rcx]
    call    Fold
    cmp     al, BYTE PTR [r10 + rcx + 1]
    jne     fs_next
    inc     ecx
    cmp     ecx, edi
    jb      fs_cmp
    mov     eax, 1
fs_ret:
    add     rsp, 28h
    ret
fs_next:
    inc     r13d
    and     r13d, 0FFh
    dec     r9d
    jnz     fs_probe
    mov     eax, -1
    add     rsp, 28h
    ret
FindSlot ENDP

WORDARGS MACRO name
    test    rsi, rsi
    jz      name&_err
    test    rdi, rdi
    jz      name&_err
    mov     eax, 31
    cmp     rdi, rax
    cmova   rdi, rax
ENDM

PUBLIC CurriculumSize
CurriculumSize PROC
    mov     eax, STATE_CURR_SIZE
    ret
CurriculumSize ENDP

; CurriculumInit(RCX = state) -> 1 ok, 0 null
PUBLIC CurriculumInit
CurriculumInit PROC FRAME
    push    rdi
    .pushreg rdi
    .endprolog
    xor     eax, eax
    test    rcx, rcx
    jz      ci_ret
    mov     rdi, rcx
    mov     rdx, rcx
    mov     ecx, STATE_CURR_SIZE / 8
    rep     stosq
    mov     QWORD PTR [rdx + OFF_CURR_LAST_WORD], -1
    mov     eax, 1
ci_ret:
    pop     rdi
    ret
CurriculumInit ENDP

; GEN-01 CurriculumInternWord(state, ptr, len) -> word_id or -1
CENTRY CurriculumInternWord
    WORDARGS CurriculumInternWord
    call    FindSlot
    cmp     eax, -1
    je      CurriculumInternWord_err
    test    eax, eax
    jnz     iw_ok
    mov     QWORD PTR [rbx + OFF_CURR_HASHES + r13*8], r14
    inc     QWORD PTR [rbx + OFF_CURR_WORD_COUNT]
    mov     r10, r13
    shl     r10, 5
    lea     r10, [rbx + OFF_CURR_VOCAB + r10]
    mov     eax, edi
    mov     BYTE PTR [r10], al
    xor     ecx, ecx
iw_copy:
    movzx   eax, BYTE PTR [rsi + rcx]
    call    Fold
    mov     BYTE PTR [r10 + rcx + 1], al
    inc     ecx
    cmp     ecx, edi
    jb      iw_copy
iw_ok:
    mov     eax, r13d
CEXIT CurriculumInternWord

; GEN-03 CurriculumConceptId(state, ptr, len) -> word_id or -1
CENTRY CurriculumConceptId
    WORDARGS CurriculumConceptId
    call    FindSlot
    cmp     eax, 1
    jne     CurriculumConceptId_err
    mov     eax, r13d
CEXIT CurriculumConceptId

; GEN-02 CurriculumNormalizeUTF8(src, len, dst, cap) -> bytes written or -1
; Validates UTF-8 and lowercases ASCII letters.
CENTRY CurriculumNormalizeUTF8
    test    rdi, rdi
    jz      CurriculumNormalizeUTF8_err
    cmp     rsi, r12
    ja      CurriculumNormalizeUTF8_err
    xor     ecx, ecx
nu_loop:
    cmp     rcx, rsi
    jae     nu_done
    movzx   eax, BYTE PTR [rbx + rcx]
    cmp     eax, 80h
    jae     nu_multi
    call    Fold
    mov     BYTE PTR [rdi + rcx], al
    inc     rcx
    jmp     nu_loop
nu_multi:
    cmp     eax, 0C2h
    jb      CurriculumNormalizeUTF8_err
    mov     edx, 2
    cmp     eax, 0E0h
    jb      nu_seq
    inc     edx
    cmp     eax, 0F0h
    jb      nu_seq
    inc     edx
    cmp     eax, 0F4h
    ja      CurriculumNormalizeUTF8_err
nu_seq:
    lea     r8, [rcx + rdx]
    cmp     r8, rsi
    ja      CurriculumNormalizeUTF8_err
    mov     BYTE PTR [rdi + rcx], al
    inc     rcx
nu_cont:
    movzx   eax, BYTE PTR [rbx + rcx]
    mov     r9d, eax
    and     r9d, 0C0h
    cmp     r9d, 80h
    jne     CurriculumNormalizeUTF8_err
    mov     BYTE PTR [rdi + rcx], al
    inc     rcx
    cmp     rcx, r8
    jb      nu_cont
    jmp     nu_loop
nu_done:
    mov     rax, rcx
CEXIT CurriculumNormalizeUTF8

; GEN-04 CurriculumContextCreate() -> state or NULL
PUBLIC CurriculumContextCreate
CurriculumContextCreate PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog
    xor     ecx, ecx
    mov     edx, STATE_CURR_SIZE
    mov     r8d, 3000h
    mov     r9d, 4
    call    VirtualAlloc
    mov     rbx, rax
    test    rbx, rbx
    jz      cc_ret
    mov     rcx, rbx
    call    CurriculumInit
cc_ret:
    mov     rax, rbx
    add     rsp, 20h
    pop     rbx
    ret
CurriculumContextCreate ENDP

PUBLIC CurriculumContextDestroy
CurriculumContextDestroy PROC
    xor     eax, eax
    test    rcx, rcx
    jz      cd_ret
    xor     edx, edx
    mov     r8d, 8000h
    jmp     VirtualFree
cd_ret:
    ret
CurriculumContextDestroy ENDP

; GEN-05 CurriculumAssociateConcepts(state, src, dst, delta) -> new weight or -1
CENTRY CurriculumAssociateConcepts
    cmp     rsi, MAX_CURR_WORDS
    jae     CurriculumAssociateConcepts_err
    cmp     rdi, MAX_CURR_WORDS
    jae     CurriculumAssociateConcepts_err
    mov     rcx, rsi
    shl     rcx, 8
    add     rcx, rdi
    mov     eax, DWORD PTR [rbx + OFF_CURR_MATRIX + rcx*4]
    test    eax, eax
    jnz     ac_add
    cmp     QWORD PTR [rbx + OFF_CURR_EDGE_COUNT], MAX_CURR_EDGES
    jae     CurriculumAssociateConcepts_err
    inc     QWORD PTR [rbx + OFF_CURR_EDGE_COUNT]
ac_add:
    mov     edx, r12d
    add     rax, rdx
    mov     edx, 07FFFFFFFh
    cmp     rax, rdx
    cmova   rax, rdx
    mov     DWORD PTR [rbx + OFF_CURR_MATRIX + rcx*4], eax
CEXIT CurriculumAssociateConcepts

; IsLetter: EAX -> ZF clear if letter
IsLetter PROC
    or      eax, 20h
    sub     eax, 'a'
    cmp     eax, 26
    setb    al
    test    al, al
    ret
IsLetter ENDP

; GEN-06 CurriculumObserveText(state, text, len) -> tokens ingested
CENTRY CurriculumObserveText
    test    rsi, rsi
    jz      CurriculumObserveText_err
    xor     r12d, r12d
    xor     r13d, r13d
ot_scan:
    cmp     r12, rdi
    jae     ot_done
    movzx   eax, BYTE PTR [rsi + r12]
    call    IsLetter
    jnz     ot_tok
    inc     r12
    jmp     ot_scan
ot_tok:
    mov     r14, r12
ot_end:
    inc     r12
    cmp     r12, rdi
    jae     ot_commit
    movzx   eax, BYTE PTR [rsi + r12]
    call    IsLetter
    jnz     ot_end
ot_commit:
    mov     rcx, rbx
    lea     rdx, [rsi + r14]
    mov     r8, r12
    sub     r8, r14
    call    CurriculumInternWord
    cmp     rax, -1
    je      ot_done
    mov     r15, rax
    mov     rdx, QWORD PTR [rbx + OFF_CURR_LAST_WORD]
    mov     QWORD PTR [rbx + OFF_CURR_LAST_WORD], r15
    cmp     rdx, -1
    je      ot_next
    cmp     rdx, r15
    je      ot_next
    mov     rcx, rbx
    mov     r8, r15
    mov     r9d, 4
    call    CurriculumAssociateConcepts
ot_next:
    inc     r13
    jmp     ot_scan
ot_done:
    mov     rax, r13
CEXIT CurriculumObserveText

; GEN-07 CurriculumPersistState(state, out, cap) -> bytes written or -1
CENTRY CurriculumPersistState
    test    rsi, rsi
    jz      CurriculumPersistState_err
    cmp     rdi, STATE_CURR_SIZE
    jb      CurriculumPersistState_err
    mov     rdi, rsi
    mov     rsi, rbx
    mov     ecx, STATE_CURR_SIZE / 8
    rep     movsq
    mov     eax, STATE_CURR_SIZE
CEXIT CurriculumPersistState

; GEN-08 CurriculumRestoreState(state, in, len) -> STATE_CURR_SIZE or -1
CENTRY CurriculumRestoreState
    test    rsi, rsi
    jz      CurriculumRestoreState_err
    cmp     rdi, STATE_CURR_SIZE
    jne     CurriculumRestoreState_err
    cmp     QWORD PTR [rsi + OFF_CURR_WORD_COUNT], MAX_CURR_WORDS
    ja      CurriculumRestoreState_err
    cmp     QWORD PTR [rsi + OFF_CURR_EDGE_COUNT], MAX_CURR_EDGES
    ja      CurriculumRestoreState_err
    mov     rax, QWORD PTR [rsi + OFF_CURR_LAST_WORD]
    cmp     rax, -1
    je      rs_copy
    cmp     rax, MAX_CURR_WORDS
    jae     CurriculumRestoreState_err
rs_copy:
    mov     rdi, rbx
    mov     ecx, STATE_CURR_SIZE / 8
    rep     movsq
    mov     eax, STATE_CURR_SIZE
CEXIT CurriculumRestoreState

; GEN-09 CurriculumEvidenceLog(state, candidate, source, strength) -> index or -1
CENTRY CurriculumEvidenceLog
    cmp     rsi, MAX_CURR_WORDS
    jae     CurriculumEvidenceLog_err
    add     QWORD PTR [rbx + OFF_CURR_CONF_SCORE], r12
    mov     rax, QWORD PTR [rbx + OFF_CURR_STEPS]
    inc     QWORD PTR [rbx + OFF_CURR_STEPS]
CEXIT CurriculumEvidenceLog

; GEN-10 CurriculumConfidenceScore(state, candidate) -> sum of outgoing weights
CENTRY CurriculumConfidenceScore
    cmp     rsi, MAX_CURR_WORDS
    jae     CurriculumConfidenceScore_err
    shl     rsi, 10
    lea     rdx, [rbx + OFF_CURR_MATRIX + rsi]
    xor     eax, eax
    xor     ecx, ecx
cs_loop:
    mov     r8d, DWORD PTR [rdx + rcx*4]
    add     rax, r8
    inc     ecx
    cmp     ecx, MAX_CURR_WORDS
    jb      cs_loop
CEXIT CurriculumConfidenceScore

; GEN-11 CurriculumDetectContradiction(state, src, dst)
; -> weight of the strongest competing successor, or 0 when dst is strongest
CENTRY CurriculumDetectContradiction
    cmp     rsi, MAX_CURR_WORDS
    jae     CurriculumDetectContradiction_err
    cmp     rdi, MAX_CURR_WORDS
    jae     CurriculumDetectContradiction_err
    shl     rsi, 10
    lea     rdx, [rbx + OFF_CURR_MATRIX + rsi]
    mov     r8d, DWORD PTR [rdx + rdi*4]
    xor     eax, eax
    xor     ecx, ecx
dc_loop:
    cmp     ecx, edi
    je      dc_next
    mov     r9d, DWORD PTR [rdx + rcx*4]
    cmp     r9d, r8d
    jbe     dc_next
    cmp     r9d, eax
    cmova   eax, r9d
dc_next:
    inc     ecx
    cmp     ecx, MAX_CURR_WORDS
    jb      dc_loop
    test    eax, eax
    jz      CurriculumDetectContradiction_out
    inc     QWORD PTR [rbx + OFF_CURR_CONTRADICTIONS]
CEXIT CurriculumDetectContradiction

; GEN-12 CurriculumRankCandidates(state, src, out_pairs, max) -> count
; Writes (id, weight) DWORD pairs in descending weight order.
CENTRY CurriculumRankCandidates
    cmp     rsi, MAX_CURR_WORDS
    jae     CurriculumRankCandidates_err
    test    rdi, rdi
    jz      CurriculumRankCandidates_err
    shl     rsi, 10
    lea     r13, [rbx + OFF_CURR_MATRIX + rsi]
    xor     r14d, r14d
rc_round:
    cmp     r14, r12
    jae     rc_done
    xor     r8d, r8d
    mov     r9d, -1
    xor     ecx, ecx
rc_scan:
    mov     eax, DWORD PTR [r13 + rcx*4]
    cmp     eax, r8d
    jbe     rc_next
    xor     edx, edx
rc_used:
    cmp     edx, r14d
    jae     rc_take
    cmp     DWORD PTR [rdi + rdx*8], ecx
    je      rc_next
    inc     edx
    jmp     rc_used
rc_take:
    mov     r8d, eax
    mov     r9d, ecx
rc_next:
    inc     ecx
    cmp     ecx, MAX_CURR_WORDS
    jb      rc_scan
    cmp     r9d, -1
    je      rc_done
    mov     DWORD PTR [rdi + r14*8], r9d
    mov     DWORD PTR [rdi + r14*8 + 4], r8d
    inc     r14d
    jmp     rc_round
rc_done:
    mov     eax, r14d
CEXIT CurriculumRankCandidates

; GEN-13 CurriculumExecuteVerified(state, dsl, len, out, [rsp+28h] cap) -> bytes or -1
CENTRY CurriculumExecuteVerified
    test    rsi, rsi
    jz      CurriculumExecuteVerified_err
    test    rdi, rdi
    jz      CurriculumExecuteVerified_err
    test    r12, r12
    jz      CurriculumExecuteVerified_err
    mov     rcx, rsi
    mov     rdx, rdi
    mov     r8, r12
    mov     r9, QWORD PTR [rsp + 20h + 38h + 28h]
    call    GenesisCompileAndRun
    test    rax, rax
    jz      CurriculumExecuteVerified_err
CEXIT CurriculumExecuteVerified

; GEN-14 CurriculumFeedbackAndCorrection(state, candidate, outcome) -> adjusted score
; Uses the diagonal matrix cell as the candidate's own score.
CENTRY CurriculumFeedbackAndCorrection
    cmp     rsi, MAX_CURR_WORDS
    jae     CurriculumFeedbackAndCorrection_err
    imul    rcx, rsi, MAX_CURR_WORDS + 1
    mov     eax, DWORD PTR [rbx + OFF_CURR_MATRIX + rcx*4]
    add     rax, rdi
    jns     fc_hi
    xor     eax, eax
fc_hi:
    mov     edx, 07FFFFFFFh
    cmp     rax, rdx
    cmovg   rax, rdx
    mov     DWORD PTR [rbx + OFF_CURR_MATRIX + rcx*4], eax
CEXIT CurriculumFeedbackAndCorrection

; GEN-15 CurriculumGeneralizationTest(state, text, len) -> number of known words
CENTRY CurriculumGeneralizationTest
    test    rsi, rsi
    jz      CurriculumGeneralizationTest_err
    xor     r12d, r12d
    xor     r13d, r13d
gt_scan:
    cmp     r12, rdi
    jae     gt_done
    movzx   eax, BYTE PTR [rsi + r12]
    call    IsLetter
    jnz     gt_tok
    inc     r12
    jmp     gt_scan
gt_tok:
    mov     r14, r12
gt_end:
    inc     r12
    cmp     r12, rdi
    jae     gt_commit
    movzx   eax, BYTE PTR [rsi + r12]
    call    IsLetter
    jnz     gt_end
gt_commit:
    mov     rcx, rbx
    lea     rdx, [rsi + r14]
    mov     r8, r12
    sub     r8, r14
    call    CurriculumConceptId
    cmp     rax, -1
    je      gt_scan
    inc     r13
    jmp     gt_scan
gt_done:
    mov     rax, r13
CEXIT CurriculumGeneralizationTest

END

option casemap:none

; ============================================================
; GENESIS ACTIVE INQUIRY ENGINE
; genesis_inquiry.asm
;
; Native Windows x64 MASM
;
; Existing Genesis GS evaluator is the only linked dependency.
; No imported OS functions.
;
; Caller owns all buffers, guarantees valid capacities,
; serializes access and prevents unintended buffer overlap.
; ============================================================

EXTERN gs_eval:PROC

PUBLIC gq_init
PUBLIC gq_bytes
PUBLIC gq_validate
PUBLIC gq_choose
PUBLIC gq_observe
PUBLIC gq_consensus
PUBLIC gq_arith_fill
PUBLIC gq_arith_verify
PUBLIC gq_selftest

GQ_MAGIC       EQU 31514947h
GQ_VERSION     EQU 1

GQ_MAXH        EQU 16
GQ_MAXQ        EQU 32
GQ_MAXWEIGHT   EQU 65535
GQ_MAXCOST     EQU 65535

; ============================================================
; Persistent state layout.
;
; Every field is pointer-free.
;
; Header:
; magic, version, hypothesis count, question count,
; active hypothesis mask, answered question mask.
;
; Predictions:
; question-major QWORD matrix, 32 rows x 16 columns.
;
; Each question must provide predictions for ALL hypotheses
; before it can participate in inquiry.
; ============================================================

GQ_HMAGIC      EQU 0
GQ_HVERSION    EQU 4
GQ_HCOUNT      EQU 8
GQ_QCOUNT      EQU 12
GQ_ACTIVE      EQU 16
GQ_ASKED       EQU 20

GQ_WEIGHT      EQU 24
GQ_COST        EQU GQ_WEIGHT + GQ_MAXH * 4
GQ_VALID       EQU GQ_COST + GQ_MAXQ * 4

GQ_PRED        EQU GQ_VALID + GQ_MAXQ * 4
GQ_OBS         EQU GQ_PRED + GQ_MAXQ * GQ_MAXH * 8

GQ_BYTES       EQU GQ_OBS + GQ_MAXQ * 8

; Selection report, 32 bytes.

GQ_RQUESTION   EQU 0
GQ_RTOTAL      EQU 4
GQ_RMAXBUCKET  EQU 8
GQ_RBUCKETS    EQU 12
GQ_RGAIN       EQU 16
GQ_RCOST       EQU 24
GQ_RRESERVED   EQU 28

GQ_PROGRAM     EQU 64
GQ_PROBE       EQU 16

.code

gq_bytes PROC
    mov eax, GQ_BYTES
    ret
gq_bytes ENDP

; ============================================================
; INITIALIZATION
;
; RCX state buffer
; EDX hypothesis count, 1..16
; R8D question count, 1..32
; R9D exact state capacity
;
; Returns 1 success, 0 invalid.
;
; All hypotheses start viable.
; All weights and observation costs start at one.
; ============================================================

gq_init PROC

    test rcx, rcx
    jz gqi_bad

    cmp r9d, GQ_BYTES
    jne gqi_bad

    cmp edx, 1
    jb gqi_bad

    cmp edx, GQ_MAXH
    ja gqi_bad

    cmp r8d, 1
    jb gqi_bad

    cmp r8d, GQ_MAXQ
    ja gqi_bad

    push rdi

    mov r10, rcx
    mov r11d, edx

    mov rdi, rcx

    mov ecx, GQ_BYTES / 8
    xor eax, eax

    cld
    rep stosq

    mov DWORD PTR [r10 + GQ_HMAGIC], GQ_MAGIC
    mov DWORD PTR [r10 + GQ_HVERSION], GQ_VERSION

    mov DWORD PTR [r10 + GQ_HCOUNT], r11d
    mov DWORD PTR [r10 + GQ_QCOUNT], r8d

    mov ecx, r11d
    mov eax, 1

    shl eax, cl
    dec eax

    mov DWORD PTR [r10 + GQ_ACTIVE], eax

    xor ecx, ecx

gqi_weights:

    cmp ecx, r11d
    jae gqi_costs

    mov DWORD PTR [r10 + rcx * 4 + GQ_WEIGHT], 1

    inc ecx
    jmp gqi_weights

gqi_costs:

    xor ecx, ecx

gqi_costs_loop:

    cmp ecx, r8d
    jae gqi_good

    mov DWORD PTR [r10 + rcx * 4 + GQ_COST], 1

    inc ecx
    jmp gqi_costs_loop

gqi_good:

    pop rdi

    mov eax, 1
    ret

gqi_bad:

    xor eax, eax
    ret

gq_init ENDP

; ============================================================
; VALIDATE PERSISTENT INQUIRY STATE
;
; RCX stable state buffer
;
; Returns 1 valid, 0 invalid.
;
; Reconstructs surviving hypotheses from stored observations.
; Rejects inconsistent or impossible observation histories.
; ============================================================

gq_validate PROC

    push rbx
    push rsi
    push rdi
    push r12
    push r13

    test rcx, rcx
    jz gqv_bad

    mov rbx, rcx

    cmp DWORD PTR [rbx + GQ_HMAGIC], GQ_MAGIC
    jne gqv_bad

    cmp DWORD PTR [rbx + GQ_HVERSION], GQ_VERSION
    jne gqv_bad

    mov esi, DWORD PTR [rbx + GQ_HCOUNT]
    mov edi, DWORD PTR [rbx + GQ_QCOUNT]

    cmp esi, 1
    jb gqv_bad

    cmp esi, GQ_MAXH
    ja gqv_bad

    cmp edi, 1
    jb gqv_bad

    cmp edi, GQ_MAXQ
    ja gqv_bad

    mov ecx, esi
    mov r12d, 1

    shl r12d, cl
    dec r12d

    mov eax, DWORD PTR [rbx + GQ_ACTIVE]

    test eax, eax
    jz gqv_bad

    mov edx, r12d
    not edx

    test eax, edx
    jnz gqv_bad

    mov eax, -1

    cmp edi, 32
    je gqv_asked

    mov ecx, edi
    mov eax, 1

    shl eax, cl
    dec eax

gqv_asked:

    not eax

    test DWORD PTR [rbx + GQ_ASKED], eax
    jnz gqv_bad

    xor ecx, ecx

gqv_weights:

    cmp ecx, esi
    jae gqv_questions

    mov eax, DWORD PTR [rbx + rcx * 4 + GQ_WEIGHT]

    cmp eax, 1
    jb gqv_bad

    cmp eax, GQ_MAXWEIGHT
    ja gqv_bad

    inc ecx
    jmp gqv_weights

gqv_questions:

    mov r13d, r12d

    xor r8d, r8d

gqv_question:

    cmp r8d, edi
    jae gqv_activecheck

    mov eax, DWORD PTR [rbx + r8 * 4 + GQ_COST]

    cmp eax, 1
    jb gqv_bad

    cmp eax, GQ_MAXCOST
    ja gqv_bad

    mov eax, DWORD PTR [rbx + r8 * 4 + GQ_VALID]

    test eax, eax
    jz gqv_observed

    cmp eax, r12d
    jne gqv_bad

gqv_observed:

    bt DWORD PTR [rbx + GQ_ASKED], r8d

    jc gqv_replay_observation

    cmp QWORD PTR [rbx + r8 * 8 + GQ_OBS], 0
    jne gqv_bad

    jmp gqv_observed_skip

gqv_replay_observation:

    cmp DWORD PTR [rbx + r8 * 4 + GQ_VALID], r12d
    jne gqv_bad

    mov r10, QWORD PTR [rbx + r8 * 8 + GQ_OBS]
    mov eax, r8d
    shl eax, 7
    lea r11, [rbx + rax + GQ_PRED]
    mov ecx, r13d

gqv_replay_loop:

    test ecx, ecx
    jz gqv_replay_done

    bsf eax, ecx
    btr ecx, eax

    cmp QWORD PTR [r11 + rax * 8], r10
    je gqv_replay_loop

    btr r13d, eax
    jmp gqv_replay_loop

gqv_replay_done:
    test r13d, r13d
    jz gqv_bad

gqv_observed_skip:

    inc r8d
    jmp gqv_question

gqv_activecheck:

    test r13d, r13d
    jz gqv_bad

    cmp r13d, DWORD PTR [rbx + GQ_ACTIVE]
    jne gqv_bad

    mov eax, 1
    jmp gqv_done

gqv_bad:

    xor eax, eax

gqv_done:

    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

gq_validate ENDP

; ============================================================
; SELECT MOST INFORMATIVE AVAILABLE QUESTION
;
; RCX state
; RDX report buffer, 32 bytes
;
; Returns:
; >=0 selected question index
; -1 no informative available question
; -2 invalid state or arguments
;
; Report remains unchanged on failure.
;
; Gain = W^2 - sum(bucket_weight^2)
; Compare gain/cost by exact integer cross multiplication.
;
; Ties retain the lowest question index.
; ============================================================

gq_choose PROC

    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15

    sub rsp, 50h

    test rdx, rdx
    jz gqc_invalid

    mov rbx, rcx
    mov rsi, rdx

    call gq_validate

    test eax, eax
    jz gqc_invalid

    mov r12d, DWORD PTR [rbx + GQ_ACTIVE]

    xor r13d, r13d

    mov r8d, r12d

gqc_weight:

    test r8d, r8d
    jz gqc_initialize

    bsf eax, r8d

    btr r8d, eax

    add r13d, DWORD PTR [rbx + rax * 4 + GQ_WEIGHT]

    jmp gqc_weight

gqc_initialize:

    xor r14d, r14d

    mov r15d, 1

    mov DWORD PTR [rsp + 20h], -1
    mov DWORD PTR [rsp + 24h], 0
    mov DWORD PTR [rsp + 28h], 0

    xor edi, edi

gqc_question:

    cmp edi, DWORD PTR [rbx + GQ_QCOUNT]
    jae gqc_finish

    bt DWORD PTR [rbx + GQ_ASKED], edi
    jc gqc_nextquestion

    cmp DWORD PTR [rbx + rdi * 4 + GQ_VALID], 0
    je gqc_nextquestion

    mov eax, edi
    shl eax, 7

    lea rdx, [rbx + rax + GQ_PRED]

    mov r8d, r12d

    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d

gqc_group:

    test r8d, r8d
    jz gqc_gain

    bsf ecx, r8d

    mov rax, QWORD PTR [rdx + rcx * 8]

    mov QWORD PTR [rsp + 38h], rax
    mov DWORD PTR [rsp + 40h], 0

    mov ecx, r8d

gqc_member:

    test ecx, ecx
    jz gqc_bucket

    bsf eax, ecx

    btr ecx, eax

    mov DWORD PTR [rsp + 44h], eax

    mov rax, QWORD PTR [rdx + rax * 8]

    cmp rax, QWORD PTR [rsp + 38h]
    jne gqc_member_next

    mov eax, DWORD PTR [rsp + 44h]
    mov eax, DWORD PTR [rbx + rax * 4 + GQ_WEIGHT]
    add DWORD PTR [rsp + 40h], eax

gqc_member_next:
    mov eax, DWORD PTR [rsp + 44h]
    btr r8d, eax
    jmp gqc_member

gqc_bucket:

    mov eax, DWORD PTR [rsp + 40h]

    cmp eax, r10d
    cmova r10d, eax

    imul rax, rax

    add r9, rax

    inc r11d

    jmp gqc_group

gqc_gain:

    mov eax, r13d

    imul rax, rax

    sub rax, r9

    test rax, rax
    jz gqc_nextquestion

    mov r9, rax

    mov ecx, DWORD PTR [rbx + rdi * 4 + GQ_COST]

    imul rax, r15

    mov rdx, r14

    imul rdx, rcx

    cmp rax, rdx
    jbe gqc_nextquestion

    mov r14, r9
    mov r15d, ecx

    mov DWORD PTR [rsp + 20h], edi
    mov DWORD PTR [rsp + 24h], r10d
    mov DWORD PTR [rsp + 28h], r11d

gqc_nextquestion:

    inc edi
    jmp gqc_question

gqc_finish:

    mov eax, DWORD PTR [rsp + 20h]

    cmp eax, -1
    je gqc_done

    mov DWORD PTR [rsi + GQ_RQUESTION], eax
    mov DWORD PTR [rsi + GQ_RTOTAL], r13d

    mov edx, DWORD PTR [rsp + 24h]
    mov DWORD PTR [rsi + GQ_RMAXBUCKET], edx

    mov edx, DWORD PTR [rsp + 28h]
    mov DWORD PTR [rsi + GQ_RBUCKETS], edx

    mov QWORD PTR [rsi + GQ_RGAIN], r14
    mov DWORD PTR [rsi + GQ_RCOST], r15d
    mov DWORD PTR [rsi + GQ_RRESERVED], 0

    jmp gqc_done

gqc_invalid:

    mov eax, -2

gqc_done:

    add rsp, 50h

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

gq_choose ENDP

; ============================================================
; INCORPORATE AN ACTUAL OBSERVATION
;
; RCX inquiry state
; EDX question index
; R8  observed QWORD outcome
;
; EAX:
;   1 observation accepted
;   0 observation contradicts every viable hypothesis
; -1 invalid question or state
;
; On rejection, state remains unchanged.
;
; A return of zero means the represented hypothesis
; family is inadequate, or the supplied observation
; needs verification. Do not invent a replacement answer.
; ============================================================

gq_observe PROC

    push rbx
    push rsi
    push rdi

    sub rsp, 20h

    mov rbx, rcx
    mov esi, edx
    mov rdi, r8

    call gq_validate

    test eax, eax
    jz gqo_invalid

    cmp esi, DWORD PTR [rbx + GQ_QCOUNT]
    jae gqo_invalid

    bt DWORD PTR [rbx + GQ_ASKED], esi
    jc gqo_invalid

    cmp DWORD PTR [rbx + rsi * 4 + GQ_VALID], 0
    je gqo_invalid

    mov eax, esi
    shl eax, 7

    lea r10, [rbx + rax + GQ_PRED]

    mov ecx, DWORD PTR [rbx + GQ_ACTIVE]

    xor edx, edx

gqo_filter:

    test ecx, ecx
    jz gqo_result

    bsf eax, ecx

    btr ecx, eax

    cmp QWORD PTR [r10 + rax * 8], rdi
    jne gqo_filter

    bts edx, eax

    jmp gqo_filter

gqo_result:

    test edx, edx
    jz gqo_contradiction

    mov QWORD PTR [rbx + rsi * 8 + GQ_OBS], rdi

    mov DWORD PTR [rbx + GQ_ACTIVE], edx

    bts DWORD PTR [rbx + GQ_ASKED], esi

    mov eax, 1
    jmp gqo_done

gqo_contradiction:

    xor eax, eax
    jmp gqo_done

gqo_invalid:

    mov eax, -1

gqo_done:

    add rsp, 20h

    pop rdi
    pop rsi
    pop rbx

    ret

gq_observe ENDP

; ============================================================
; PREDICTIVE CONSENSUS
;
; RCX state
; EDX question index
; R8 output QWORD
;
; EAX:
;   1 every surviving hypothesis predicts the same outcome
;   0 surviving hypotheses disagree, or prediction unavailable
; -1 invalid input or state
;
; Output remains unchanged unless consensus is established.
; ============================================================

gq_consensus PROC

    push rbx
    push rsi
    push rdi

    sub rsp, 20h

    test r8, r8
    jz gqn_invalid

    mov rbx, rcx
    mov esi, edx
    mov rdi, r8

    call gq_validate

    test eax, eax
    jz gqn_invalid

    cmp esi, DWORD PTR [rbx + GQ_QCOUNT]
    jae gqn_invalid

    cmp DWORD PTR [rbx + rsi * 4 + GQ_VALID], 0
    je gqn_unknown

    mov eax, esi
    shl eax, 7

    lea r10, [rbx + rax + GQ_PRED]

    mov ecx, DWORD PTR [rbx + GQ_ACTIVE]

    bsf eax, ecx

    mov r11, QWORD PTR [r10 + rax * 8]

gqn_compare:

    test ecx, ecx
    jz gqn_publish

    bsf eax, ecx

    btr ecx, eax

    cmp QWORD PTR [r10 + rax * 8], r11
    jne gqn_unknown

    jmp gqn_compare

gqn_publish:

    mov QWORD PTR [rdi], r11

    mov eax, 1
    jmp gqn_done

gqn_unknown:

    xor eax, eax
    jmp gqn_done

gqn_invalid:

    mov eax, -1

gqn_done:

    add rsp, 20h

    pop rdi
    pop rsi
    pop rbx

    ret

gq_consensus ENDP

; ============================================================
; BUILD PREDICTION MATRIX FROM EXISTING GS SKILLS
;
; RCX live inquiry state
; RDX array of GS programs, H * 64 bytes
; R8  array of probes, Q * 16 bytes
; R9  separate scratch inquiry state, GQ_BYTES bytes
;
; Each probe:
; QWORD x
; QWORD y
;
; Returns:
; 1 all candidate skills evaluated and predictions committed
; 0 invalid input, state or candidate skill
;
; All buffers must be nonoverlapping.
;
; Rebuilding is permitted only before observations have
; been recorded. This prevents changing the interpretation
; of previously accumulated evidence.
; ============================================================

gq_arith_fill PROC

    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15

    sub rsp, 40h

    test rdx, rdx
    jz gqaf_bad

    test r8, r8
    jz gqaf_bad

    test r9, r9
    jz gqaf_bad

    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    mov r12, r9

    cmp rbx, r12
    je gqaf_bad

    call gq_validate

    test eax, eax
    jz gqaf_bad

    cmp DWORD PTR [rbx + GQ_ASKED], 0
    jne gqaf_bad

    mov QWORD PTR [rsp + 28h], rsi
    mov QWORD PTR [rsp + 30h], rdi

    mov rsi, rbx
    mov rdi, r12

    mov ecx, GQ_BYTES / 8

    cld
    rep movsq

    mov rsi, QWORD PTR [rsp + 28h]
    mov rdi, QWORD PTR [rsp + 30h]

    xor r13d, r13d

gqaf_question:

    cmp r13d, DWORD PTR [r12 + GQ_QCOUNT]
    jae gqaf_validate

    mov eax, r13d
    shl eax, 7

    lea r15, [r12 + rax + GQ_PRED]

    xor r14d, r14d

gqaf_hypothesis:

    cmp r14d, DWORD PTR [r12 + GQ_HCOUNT]
    jae gqaf_complete_row

    mov eax, r14d
    shl eax, 6

    lea rcx, [rsi + rax]

    mov eax, r13d
    shl eax, 4

    mov rdx, QWORD PTR [rdi + rax]
    mov r8, QWORD PTR [rdi + rax + 8]

    lea r9, [r15 + r14 * 8]

    call gs_eval

    cmp eax, 1
    jne gqaf_bad

    inc r14d
    jmp gqaf_hypothesis

gqaf_complete_row:

    mov eax, DWORD PTR [r12 + GQ_ACTIVE]

    mov DWORD PTR [r12 + r13 * 4 + GQ_VALID], eax

    inc r13d
    jmp gqaf_question

gqaf_validate:

    mov rcx, r12
    call gq_validate

    test eax, eax
    jne gqaf_bad

    mov rsi, r12
    mov rdi, rbx

    mov ecx, GQ_BYTES / 8

    cld
    rep movsq

    mov eax, 1
    jmp gqaf_done

gqaf_bad:

    xor eax, eax

gqaf_done:

    add rsp, 40h

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

gq_arith_fill ENDP

; ============================================================
; VERIFY PREDICTION MATRIX AGAINST ACTUAL STORED GS SKILLS
;
; RCX inquiry state
; RDX GS program array
; R8  probe array
;
; Returns 1 verified, 0 rejected.
;
; No persistent state mutation.
;
; Unlike simple checksum verification, this recalculates
; every stored prediction using the original learned skill.
; ============================================================

gq_arith_verify PROC

    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15

    sub rsp, 30h

    test rdx, rdx
    jz gqav_bad

    test r8, r8
    jz gqav_bad

    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8

    call gq_validate

    test eax, eax
    jz gqav_bad

    mov ecx, DWORD PTR [rbx + GQ_HCOUNT]

    mov r12d, 1

    shl r12d, cl
    dec r12d

    xor r13d, r13d

gqav_question:

    cmp r13d, DWORD PTR [rbx + GQ_QCOUNT]
    jae gqav_good

    cmp DWORD PTR [rbx + r13 * 4 + GQ_VALID], r12d
    jne gqav_bad

    mov eax, r13d
    shl eax, 7

    lea r15, [rbx + rax + GQ_PRED]

    xor r14d, r14d

gqav_hypothesis:

    cmp r14d, DWORD PTR [rbx + GQ_HCOUNT]
    jae gqav_nextquestion

    mov eax, r14d
    shl eax, 6

    lea rcx, [rsi + rax]

    mov eax, r13d
    shl eax, 4

    mov rdx, QWORD PTR [rdi + rax]
    mov r8, QWORD PTR [rdi + rax + 8]

    lea r9, [rsp + 20h]

    call gs_eval

    cmp eax, 1
    jne gqav_bad

    mov rax, QWORD PTR [rsp + 20h]

    cmp rax, QWORD PTR [r15 + r14 * 8]
    jne gqav_bad

    inc r14d
    jmp gqav_hypothesis

gqav_nextquestion:

    inc r13d
    jmp gqav_question

gqav_good:

    mov eax, 1
    jmp gqav_done

gqav_bad:

    xor eax, eax

gqav_done:

    add rsp, 30h

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

gq_arith_verify ENDP

; ============================================================
; GQ_SELFTEST
;
; RCX = state buffer (GQ_BYTES)
; RDX = report buffer (32 bytes)
;
; EAX:
;   0  all tests passed
;   1..12 failing stage
;  -1 invalid arguments
; ============================================================

gq_selftest PROC

    push rbx
    push rsi
    sub rsp, 28h

    mov rbx, rcx
    mov rsi, rdx

    test rbx, rbx
    jz gqs_bad

    test rsi, rsi
    jz gqs_bad

    ; Stage 1: Initialize inquiry state (2 hypotheses, 2 questions)

    mov rcx, rbx        ; writable inquiry state
    mov edx, 2          ; hypothesis count
    mov r8d, 2          ; question count
    mov r9d, GQ_BYTES   ; exact capacity

    call gq_init

    cmp eax, 1
    jne gqs_fail1

    ; Stage 2: Validate empty state

    mov rcx, rbx
    call gq_validate

    cmp eax, 1
    jne gqs_fail2

    ; Stage 3: Choose with no valid questions → -1

    mov rcx, rbx
    mov rdx, rsi

    call gq_choose

    cmp eax, -1
    jne gqs_fail3

    ; Stage 4: Set up question 0 with predictions
    ;
    ; VALID[0] = 3 (both hypotheses have predictions)
    ; PRED[0][0] = 100 (hypothesis 0 predicts outcome 100)
    ; PRED[0][1] = 200 (hypothesis 1 predicts outcome 200)

    mov DWORD PTR [rbx + GQ_VALID], 3

    mov QWORD PTR [rbx + GQ_PRED + 0 * 8], 100    ; hypothesis 0
    mov QWORD PTR [rbx + GQ_PRED + 1 * 8], 200    ; hypothesis 1

    ; Stage 5: Choose → should return 0 (question 0 is informative)

    mov rcx, rbx
    mov rdx, rsi

    call gq_choose

    cmp eax, 0
    jne gqs_fail5

    ; Verify report: question = 0, gain = 2, cost = 1

    cmp DWORD PTR [rsi + GQ_RQUESTION], 0
    jne gqs_fail5

    cmp DWORD PTR [rsi + GQ_RCOST], 1
    jne gqs_fail5

    ; Stage 6: Observe question 0 with outcome 100 → accepts, filters to hypothesis 0

    mov rcx, rbx
    mov edx, 0          ; question index 0
    mov r8, 100         ; observed outcome

    call gq_observe

    cmp eax, 1
    jne gqs_fail6

    ; Active mask should now be 1 (only hypothesis 0 survives)

    cmp DWORD PTR [rbx + GQ_ACTIVE], 1
    jne gqs_fail6

    ; Question 0 should be marked as asked

    bt DWORD PTR [rbx + GQ_ASKED], 0
    jnc gqs_fail6

    ; Stage 7: Consensus → should return 1 (single survivor trivially agrees)

    mov rcx, rbx
    mov edx, 0          ; question index 0
    mov r8, rsi          ; output buffer

    call gq_consensus

    cmp eax, 1
    jne gqs_fail7

    ; Output should be 100

    cmp QWORD PTR [rsi], 100
    jne gqs_fail7

    xor eax, eax
    jmp gqs_done

gqs_fail1:
    mov eax, 1
    jmp gqs_done

gqs_fail2:
    mov eax, 2
    jmp gqs_done

gqs_fail3:
    mov eax, 3
    jmp gqs_done

gqs_fail5:
    mov eax, 5
    jmp gqs_done

gqs_fail6:
    mov eax, 6
    jmp gqs_done

gqs_fail7:
    mov eax, 7
    jmp gqs_done

gqs_bad:

    mov eax, -1

gqs_done:

    add rsp, 28h
    pop rsi
    pop rbx
    ret

gq_selftest ENDP

END

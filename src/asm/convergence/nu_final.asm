; ============================================================================
; nu_final.asm — Verified acquisition and publication authority for Genesis NU-UN
; Windows x64 MASM, zero CRT, no mandatory neural tensors
; ============================================================================
OPTION CASEMAP:NONE

INCLUDE nu_final.inc

PUBLIC nf_init
PUBLIC nf_acquire
PUBLIC nf_candidate_valid

; ---------------------------------------------------------------------------
; nf_init
;
; RCX = NF_AUTHORITY*
; RDX = current authoritative generation
; R8  = actual committed persistent bytes
;
; Initialize before sharing with workers.
; Returns NF_OK or NF_INVALID.
; ---------------------------------------------------------------------------

.code

nf_init PROC

    test    rcx, rcx
    jz      nfi_fail

    cmp     r8, NF_MAX_BYTES
    ja      nfi_fail

    mov     QWORD PTR [rcx+00h], NF_VERSION
    mov     QWORD PTR [rcx+08h], SIZEOF NF_AUTHORITY

    mov     [rcx+10h], rdx
    mov     QWORD PTR [rcx+18h], NF_MAX_BYTES
    mov     [rcx+20h], r8

    xor     eax, eax

    mov     [rcx+28h], rax
    mov     [rcx+30h], rax
    mov     [rcx+38h], rax
    mov     [rcx+40h], rax
    mov     [rcx+48h], rax
    mov     [rcx+50h], rax

    mov     eax, NF_OK
    ret

nfi_fail:

    mov     eax, NF_INVALID
    ret

nf_init ENDP

; ---------------------------------------------------------------------------
; nf_candidate_valid
;
; RCX = NF_CANDIDATE*
;
; EAX = 1 when structural and evaluation requirements are satisfied.
;
; Checks:
;   Nonzero CandidateId, CapabilityMask, ProvenanceId
;   Nonzero Payload pointer and PayloadBytes (<= NF_MAX_BYTES)
;   No pointer+length overflow
;   TrainingTrials > 0 with zero failures
;   HeldoutTrials > 0 with zero failures
;   UtilityAfter > UtilityBefore
; ---------------------------------------------------------------------------

nf_candidate_valid PROC

    test    rcx, rcx
    jz      ncv_fail

    cmp     QWORD PTR [rcx].NF_CANDIDATE.CandidateId, 0
    je      ncv_fail

    cmp     QWORD PTR [rcx].NF_CANDIDATE.CapabilityMask, 0
    je      ncv_fail

    cmp     QWORD PTR [rcx].NF_CANDIDATE.ProvenanceId, 0
    je      ncv_fail

    mov     rax, [rcx].NF_CANDIDATE.Payload

    test    rax, rax
    jz      ncv_fail

    mov     rdx, [rcx].NF_CANDIDATE.PayloadBytes

    test    rdx, rdx
    jz      ncv_fail

    cmp     rdx, NF_MAX_BYTES
    ja      ncv_fail

    add     rax, rdx
    jc      ncv_fail

    cmp     QWORD PTR [rcx].NF_CANDIDATE.TrainingTrials, 0
    je      ncv_fail

    cmp     QWORD PTR [rcx].NF_CANDIDATE.TrainingFailures, 0
    jne     ncv_fail

    cmp     QWORD PTR [rcx].NF_CANDIDATE.HeldoutTrials, 0
    je      ncv_fail

    cmp     QWORD PTR [rcx].NF_CANDIDATE.HeldoutFailures, 0
    jne     ncv_fail

    mov     rax, [rcx].NF_CANDIDATE.UtilityAfter

    cmp     rax, [rcx].NF_CANDIDATE.UtilityBefore
    jbe     ncv_fail

    mov     eax, 1
    ret

ncv_fail:

    xor     eax, eax
    ret

nf_candidate_valid ENDP

; ---------------------------------------------------------------------------
; nf_acquire
;
; RCX = NF_AUTHORITY*
; RDX = NF_CANDIDATE*
; R8  = NF_RECEIPT*
;
; Returns NF_OK, NF_INVALID, NF_REJECTED, NF_STALE, NF_BUDGET,
; NF_IO, NF_CANCELLED or NF_BUSY.
;
; Evaluation, measurement and publication callbacks must be trusted
; implementations supplied by the caller.
; ---------------------------------------------------------------------------

nf_acquire PROC FRAME

    push    rbx
    .pushreg rbx

    push    rsi
    .pushreg rsi

    push    rdi
    .pushreg rdi

    push    r12
    .pushreg r12

    sub     rsp, 48h
    .allocstack 48h

    .endprolog

    mov     rbx, rcx
    mov     rsi, rdx
    mov     rdi, r8

    test    rbx, rbx
    jz      nfa_direct

    test    rsi, rsi
    jz      nfa_direct

    test    rdi, rdi
    jz      nfa_direct

    cmp     QWORD PTR [rbx].NF_AUTHORITY.Version, NF_VERSION
    jne     nfa_direct

    cmp     QWORD PTR [rbx].NF_AUTHORITY.StructBytes, SIZEOF NF_AUTHORITY
    jne     nfa_direct

    ; Single-dispatch ownership via atomic gate.

    xor     eax, eax
    mov     edx, 1

    lock cmpxchg QWORD PTR [rbx].NF_AUTHORITY.Gate, rdx

    jne     nfa_busy

    xor     eax, eax

    mov     [rdi+00h], rax
    mov     [rdi+08h], rax
    mov     [rdi+10h], rax
    mov     [rdi+18h], rax
    mov     [rdi+20h], rax
    mov     [rdi+28h], rax
    mov     [rdi+30h], rax

    mov     rax, [rsi].NF_CANDIDATE.CandidateId
    mov     [rdi].NF_RECEIPT.CandidateId, rax

    mov     rax, [rbx].NF_AUTHORITY.Generation

    mov     [rdi].NF_RECEIPT.OldGeneration, rax
    mov     [rdi].NF_RECEIPT.NewGeneration, rax

    cmp     rax, [rsi].NF_CANDIDATE.Generation
    jne     nfa_stale

    cmp     rax, -1
    je      nfa_invalid

    lea     r12, [rax+1]

    mov     rax, [rbx].NF_AUTHORITY.CommittedBytes

    mov     [rdi].NF_RECEIPT.OldBytes, rax
    mov     [rdi].NF_RECEIPT.NewBytes, rax

    cmp     rax, [rbx].NF_AUTHORITY.MaximumBytes
    ja      nfa_budget

    cmp     QWORD PTR [rbx].NF_AUTHORITY.MaximumBytes, NF_MAX_BYTES
    ja      nfa_budget

    cmp     QWORD PTR [rbx].NF_AUTHORITY.EvaluateProc, 0
    je      nfa_invalid

    cmp     QWORD PTR [rbx].NF_AUTHORITY.MeasureProc, 0
    je      nfa_invalid

    cmp     QWORD PTR [rbx].NF_AUTHORITY.PublishProc, 0
    je      nfa_invalid

    mov     rax, [rbx].NF_AUTHORITY.CancelAddress

    test    rax, rax
    jz      nfa_evaluate

    cmp     DWORD PTR [rax], 0
    jne     nfa_cancel

nfa_evaluate:

    ; Clear untrusted evaluation claims before independent evaluation.

    mov     QWORD PTR [rsi].NF_CANDIDATE.UtilityBefore, 0
    mov     QWORD PTR [rsi].NF_CANDIDATE.UtilityAfter, 0

    mov     QWORD PTR [rsi].NF_CANDIDATE.TrainingTrials, 0
    mov     QWORD PTR [rsi].NF_CANDIDATE.TrainingFailures, 0

    mov     QWORD PTR [rsi].NF_CANDIDATE.HeldoutTrials, 0
    mov     QWORD PTR [rsi].NF_CANDIDATE.HeldoutFailures, 0

    mov     rcx, [rbx].NF_AUTHORITY.Context
    mov     rdx, rsi

    call    QWORD PTR [rbx].NF_AUTHORITY.EvaluateProc

    cmp     eax, 1
    jne     nfa_rejected

    mov     rcx, rsi

    call    nf_candidate_valid

    cmp     eax, 1
    jne     nfa_rejected

    mov     rax, [rbx].NF_AUTHORITY.Generation

    cmp     rax, [rsi].NF_CANDIDATE.Generation
    jne     nfa_stale

    ; Measure complete serialized representation.

    mov     QWORD PTR [rsp+30h], -1

    mov     rcx, [rbx].NF_AUTHORITY.Context
    mov     rdx, rsi
    lea     r8, [rsp+30h]

    call    QWORD PTR [rbx].NF_AUTHORITY.MeasureProc

    cmp     eax, 1
    jne     nfa_rejected

    mov     rax, [rsp+30h]

    cmp     rax, [rbx].NF_AUTHORITY.MaximumBytes
    ja      nfa_budget

    cmp     rax, [rsi].NF_CANDIDATE.PayloadBytes
    jb      nfa_rejected

    mov     rax, [rbx].NF_AUTHORITY.CancelAddress

    test    rax, rax
    jz      nfa_publish

    cmp     DWORD PTR [rax], 0
    jne     nfa_cancel

nfa_publish:

    ; Publication is the point of no return.
    ; Backend must guarantee durable commit or no visible change.

    mov     rcx, [rbx].NF_AUTHORITY.Context
    mov     rdx, rsi
    mov     r8, r12
    mov     r9, [rsp+30h]

    call    QWORD PTR [rbx].NF_AUTHORITY.PublishProc

    cmp     eax, 1
    jne     nfa_io

    mov     rax, [rsp+30h]

    mov     [rbx].NF_AUTHORITY.CommittedBytes, rax
    mov     [rbx].NF_AUTHORITY.Generation, r12

    mov     [rdi].NF_RECEIPT.NewBytes, rax
    mov     [rdi].NF_RECEIPT.NewGeneration, r12

    mov     rax, [rsi].NF_CANDIDATE.UtilityAfter

    sub     rax, [rsi].NF_CANDIDATE.UtilityBefore

    mov     [rdi].NF_RECEIPT.UtilityGain, rax

    mov     eax, NF_OK
    jmp     nfa_release

nfa_invalid:

    mov     eax, NF_INVALID
    jmp     nfa_release

nfa_stale:

    mov     eax, NF_STALE
    jmp     nfa_release

nfa_rejected:

    mov     eax, NF_REJECTED
    jmp     nfa_release

nfa_budget:

    mov     eax, NF_BUDGET
    jmp     nfa_release

nfa_cancel:

    mov     eax, NF_CANCELLED
    jmp     nfa_release

nfa_io:

    mov     eax, NF_IO

nfa_release:

    mov     [rdi].NF_RECEIPT.Status, rax

    xor     edx, edx

    xchg    QWORD PTR [rbx].NF_AUTHORITY.Gate, rdx

    jmp     nfa_done

nfa_busy:

    mov     eax, NF_BUSY
    jmp     nfa_done

nfa_direct:

    mov     eax, NF_INVALID

nfa_done:

    add     rsp, 48h

    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx

    ret

nf_acquire ENDP

END

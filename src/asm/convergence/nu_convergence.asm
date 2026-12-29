; ============================================================================
; nu_convergence.asm — Native-first dispatch, generation validation,
; cancellation, optional neural fallback, acquisition selection.
; Windows x64 MASM, zero CRT
; ============================================================================
OPTION CASEMAP:NONE

INCLUDE nu_convergence.inc

EXTERN gr_select_capability:PROC
EXTERN gr_execute_verified:PROC

PUBLIC nu_context_init
PUBLIC nu_dispatch
PUBLIC nu_cancelled
PUBLIC nu_select_acquisition
PUBLIC nu_can_promote

.code

; ---------------------------------------------------------------------------
; nu_context_init
; RCX = NU_CONTEXT*
; ---------------------------------------------------------------------------

nu_context_init PROC

    test    rcx, rcx
    jz      nci_fail

    mov     QWORD PTR [rcx+00h], NU_ABI_VERSION
    mov     QWORD PTR [rcx+08h], SIZEOF NU_CONTEXT

    xor     eax, eax

    mov     [rcx+10h], rax
    mov     [rcx+18h], rax
    mov     [rcx+20h], rax
    mov     [rcx+28h], rax
    mov     [rcx+30h], rax
    mov     [rcx+38h], rax
    mov     [rcx+40h], rax
    mov     [rcx+48h], rax
    mov     [rcx+50h], rax
    mov     [rcx+58h], rax

    mov     eax, NU_OK
    ret

nci_fail:

    mov     eax, NU_INVALID
    ret

nu_context_init ENDP

; ---------------------------------------------------------------------------
; nu_cancelled — returns 1 if cancel flag set
; RCX = NU_CONTEXT*
; ---------------------------------------------------------------------------

nu_cancelled PROC

    test    rcx, rcx
    jz      nca_no

    mov     rax, [rcx].NU_CONTEXT.CancelAddress

    test    rax, rax
    jz      nca_no

    cmp     DWORD PTR [rax], 0
    setne   al
    movzx   eax, al

    ret

nca_no:

    xor     eax, eax
    ret

nu_cancelled ENDP

; ---------------------------------------------------------------------------
; nu_dispatch — native-first capability dispatch
; RCX = NU_CONTEXT*, RDX = NU_JOB*
; ---------------------------------------------------------------------------

nu_dispatch PROC FRAME

    push    rbx
    .pushreg rbx

    push    rsi
    .pushreg rsi

    push    rdi
    .pushreg rdi

    push    r12
    .pushreg r12

    sub     rsp, 28h
    .allocstack 28h

    .endprolog

    mov     rbx, rcx
    mov     rsi, rdx

    test    rbx, rbx
    jz      nd_invalid_direct

    test    rsi, rsi
    jz      nd_invalid_direct

    cmp     QWORD PTR [rbx].NU_CONTEXT.AbiVersion, NU_ABI_VERSION
    jne     nd_invalid_direct

    cmp     QWORD PTR [rbx].NU_CONTEXT.StructBytes, SIZEOF NU_CONTEXT
    jne     nd_invalid_direct

    ; Single-dispatch ownership via atomic gate.

    xor     eax, eax
    mov     edx, 1

    lock cmpxchg QWORD PTR [rbx].NU_CONTEXT.Gate, rdx

    jne     nd_busy

    mov     QWORD PTR [rsi].NU_JOB.ResultStatus, NU_INVALID
    mov     QWORD PTR [rsi].NU_JOB.ResultSource, 0
    mov     QWORD PTR [rsi].NU_JOB.SelectedId, 0
    mov     QWORD PTR [rsi].NU_JOB.Attempts, 0

    mov     rdi, [rsi].NU_JOB.Request

    test    rdi, rdi
    jz      nd_invalid

    mov     QWORD PTR [rdi].GR_REQUEST.OutputBytes, 0

    mov     rax, [rsi].NU_JOB.Mode

    cmp     rax, NU_MODE_NATIVE
    jb      nd_invalid

    cmp     rax, NU_MODE_NEURAL
    ja      nd_invalid

    mov     rax, [rbx].NU_CONTEXT.Generation

    cmp     rax, [rdi].GR_REQUEST.Generation
    jne     nd_stale

    cmp     QWORD PTR [rdi].GR_REQUEST.CapabilityMask, 0
    je      nd_invalid

    mov     rax, [rdi].GR_REQUEST.InputBytes

    test    rax, rax
    jz      nd_output_check

    cmp     QWORD PTR [rdi].GR_REQUEST.InputAddress, 0
    je      nd_invalid

nd_output_check:

    mov     rax, [rdi].GR_REQUEST.OutputCapacity

    test    rax, rax
    jz      nd_cancel_check

    cmp     QWORD PTR [rdi].GR_REQUEST.OutputAddress, 0
    je      nd_invalid

nd_cancel_check:

    mov     rcx, rbx

    call    nu_cancelled

    test    eax, eax
    jnz     nd_cancelled

    cmp     QWORD PTR [rsi].NU_JOB.Mode, NU_MODE_NEURAL
    je      nd_neural

    ; ========================================================================
    ; Native capability lookup
    ; ========================================================================

    mov     rcx, [rbx].NU_CONTEXT.Registry
    mov     rdx, [rbx].NU_CONTEXT.RegistryCount

    cmp     rdx, NU_MAX_REGISTRY
    ja      nd_invalid

    mov     r8, [rdi].GR_REQUEST.CapabilityMask
    mov     r9, [rbx].NU_CONTEXT.WorkingBudget

    call    gr_select_capability

    test    rax, rax
    jz      nd_native_missing

    mov     r12, rax

    mov     rax, [r12].GR_CAPABILITY.Generation

    cmp     rax, [rbx].NU_CONTEXT.Generation
    jne     nd_stale

    inc     QWORD PTR [rsi].NU_JOB.Attempts

    mov     rcx, r12
    mov     rdx, rdi

    call    gr_execute_verified

    cmp     eax, 1
    jne     nd_native_rejected

    mov     rcx, rbx

    call    nu_cancelled

    test    eax, eax
    jnz     nd_cancelled

    mov     rax, [r12].GR_CAPABILITY.CapabilityId

    mov     [rsi].NU_JOB.SelectedId, rax

    mov     QWORD PTR [rsi].NU_JOB.ResultSource, NU_SOURCE_NATIVE

    jmp     nd_success

nd_native_missing:

    cmp     QWORD PTR [rsi].NU_JOB.Mode, NU_MODE_NATIVE
    je      nd_unavailable

    jmp     nd_neural

nd_native_rejected:

    cmp     QWORD PTR [rsi].NU_JOB.Mode, NU_MODE_NATIVE
    je      nd_rejected

    mov     QWORD PTR [rdi].GR_REQUEST.OutputBytes, 0

nd_neural:

    test    QWORD PTR [rbx].NU_CONTEXT.Policy, NU_POLICY_NEURAL
    jz      nd_unavailable

    cmp     QWORD PTR [rbx].NU_CONTEXT.NeuralExecute, 0
    je      nd_unavailable

    cmp     QWORD PTR [rbx].NU_CONTEXT.NeuralVerify, 0
    je      nd_unavailable

    mov     rcx, rbx

    call    nu_cancelled

    test    eax, eax
    jnz     nd_cancelled

    inc     QWORD PTR [rsi].NU_JOB.Attempts

    mov     rcx, [rbx].NU_CONTEXT.NeuralContext
    mov     rdx, rdi

    call    QWORD PTR [rbx].NU_CONTEXT.NeuralExecute

    cmp     eax, 1
    jne     nd_rejected

    mov     rax, [rdi].GR_REQUEST.OutputBytes

    cmp     rax, [rdi].GR_REQUEST.OutputCapacity
    ja      nd_rejected

    mov     rcx, [rbx].NU_CONTEXT.NeuralContext
    mov     rdx, rdi

    call    QWORD PTR [rbx].NU_CONTEXT.NeuralVerify

    cmp     eax, 1
    jne     nd_rejected

    mov     rax, [rdi].GR_REQUEST.OutputBytes

    cmp     rax, [rdi].GR_REQUEST.OutputCapacity
    ja      nd_rejected

    mov     rcx, rbx

    call    nu_cancelled

    test    eax, eax
    jnz     nd_cancelled

    mov     QWORD PTR [rsi].NU_JOB.ResultSource, NU_SOURCE_NEURAL

nd_success:

    mov     eax, NU_OK
    jmp     nd_release

nd_stale:

    mov     eax, NU_STALE
    jmp     nd_failure

nd_cancelled:

    mov     eax, NU_CANCELLED
    jmp     nd_failure

nd_unavailable:

    mov     eax, NU_UNAVAILABLE
    jmp     nd_failure

nd_rejected:

    mov     eax, NU_REJECTED
    jmp     nd_failure

nd_invalid:

    mov     eax, NU_INVALID

nd_failure:

    test    rdi, rdi
    jz      nd_release

    mov     QWORD PTR [rdi].GR_REQUEST.OutputBytes, 0

nd_release:

    mov     [rsi].NU_JOB.ResultStatus, rax

    xor     edx, edx

    xchg    QWORD PTR [rbx].NU_CONTEXT.Gate, rdx

    jmp     nd_done

nd_busy:

    mov     eax, NU_BUSY
    jmp     nd_done

nd_invalid_direct:

    mov     eax, NU_INVALID

nd_done:

    add     rsp, 28h

    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx

    ret

nu_dispatch ENDP

; ---------------------------------------------------------------------------
; nu_select_acquisition — greedy capability selection
; RCX = array, RDX = count, R8 = remaining budget, R9 = generation
; RAX = selected candidate or zero
; ---------------------------------------------------------------------------

nu_select_acquisition PROC

    push    rbx
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14
    push    r15

    mov     rsi, rcx
    mov     rdi, rdx
    mov     r12, r8
    mov     r13, r9

    xor     ebx, ebx
    xor     r14d, r14d
    xor     r15d, r15d

    test    rsi, rsi
    jz      nsa_done

    cmp     rdi, NU_MAX_REGISTRY
    ja      nsa_done

    mov     rax, rdi

    imul    rax, SIZEOF NU_ACQUISITION

    add     rax, rsi
    jc        nsa_done

nsa_loop:

    test    rdi, rdi
    jz      nsa_done

    mov     rax, [rsi].NU_ACQUISITION.Flags

    test    rax, NU_ACQ_VERIFIED
    jz      nsa_next

    test    rax, NU_ACQ_RETAINED OR NU_ACQ_DISABLED
    jnz     nsa_next

    cmp     QWORD PTR [rsi].NU_ACQUISITION.VerifiedTrials, 0
    je        nsa_next

    cmp     QWORD PTR [rsi].NU_ACQUISITION.FailedTrials, 0
    jne       nsa_next

    cmp     QWORD PTR [rsi].NU_ACQUISITION.ProvenanceId, 0
    je        nsa_next

    cmp     [rsi].NU_ACQUISITION.Generation, r13
    jne       nsa_next

    mov     r10, [rsi].NU_ACQUISITION.Utility
    mov     r11, [rsi].NU_ACQUISITION.MarginalBytes

    test    r10, r10
    jz        nsa_next

    test    r11, r11
    jz        nsa_next

    cmp     r11, r12
    ja        nsa_next

    test    rbx, rbx
    jz        nsa_accept

    mov     rax, r10
    mul       r15

    mov     r8, rax
    mov     r9, rdx

    mov     rax, r14
    mul       r11

    cmp     r9, rdx
    ja        nsa_accept
    jb        nsa_next

    cmp     r8, rax
    ja        nsa_accept
    jb        nsa_next

    cmp     r11, r15
    jb        nsa_accept
    ja        nsa_next

    mov     rax, [rsi].NU_ACQUISITION.CandidateId

    cmp     rax, [rbx].NU_ACQUISITION.CandidateId
    jae       nsa_next

nsa_accept:

    mov     rbx, rsi
    mov     r14, r10
    mov     r15, r11

nsa_next:

    add     rsi, SIZEOF NU_ACQUISITION

    dec     rdi
    jmp     nsa_loop

nsa_done:

    mov     rax, rbx

    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx

    ret

nu_select_acquisition ENDP

; ---------------------------------------------------------------------------
; nu_can_promote — check acceptance certificate
; RCX = NU_CERTIFICATE*
; Returns 1 if all required masks passed and generations match
; ---------------------------------------------------------------------------

nu_can_promote PROC

    test    rcx, rcx
    jz      ncp_fail

    mov     r8, [rcx].NU_CERTIFICATE.RequiredMask

    test    r8, r8
    jz        ncp_fail

    cmp     QWORD PTR [rcx].NU_CERTIFICATE.FailedMask, 0
    jne       ncp_fail

    mov     rax, [rcx].NU_CERTIFICATE.ExecutedMask

    and     rax, r8

    cmp     rax, r8
    jne       ncp_fail

    mov     rax, [rcx].NU_CERTIFICATE.PassedMask

    and     rax, r8

    cmp     rax, r8
    jne       ncp_fail

    mov     rax, [rcx].NU_CERTIFICATE.SourceGeneration

    test    rax, rax
    jz        ncp_fail

    cmp     rax, [rcx].NU_CERTIFICATE.EvidenceGeneration
    jne       ncp_fail

    mov     eax, 1
    ret

ncp_fail:

    xor     eax, eax
    ret

nu_can_promote ENDP

END

;==============================================================================
; nu_acceptance.asm — NU unified dispatcher native acceptance test
;
; Windows x64 MASM, zero CRT. Demonstrates nu_dispatch with a native backend
; and no neural fallback registered.
;
; Test skill: unsigned minimum. Independent verifier uses a different
; comparison formulation.
;
; Exit codes (via ExitProcess):
;   0 = all tests pass
;   1..8 = specific test failure
;==============================================================================

INCLUDE nu_convergence.inc

EXTERN nu_context_init:PROC
EXTERN nu_dispatch:PROC
EXTERN nu_can_promote:PROC
EXTERN ExitProcess:PROC

PUBLIC mainCRTStartup

.data

ALIGN 8

ctx NU_CONTEXT <>

job NU_JOB <>

request GR_REQUEST <>

capability GR_CAPABILITY <>

certificate NU_CERTIFICATE <>

inputs QWORD 57, 19

outputValue QWORD 0

cancelFlag DWORD 0

.code

;==============================================================================
; Native skill: unsigned minimum
;
; RCX = GR_CAPABILITY*, RDX = GR_REQUEST*
;==============================================================================

nu_min_execute PROC

    test rdx, rdx
    jz nme_fail

    mov QWORD PTR [rdx+30h], 0            ; OutputBytes = 0 (offset 48)

    cmp QWORD PTR [rdx+18h], 16           ; InputBytes == 16 (offset 24)
    jne nme_fail

    cmp QWORD PTR [rdx+28h], 8            ; OutputCapacity >= 8 (offset 40)
    jb nme_fail

    mov r8, [rdx+10h]                     ; InputAddress (offset 16)
    mov r9, [rdx+20h]                     ; OutputAddress (offset 32)

    test r8, r8
    jz nme_fail

    test r9, r9
    jz nme_fail

    mov rax, [r8]                         ; A
    mov rcx, [r8+8]                       ; B

    cmp rax, rcx
    cmova rax, rcx                        ; rax = min(A, B)

    mov [r9], rax

    mov QWORD PTR [rdx+30h], 8            ; OutputBytes = 8 (offset 48)

    mov eax, 1
    ret

nme_fail:

    xor eax, eax
    ret

nu_min_execute ENDP

;==============================================================================
; Independent verifier: result equals one input and does not exceed either
;==============================================================================

nu_min_verify PROC

    test rdx, rdx
    jz nmv_fail

    cmp QWORD PTR [rdx+18h], 16           ; InputBytes == 16 (offset 24)
    jne nmv_fail

    cmp QWORD PTR [rdx+30h], 8            ; OutputBytes == 8 (offset 48)
    jne nmv_fail

    cmp QWORD PTR [rdx+28h], 8            ; OutputCapacity >= 8 (offset 40)
    jb nmv_fail

    mov r8, [rdx+10h]                     ; InputAddress (offset 16)
    mov r9, [rdx+20h]                     ; OutputAddress (offset 32)

    test r8, r8
    jz nmv_fail

    test r9, r9
    jz nmv_fail

    mov rax, [r9]                         ; result

    cmp rax, [r8]                         ; result <= A
    ja nmv_fail

    cmp rax, [r8+8]                       ; result <= B
    ja nmv_fail

    cmp rax, [r8]
    je nmv_success

    cmp rax, [r8+8]
    jne nmv_fail

nmv_success:

    mov eax, 1
    ret

nmv_fail:

    xor eax, eax
    ret

nu_min_verify ENDP

;==============================================================================
; mainCRTStartup — acceptance entry
;==============================================================================

mainCRTStartup PROC

    sub rsp, 28h

    ;------------------------------------------------------------------
    ; Initialize context
    ;------------------------------------------------------------------

    lea rcx, ctx

    call nu_context_init

    cmp eax, NU_OK
    jne test_fail_1

    ;------------------------------------------------------------------
    ; Register the native minimum capability
    ;------------------------------------------------------------------

    lea rax, capability

    mov ctx.Registry, rax

    mov ctx.RegistryCount, 1
    mov ctx.Generation, 1
    mov ctx.WorkingBudget, 4096

    lea rax, cancelFlag

    mov ctx.CancelAddress, rax

    ; No neural callbacks registered (native-only mode).

    mov capability.CapabilityId, 1
    mov capability.CapabilityMask, 1
    mov capability.Generation, 1

    mov capability.Utility, 100
    mov capability.WorkingBytes, 16
    mov capability.EstimatedCycles, 10

    mov capability.Flags, \
        GR_FLAG_NATIVE OR GR_FLAG_VERIFIED

    lea rax, nu_min_execute

    mov capability.ExecuteProc, rax

    lea rax, nu_min_verify

    mov capability.VerifyProc, rax

    ;------------------------------------------------------------------
    ; Test 1: native execution without model
    ;------------------------------------------------------------------

    mov request.CapabilityMask, 1
    mov request.Generation, 1

    lea rax, inputs

    mov request.InputAddress, rax
    mov request.InputBytes, 16

    lea rax, outputValue

    mov request.OutputAddress, rax
    mov request.OutputCapacity, 8

    lea rax, request

    mov job.Request, rax
    mov job.Mode, NU_MODE_NATIVE

    lea rcx, ctx
    lea rdx, job

    call nu_dispatch

    cmp eax, NU_OK
    jne test_fail_2

    cmp outputValue, 19
    jne test_fail_2

    cmp job.ResultSource, NU_SOURCE_NATIVE
    jne test_fail_2

    cmp request.OutputBytes, 8
    jne test_fail_2

    ;------------------------------------------------------------------
    ; Test 2: unknown capability abstains
    ;------------------------------------------------------------------

    mov request.CapabilityMask, 2

    lea rcx, ctx
    lea rdx, job

    call nu_dispatch

    cmp eax, NU_UNAVAILABLE
    jne test_fail_3

    cmp request.OutputBytes, 0
    jne test_fail_3

    ;------------------------------------------------------------------
    ; Test 3: stale generation rejected
    ;------------------------------------------------------------------

    mov request.CapabilityMask, 1
    mov request.Generation, 2

    lea rcx, ctx
    lea rdx, job

    call nu_dispatch

    cmp eax, NU_STALE
    jne test_fail_4

    ;------------------------------------------------------------------
    ; Test 4: cancellation
    ;------------------------------------------------------------------

    mov request.Generation, 1
    mov cancelFlag, 1

    lea rcx, ctx
    lea rdx, job

    call nu_dispatch

    cmp eax, NU_CANCELLED
    jne test_fail_5

    mov cancelFlag, 0

    ;------------------------------------------------------------------
    ; Test 5: neural mode without backend -> unavailable
    ;------------------------------------------------------------------

    mov job.Mode, NU_MODE_NEURAL

    lea rcx, ctx
    lea rdx, job

    call nu_dispatch

    cmp eax, NU_UNAVAILABLE
    jne test_fail_6

    ;------------------------------------------------------------------
    ; Test 6: certification must fail when a required gate has not
    ;         executed
    ;------------------------------------------------------------------

    mov certificate.RequiredMask, 7
    mov certificate.ExecutedMask, 3
    mov certificate.PassedMask, 3

    mov certificate.SourceGeneration, 1
    mov certificate.EvidenceGeneration, 1

    lea rcx, certificate

    call nu_can_promote

    test eax, eax
    jnz test_fail_7

    ;------------------------------------------------------------------
    ; Test 7: complete acceptance mask
    ;------------------------------------------------------------------

    mov certificate.ExecutedMask, 7
    mov certificate.PassedMask, 7

    lea rcx, certificate

    call nu_can_promote

    cmp eax, 1
    jne test_fail_8

    xor ecx, ecx
    jmp test_finish

test_fail_1:

    mov ecx, 1
    jmp test_finish

test_fail_2:

    mov ecx, 2
    jmp test_finish

test_fail_3:

    mov ecx, 3
    jmp test_finish

test_fail_4:

    mov ecx, 4
    jmp test_finish

test_fail_5:

    mov ecx, 5
    jmp test_finish

test_fail_6:

    mov ecx, 6
    jmp test_finish

test_fail_7:

    mov ecx, 7
    jmp test_finish

test_fail_8:

    mov ecx, 8

test_finish:

    call ExitProcess

mainCRTStartup ENDP

END
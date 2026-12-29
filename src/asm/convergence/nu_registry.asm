; ============================================================================
; nu_registry.asm — Persistent capability registry binding
; Windows x64 MASM, zero CRT
; ============================================================================
OPTION CASEMAP:NONE

INCLUDE greed_native.inc
INCLUDE nu_registry.inc

PUBLIC nu_registry_find
PUBLIC nu_registry_bind

.code

; ---------------------------------------------------------------------------
; nu_registry_find — find active record by capability ID
; RCX = NU_RECORD array, RDX = count, R8 = capability ID
; RAX = matching record or zero
; ---------------------------------------------------------------------------

nu_registry_find PROC

    test    rcx, rcx
    jz      nrf_fail

    test    r8, r8
    jz      nrf_fail

    cmp     rdx, GR_MAX_ENTRIES
    ja        nrf_fail

    mov     rax, rdx
    imul    rax, SIZEOF NU_RECORD

    add     rax, rcx
    jc        nrf_fail

nrf_loop:

    test    rdx, rdx
    jz        nrf_fail

    cmp     [rcx].NU_RECORD.CapabilityId, r8
    jne       nrf_next

    test    QWORD PTR [rcx].NU_RECORD.Flags, NU_REGISTRY_ACTIVE
    jz        nrf_next

    mov     rax, rcx
    ret

nrf_next:

    add     rcx, SIZEOF NU_RECORD

    dec     rdx
    jmp     nrf_loop

nrf_fail:

    xor     eax, eax
    ret

nu_registry_find ENDP

; ---------------------------------------------------------------------------
; nu_registry_bind — resolve persisted record into runtime GR_CAPABILITY
; RCX = persistent NU_RECORD*, RDX = NU_BINDING array, R8 = binding count
; R9 = output GR_CAPABILITY*
; Returns 1 on success
; ---------------------------------------------------------------------------

nu_registry_bind PROC

    test    rcx, rcx
    jz      nrb_fail

    test    rdx, rdx
    jz      nrb_fail

    test    r9, r9
    jz      nrb_fail

    cmp     r8, GR_MAX_ENTRIES
    ja        nrb_fail

    mov     rax, r8
    imul    rax, SIZEOF NU_BINDING

    add     rax, rdx
    jc        nrb_fail

    mov     rax, [rcx].NU_RECORD.Flags

    and     rax, NU_REGISTRY_ACTIVE OR NU_REGISTRY_VERIFIED

    cmp     rax, NU_REGISTRY_ACTIVE OR NU_REGISTRY_VERIFIED
    jne       nrb_fail

    cmp     QWORD PTR [rcx].NU_RECORD.CapabilityId, 0
    je        nrb_fail

    cmp     QWORD PTR [rcx].NU_RECORD.CapabilityMask, 0
    je        nrb_fail

    cmp     QWORD PTR [rcx].NU_RECORD.ProvenanceId, 0
    je        nrb_fail

    cmp     QWORD PTR [rcx].NU_RECORD.ImplementationId, 0
    je        nrb_fail

nrb_search:

    test    r8, r8
    jz        nrb_fail

    mov     rax, [rcx].NU_RECORD.ImplementationId

    cmp     rax, [rdx].NU_BINDING.ImplementationId
    jne       nrb_next

    mov     rax, [rcx].NU_RECORD.ImplementationVer

    cmp     rax, [rdx].NU_BINDING.ImplementationVer
    jne       nrb_next

    cmp     QWORD PTR [rdx].NU_BINDING.ExecuteProc, 0
    je        nrb_fail

    cmp     QWORD PTR [rdx].NU_BINDING.VerifyProc, 0
    je        nrb_fail

    jmp       nrb_copy

nrb_next:

    add     rdx, SIZEOF NU_BINDING

    dec     r8
    jmp     nrb_search

nrb_copy:

    mov     rax, [rcx].NU_RECORD.CapabilityId
    mov     [r9].GR_CAPABILITY.CapabilityId, rax

    mov     rax, [rcx].NU_RECORD.CapabilityMask
    mov     [r9].GR_CAPABILITY.CapabilityMask, rax

    mov     rax, [rcx].NU_RECORD.Generation
    mov     [r9].GR_CAPABILITY.Generation, rax

    mov     rax, [rcx].NU_RECORD.Utility
    mov     [r9].GR_CAPABILITY.Utility, rax

    mov     rax, [rcx].NU_RECORD.PersistentBytes
    mov     [r9].GR_CAPABILITY.PersistentBytes, rax

    mov     rax, [rcx].NU_RECORD.WorkingBytes
    mov     [r9].GR_CAPABILITY.WorkingBytes, rax

    mov     rax, [rcx].NU_RECORD.EstimatedCycles
    mov     [r9].GR_CAPABILITY.EstimatedCycles, rax

    mov     rax, [rdx].NU_BINDING.Context
    mov     [r9].GR_CAPABILITY.Context, rax

    mov     rax, [rdx].NU_BINDING.ExecuteProc
    mov     [r9].GR_CAPABILITY.ExecuteProc, rax

    mov     rax, [rdx].NU_BINDING.VerifyProc
    mov     [r9].GR_CAPABILITY.VerifyProc, rax

    mov     rax, [rcx].NU_RECORD.SuccessCount
    mov     [r9].GR_CAPABILITY.SuccessCount, rax

    mov     rax, [rcx].NU_RECORD.FailureCount
    mov     [r9].GR_CAPABILITY.FailureCount, rax

    mov     QWORD PTR [r9].GR_CAPABILITY.Flags, \
        GR_FLAG_NATIVE OR GR_FLAG_VERIFIED OR GR_FLAG_RETAINED

    mov     eax, 1
    ret

nrb_fail:

    xor     eax, eax
    ret

nu_registry_bind ENDP

END

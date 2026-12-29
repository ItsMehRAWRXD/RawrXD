; ============================================================================
; greed_native.asm — GREED computational core
; Windows x64 MASM, zero CRT, no mandatory neural tensors
; ============================================================================
OPTION CASEMAP:NONE

INCLUDE greed_native.inc

PUBLIC gr_budget
PUBLIC gr_stream_init
PUBLIC gr_stream_next
PUBLIC gr_stream_commit
PUBLIC gr_select_capability
PUBLIC gr_select_eviction
PUBLIC gr_ledger_init
PUBLIC gr_ledger_reserve
PUBLIC gr_ledger_commit
PUBLIC gr_ledger_rollback
PUBLIC gr_record_result
PUBLIC gr_execute_verified

.code

; ---------------------------------------------------------------------------
; gr_budget — adaptive resource budgeting
; RCX = GR_RESOURCE*, RDX = GR_BUDGET*, R8 = requested persistent budget
; EAX = GR_OK
; ---------------------------------------------------------------------------

gr_budget PROC

    test    rcx, rcx
    jz      gb_fail

    test    rdx, rdx
    jz      gb_fail

    mov     rax, [rcx].GR_RESOURCE.RamAvailable

    cmp     rax, [rcx].GR_RESOURCE.RamTotal
    jbe     gb_ram_valid

    mov     rax, [rcx].GR_RESOURCE.RamTotal

gb_ram_valid:

    sub     rax, [rcx].GR_RESOURCE.RamReserve
    jnc     gb_ram_store

    xor     eax, eax

gb_ram_store:

    mov     [rdx].GR_BUDGET.RamBudget, rax

    mov     rax, [rcx].GR_RESOURCE.VramAvailable

    cmp     rax, [rcx].GR_RESOURCE.VramTotal
    jbe     gb_vram_valid

    mov     rax, [rcx].GR_RESOURCE.VramTotal

gb_vram_valid:

    sub     rax, [rcx].GR_RESOURCE.VramReserve
    jnc     gb_vram_store

    xor     eax, eax

gb_vram_store:

    mov     [rdx].GR_BUDGET.VramBudget, rax

    mov     rax, [rcx].GR_RESOURCE.DiskAvailable
    mov     [rdx].GR_BUDGET.DiskBudget, rax

    cmp     r8, rax
    jbe     gb_persist

    mov     r8, rax

gb_persist:

    mov     [rdx].GR_BUDGET.PersistentBudget, r8

    mov     rax, [rcx].GR_RESOURCE.CpuWorkers
    mov     [rdx].GR_BUDGET.WorkerBudget, rax

    mov     eax, GR_OK
    ret

gb_fail:

    xor     eax, eax
    ret

gr_budget ENDP

; ---------------------------------------------------------------------------
; gr_stream_init — bounded stream initialization
; RCX = GR_STREAM*
; ---------------------------------------------------------------------------

gr_stream_init PROC

    test    rcx, rcx
    jz      gsi_fail

    mov     rax, [rcx].GR_STREAM.SourceOffset
    mov     rdx, [rcx].GR_STREAM.SourceBytes

    add     rax, rdx
    jc      gsi_fail

    cmp     rax, [rcx].GR_STREAM.FileBytes
    ja      gsi_fail

    cmp     QWORD PTR [rcx].GR_STREAM.BufferBytes, 0
    je      gsi_fail

    cmp     QWORD PTR [rcx].GR_STREAM.MaximumChunk, 0
    je      gsi_fail

    mov     [rcx].GR_STREAM.CurrentOffset, rax
    mov     [rcx].GR_STREAM.RemainingBytes, rdx
    mov     QWORD PTR [rcx].GR_STREAM.CompletedBytes, 0

    mov     eax, GR_OK
    ret

gsi_fail:

    xor     eax, eax
    ret

gr_stream_init ENDP

; ---------------------------------------------------------------------------
; gr_stream_next — next bounded chunk (preview only)
; RCX = GR_STREAM*, RDX = GR_CHUNK*
; ---------------------------------------------------------------------------

gr_stream_next PROC

    test    rcx, rcx
    jz      gsn_fail

    test    rdx, rdx
    jz      gsn_fail

    mov     rax, [rcx].GR_STREAM.RemainingBytes

    test    rax, rax
    jz      gsn_fail

    cmp     rax, [rcx].GR_STREAM.BufferBytes
    jbe     gsn_limit

    mov     rax, [rcx].GR_STREAM.BufferBytes

gsn_limit:

    cmp     rax, [rcx].GR_STREAM.MaximumChunk
    jbe     gsn_store

    mov     rax, [rcx].GR_STREAM.MaximumChunk

gsn_store:

    test    rax, rax
    jz      gsn_fail

    mov     r8, [rcx].GR_STREAM.CurrentOffset

    mov     [rdx].GR_CHUNK.Position, r8
    mov     [rdx].GR_CHUNK.Bytes, rax

    mov     eax, GR_OK
    ret

gsn_fail:

    xor     eax, eax
    ret

gr_stream_next ENDP

; ---------------------------------------------------------------------------
; gr_stream_commit — commit processed bytes
; RCX = GR_STREAM*, RDX = committed bytes
; ---------------------------------------------------------------------------

gr_stream_commit PROC

    test    rcx, rcx
    jz      gsc_fail

    test    rdx, rdx
    jz      gsc_fail

    cmp     rdx, [rcx].GR_STREAM.RemainingBytes
    ja      gsc_fail

    cmp     rdx, [rcx].GR_STREAM.BufferBytes
    ja      gsc_fail

    cmp     rdx, [rcx].GR_STREAM.MaximumChunk
    ja      gsc_fail

    mov     rax, [rcx].GR_STREAM.CurrentOffset
    add     rax, rdx
    jc      gsc_fail

    cmp     rax, [rcx].GR_STREAM.FileBytes
    ja      gsc_fail

    mov     r8, [rcx].GR_STREAM.CompletedBytes
    add     r8, rdx
    jc      gsc_fail

    cmp     r8, [rcx].GR_STREAM.SourceBytes
    ja      gsc_fail

    mov     [rcx].GR_STREAM.CurrentOffset, rax
    mov     [rcx].GR_STREAM.CompletedBytes, r8
    sub     [rcx].GR_STREAM.RemainingBytes, rdx

    mov     eax, GR_OK
    ret

gsc_fail:

    xor     eax, eax
    ret

gr_stream_commit ENDP

; ---------------------------------------------------------------------------
; gr_select_capability — highest utility/cycle verified native capability
; RCX = array, RDX = count, R8 = required mask, R9 = available working memory
; RAX = selected capability or zero
; ---------------------------------------------------------------------------

gr_select_capability PROC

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
    jz      gcap_done

    cmp     rdi, GR_MAX_ENTRIES
    ja      gcap_done

    mov     rax, rdi
    imul    rax, SIZEOF GR_CAPABILITY
    add     rax, rsi
    jc      gcap_done

gcap_loop:

    test    rdi, rdi
    jz      gcap_done

    mov     rax, [rsi].GR_CAPABILITY.Flags

    test    rax, GR_FLAG_DISABLED
    jnz     gcap_next

    and     rax, GR_FLAG_VERIFIED OR GR_FLAG_NATIVE

    cmp     rax, GR_FLAG_VERIFIED OR GR_FLAG_NATIVE
    jne     gcap_next

    mov     rax, [rsi].GR_CAPABILITY.CapabilityMask
    and     rax, r12

    cmp     rax, r12
    jne     gcap_next

    mov     rax, [rsi].GR_CAPABILITY.WorkingBytes
    cmp     rax, r13
    ja        gcap_next

    cmp     QWORD PTR [rsi].GR_CAPABILITY.ExecuteProc, 0
    je        gcap_next

    cmp     QWORD PTR [rsi].GR_CAPABILITY.VerifyProc, 0
    je        gcap_next

    mov     r10, [rsi].GR_CAPABILITY.Utility
    mov     r11, [rsi].GR_CAPABILITY.EstimatedCycles

    test    r10, r10
    jz        gcap_next

    test    r11, r11
    jnz       gcap_cycles_valid

    mov     r11, 1

gcap_cycles_valid:

    test    rbx, rbx
    jz        gcap_accept

    mov     rax, r10
    mul       r15

    mov     r8, rax
    mov     r9, rdx

    mov     rax, r14
    mul       r11

    cmp     r9, rdx
    ja        gcap_accept
    jb        gcap_next

    cmp     r8, rax
    ja        gcap_accept
    jb        gcap_next

    cmp     r11, r15
    jb        gcap_accept
    ja        gcap_next

    mov     rax, [rsi].GR_CAPABILITY.CapabilityId

    cmp     rax, [rbx].GR_CAPABILITY.CapabilityId
    jae       gcap_next

gcap_accept:

    mov     rbx, rsi
    mov     r14, r10
    mov     r15, r11

gcap_next:

    add     rsi, SIZEOF GR_CAPABILITY

    dec     rdi
    jmp     gcap_loop

gcap_done:

    mov     rax, rbx

    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx

    ret

gr_select_capability ENDP

; ---------------------------------------------------------------------------
; gr_select_eviction — LRU eviction candidate for a tier
; RCX = GR_EXPERT array, RDX = count, R8 = tier
; RAX = expert or zero
; ---------------------------------------------------------------------------

gr_select_eviction PROC

    push    rbx
    push    rsi
    push    rdi

    mov     rsi, rcx
    mov     rdi, rdx

    xor     ebx, ebx

    test    rsi, rsi
    jz      gev_done

    cmp     rdi, GR_MAX_ENTRIES
    ja      gev_done

    mov     rax, rdi
    imul    rax, SIZEOF GR_EXPERT
    add     rax, rsi
    jc      gev_done

gev_loop:

    test    rdi, rdi
    jz      gev_done

    mov     rax, [rsi].GR_EXPERT.Flags

    test    rax, GR_FLAG_RESIDENT
    jz      gev_next

    test    rax, GR_FLAG_PINNED
    jnz     gev_next

    cmp     QWORD PTR [rsi].GR_EXPERT.ResidentBytes, 0
    je        gev_next

    cmp     [rsi].GR_EXPERT.Tier, r8
    jne       gev_next

    test    rbx, rbx
    jz        gev_accept

    mov     rax, [rsi].GR_EXPERT.LastAccess
    cmp     rax, [rbx].GR_EXPERT.LastAccess
    jb        gev_accept
    ja        gev_next

    mov     rax, [rsi].GR_EXPERT.AccessCount
    cmp     rax, [rbx].GR_EXPERT.AccessCount
    jb        gev_accept
    ja        gev_next

    mov     rax, [rsi].GR_EXPERT.ResidentBytes
    cmp     rax, [rbx].GR_EXPERT.ResidentBytes
    jbe       gev_next

gev_accept:

    mov     rbx, rsi

gev_next:

    add     rsi, SIZEOF GR_EXPERT
    dec     rdi
    jmp     gev_loop

gev_done:

    mov     rax, rbx

    pop     rdi
    pop     rsi
    pop     rbx

    ret

gr_select_eviction ENDP

; ---------------------------------------------------------------------------
; gr_ledger_init
; RCX = GR_LEDGER*, RDX = maximum persistent bytes
; ---------------------------------------------------------------------------

gr_ledger_init PROC

    test    rcx, rcx
    jz      gli_fail

    mov     [rcx].GR_LEDGER.MaximumBytes, rdx
    mov     QWORD PTR [rcx].GR_LEDGER.CommittedBytes, 0
    mov     QWORD PTR [rcx].GR_LEDGER.ReservedBytes, 0
    mov     QWORD PTR [rcx].GR_LEDGER.Generation, 0

    mov     eax, GR_OK
    ret

gli_fail:

    xor     eax, eax
    ret

gr_ledger_init ENDP

; ---------------------------------------------------------------------------
; gr_ledger_reserve
; RCX = GR_LEDGER*, RDX = requested bytes
; ---------------------------------------------------------------------------

gr_ledger_reserve PROC

    test    rcx, rcx
    jz      glr_fail

    test    rdx, rdx
    jz      glr_fail

    mov     rax, [rcx].GR_LEDGER.ReservedBytes
    add     rax, rdx
    jc        glr_fail

    mov     r8, rax

    add     rax, [rcx].GR_LEDGER.CommittedBytes
    jc        glr_fail

    cmp     rax, [rcx].GR_LEDGER.MaximumBytes
    ja        glr_fail

    mov     [rcx].GR_LEDGER.ReservedBytes, r8

    mov     eax, GR_OK
    ret

glr_fail:

    xor     eax, eax
    ret

gr_ledger_reserve ENDP

; ---------------------------------------------------------------------------
; gr_ledger_commit — publish after successful RAMF publication
; RCX = GR_LEDGER*, RDX = bytes committed
; ---------------------------------------------------------------------------

gr_ledger_commit PROC

    test    rcx, rcx
    jz      glc_fail

    test    rdx, rdx
    jz      glc_fail

    cmp     rdx, [rcx].GR_LEDGER.ReservedBytes
    ja      glc_fail

    cmp     QWORD PTR [rcx].GR_LEDGER.Generation, -1
    je      glc_fail

    mov     rax, [rcx].GR_LEDGER.CommittedBytes
    add     rax, rdx
    jc        glc_fail

    cmp     rax, [rcx].GR_LEDGER.MaximumBytes
    ja        glc_fail

    mov     [rcx].GR_LEDGER.CommittedBytes, rax
    sub     [rcx].GR_LEDGER.ReservedBytes, rdx
    inc     QWORD PTR [rcx].GR_LEDGER.Generation

    mov     eax, GR_OK
    ret

glc_fail:

    xor     eax, eax
    ret

gr_ledger_commit ENDP

; ---------------------------------------------------------------------------
; gr_ledger_rollback
; RCX = GR_LEDGER*, RDX = bytes to release
; ---------------------------------------------------------------------------

gr_ledger_rollback PROC

    test    rcx, rcx
    jz      glrb_fail

    cmp     rdx, [rcx].GR_LEDGER.ReservedBytes
    ja        glrb_fail

    sub     [rcx].GR_LEDGER.ReservedBytes, rdx

    mov     eax, GR_OK
    ret

glrb_fail:

    xor     eax, eax
    ret

gr_ledger_rollback ENDP

; ---------------------------------------------------------------------------
; gr_record_result — saturating success/failure counters
; RCX = GR_CAPABILITY*, EDX = 1 (success) or 0 (failure)
; ---------------------------------------------------------------------------

gr_record_result PROC

    test    rcx, rcx
    jz      grr_fail

    cmp     edx, 1
    ja        grr_fail

    test    edx, edx
    jz        grr_failure

    lea     r8, [rcx].GR_CAPABILITY.SuccessCount
    jmp       grr_update

grr_failure:

    lea     r8, [rcx].GR_CAPABILITY.FailureCount

grr_update:

    mov     rax, [r8]

grr_retry:

    cmp     rax, -1
    je        grr_done

    lea     rdx, [rax+1]

    lock cmpxchg QWORD PTR [r8], rdx

    jne       grr_retry

grr_done:

    mov     eax, GR_OK
    ret

grr_fail:

    xor     eax, eax
    ret

gr_record_result ENDP

; ---------------------------------------------------------------------------
; gr_execute_verified — dispatch through ExecuteProc then VerifyProc
; RCX = GR_CAPABILITY*, RDX = GR_REQUEST*
; ---------------------------------------------------------------------------

gr_execute_verified PROC FRAME

    push    rbx
    .pushreg rbx

    push    rsi
    .pushreg rsi

    sub     rsp, 28h
    .allocstack 28h

    .endprolog

    mov     rbx, rcx
    mov     rsi, rdx

    test    rbx, rbx
    jz      gex_fail

    test    rsi, rsi
    jz      gex_fail

    mov     QWORD PTR [rsi].GR_REQUEST.OutputBytes, 0

    mov     rax, [rbx].GR_CAPABILITY.Flags

    test    rax, GR_FLAG_DISABLED
    jnz     gex_fail

    and     rax, GR_FLAG_VERIFIED OR GR_FLAG_NATIVE

    cmp     rax, GR_FLAG_VERIFIED OR GR_FLAG_NATIVE
    jne     gex_fail

    mov     rax, [rbx].GR_CAPABILITY.Generation

    cmp     rax, [rsi].GR_REQUEST.Generation
    jne     gex_fail

    mov     rax, [rbx].GR_CAPABILITY.CapabilityMask

    and     rax, [rsi].GR_REQUEST.CapabilityMask

    cmp     rax, [rsi].GR_REQUEST.CapabilityMask
    jne     gex_fail

    cmp     QWORD PTR [rbx].GR_CAPABILITY.ExecuteProc, 0
    je        gex_fail

    cmp     QWORD PTR [rbx].GR_CAPABILITY.VerifyProc, 0
    je        gex_fail

    cmp     QWORD PTR [rsi].GR_REQUEST.InputBytes, 0
    je        gex_input_valid

    cmp     QWORD PTR [rsi].GR_REQUEST.InputAddress, 0
    je        gex_fail

gex_input_valid:

    cmp     QWORD PTR [rsi].GR_REQUEST.OutputCapacity, 0
    je        gex_output_valid

    cmp     QWORD PTR [rsi].GR_REQUEST.OutputAddress, 0
    je        gex_fail

gex_output_valid:

    mov     rcx, [rbx].GR_CAPABILITY.Context
    mov     rdx, rsi

    call    QWORD PTR [rbx].GR_CAPABILITY.ExecuteProc

    cmp     eax, GR_OK
    jne       gex_rejected

    mov     rax, [rsi].GR_REQUEST.OutputBytes

    cmp     rax, [rsi].GR_REQUEST.OutputCapacity
    ja        gex_rejected

    mov     rcx, [rbx].GR_CAPABILITY.Context
    mov     rdx, rsi

    call    QWORD PTR [rbx].GR_CAPABILITY.VerifyProc

    cmp     eax, GR_OK
    jne       gex_rejected

    mov     rax, [rsi].GR_REQUEST.OutputBytes

    cmp     rax, [rsi].GR_REQUEST.OutputCapacity
    ja        gex_rejected

    mov     rcx, rbx
    mov     edx, 1

    call    gr_record_result

    mov     eax, GR_OK
    jmp       gex_done

gex_rejected:

    mov     QWORD PTR [rsi].GR_REQUEST.OutputBytes, 0

    mov     rcx, rbx
    xor     edx, edx

    call    gr_record_result

gex_fail:

    xor     eax, eax

gex_done:

    add     rsp, 28h

    pop     rsi
    pop     rbx

    ret

gr_execute_verified ENDP

END

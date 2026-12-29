; ============================================================================
; nu_stream_bridge.asm — Bounded streaming bridge over GREED stream API
; Windows x64 MASM, zero CRT
; ============================================================================
OPTION CASEMAP:NONE

INCLUDE greed_native.inc

EXTERN gr_stream_init:PROC
EXTERN gr_stream_next:PROC
EXTERN gr_stream_commit:PROC
EXTERN gr_read_exact:PROC

PUBLIC nu_stream_run

NU_STREAM_JOB STRUCT 8

    Stream              QWORD ?
    FileHandle          QWORD ?

    Buffer              QWORD ?
    BufferCapacity      QWORD ?

    Context             QWORD ?
    ConsumeProc         QWORD ?

    CancelAddress       QWORD ?

NU_STREAM_JOB ENDS

; ---------------------------------------------------------------------------
; nu_stream_run — read and consume stream in bounded chunks
; RCX = NU_STREAM_JOB*
;
; ConsumeProc(Context, Buffer, Bytes, SourceOffset) -> 1 on acceptance
;
; Returns 1 = complete, 0 = failure, 5 = cancelled
; ---------------------------------------------------------------------------

.code

nu_stream_run PROC FRAME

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

    test    rbx, rbx
    jz      nsr_fail

    mov     rsi, [rbx].NU_STREAM_JOB.Stream
    mov     rdi, [rbx].NU_STREAM_JOB.Buffer
    mov     r12, [rbx].NU_STREAM_JOB.ConsumeProc

    test    rsi, rsi
    jz      nsr_fail

    test    rdi, rdi
    jz      nsr_fail

    test    r12, r12
    jz      nsr_fail

    mov     rax, [rbx].NU_STREAM_JOB.BufferCapacity

    test    rax, rax
    jz      nsr_fail

    cmp     [rsi].GR_STREAM.BufferBytes, rax
    ja      nsr_fail

    mov     rax, 0FFFFFFFFh

    cmp     [rsi].GR_STREAM.MaximumChunk, rax
    ja        nsr_fail

    mov     rcx, rsi

    call    gr_stream_init

    cmp     eax, 1
    jne       nsr_fail

nsr_loop:

    mov     rax, [rbx].NU_STREAM_JOB.CancelAddress

    test    rax, rax
    jz        nsr_remaining

    cmp       DWORD PTR [rax], 0
    jne       nsr_cancel

nsr_remaining:

    cmp       QWORD PTR [rsi].GR_STREAM.RemainingBytes, 0
    je        nsr_success

    mov       rcx, rsi

    lea       rdx, [rsp+20h]

    call      gr_stream_next

    cmp       eax, 1
    jne       nsr_fail

    mov       rcx, [rbx].NU_STREAM_JOB.FileHandle

    mov       rdx, [rsp+20h]

    mov       r8, rdi

    mov       r9, [rsp+28h]

    call      gr_read_exact

    cmp       eax, 1
    jne       nsr_fail

    mov       rcx, [rbx].NU_STREAM_JOB.Context

    mov       rdx, rdi

    mov       r8, [rsp+28h]

    mov       r9, [rsp+20h]

    call      r12

    cmp       eax, 1
    jne       nsr_fail

    mov       rcx, rsi

    mov       rdx, [rsp+28h]

    call      gr_stream_commit

    cmp       eax, 1
    jne       nsr_fail

    jmp       nsr_loop

nsr_success:

    mov       eax, 1
    jmp       nsr_done

nsr_cancel:

    mov       eax, 5
    jmp       nsr_done

nsr_fail:

    xor       eax, eax

nsr_done:

    add       rsp, 48h

    pop       r12
    pop       rdi
    pop       rsi
    pop       rbx

    ret

nu_stream_run ENDP

END

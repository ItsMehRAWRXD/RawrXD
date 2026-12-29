INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC
__IMPL_rgie_stream_init EQU 1
__IMPL_rgie_stream_emit EQU 1
__IMPL_rgie_stream_flush EQU 1
__IMPL_rgie_stream_write_stdout EQU 1
; ==============================================================================
; RGIE ??? Streaming Output & Callback Transport (`rgie_stream.asm`)
; Pure x64 MASM | Zero Deps | No CRT | Chunked Emit + Callback Hook
; ==============================================================================

OPTION CASEMAP:NONE

PUBLIC rgie_stream_init
PUBLIC rgie_stream_emit
PUBLIC rgie_stream_flush
PUBLIC rgie_stream_write_stdout

.CODE

; ------------------------------------------------------------------------------
; Stream Control Block (24 bytes):
;   [+0]  callback_ptr   (QWORD: function pointer, 0 = direct WriteFile)
;   [+8]  user_data      (QWORD: opaque ptr passed to callback)
;   [+16] total_written  (QWORD: cumulative byte count)
; ------------------------------------------------------------------------------
STREAM_CB               EQU 0
STREAM_UD               EQU 8
STREAM_TOTAL            EQU 16

; ------------------------------------------------------------------------------
; rgie_stream_init(RCX = stream_ctrl*, RDX = callback_ptr, R8 = user_data)
; Initializes stream controller. callback signature:
;   rax callback(rcx=user_data, rdx=buf_ptr, r8=len) -> rax=bytes_written
; ------------------------------------------------------------------------------
rgie_stream_init PROC FRAME
    @@rgie_stream_init_endprolog
    test    rcx, rcx
    jz      @@si_err
    mov     QWORD PTR [rcx + STREAM_CB], rdx
    mov     QWORD PTR [rcx + STREAM_UD], r8
    xor     rax, rax
    mov     QWORD PTR [rcx + STREAM_TOTAL], rax
    mov     eax, 1
    ret
@@si_err:
    xor     eax, eax
    ret
rgie_stream_init ENDP

; ------------------------------------------------------------------------------
; rgie_stream_emit(RCX = stream_ctrl*, RDX = const char* chunk, R8 = chunk_len)
; Emits a chunk via callback or direct WriteFile fallback.
; Returns EAX = bytes written this call (or 0 on error).
; ------------------------------------------------------------------------------
rgie_stream_emit PROC FRAME
    push    rbx
    @@rgie_stream_emit_pushreg rbx
    push    rsi
    @@rgie_stream_emit_pushreg rsi
    push    rdi
    @@rgie_stream_emit_pushreg rdi
    sub     rsp, 48
    @@rgie_stream_emit_allocstack 48
    @@rgie_stream_emit_endprolog

    test    rcx, rcx
    jz      @@se_err
    test    rdx, rdx
    jz      @@se_err
    test    r8, r8
    jz      @@se_err

    mov     rbx, rcx
    mov     rsi, rdx
    mov     rdi, r8
    mov     rax, QWORD PTR [rbx + STREAM_CB]
    test    rax, rax
    jnz     @@via_cb

    ; Fallback: direct WriteFile to STDOUT
    mov     ecx, -11
    call    GetStdHandle
    test    rax, rax
    jz      @@se_fail
    mov     rcx, rax
    mov     rdx, rsi
    mov     r8,  rdi
    lea     r9,  [rsp + 32]
    mov     QWORD PTR [rsp + 32], 0
    call    WriteFile
    jmp     @@se_done

@@via_cb:
    mov     rcx, QWORD PTR [rbx + STREAM_UD]
    mov     rdx, rsi
    mov     r8,  rdi
    call    rax

@@se_done:
    add     QWORD PTR [rbx + STREAM_TOTAL], rax
    add     rsp, 48
    pop     rdi
    pop     rsi
    pop     rbx
    ret

@@se_fail:
@@se_err:
    xor     eax, eax
    add     rsp, 48
    pop     rdi
    pop     rsi
    pop     rbx
    ret
rgie_stream_emit ENDP

; ------------------------------------------------------------------------------
; rgie_stream_flush(RCX = stream_ctrl*) -> EAX = total_bytes_written
; Flushes any buffered state and returns cumulative total.
; ------------------------------------------------------------------------------
rgie_stream_flush PROC FRAME
    @@rgie_stream_flush_endprolog
    test    rcx, rcx
    jz      @@sf_err
    mov     rax, QWORD PTR [rcx + STREAM_TOTAL]
    ret
@@sf_err:
    xor     eax, eax
    ret
rgie_stream_flush ENDP

; ------------------------------------------------------------------------------
; rgie_stream_write_stdout(RCX = const char* buf, RDX = uint64_t len)
; Convenience: one-shot WriteFile to STDOUT. Returns EAX = bytes written.
; ------------------------------------------------------------------------------
rgie_stream_write_stdout PROC FRAME
    sub     rsp, 48
    @@rgie_stream_write_stdout_allocstack 48
    @@rgie_stream_write_stdout_endprolog

    test    rcx, rcx
    jz      @@ss_fail
    test    rdx, rdx
    jz      @@ss_fail

    mov     ecx, -11
    call    GetStdHandle
    test    rax, rax
    jz      @@ss_fail
    mov     rcx, rax
    mov     r8,  rdx
    lea     r9,  [rsp + 32]
    mov     QWORD PTR [rsp + 32], 0
    call    WriteFile
    add     rsp, 48
    ret

@@ss_fail:
    xor     eax, eax
    add     rsp, 48
    ret
rgie_stream_write_stdout ENDP

END

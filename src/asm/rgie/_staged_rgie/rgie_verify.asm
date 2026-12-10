INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC
__IMPL_rgie_verify_delimiters EQU 1
__IMPL_rgie_verify_output EQU 1
; ==============================================================================
; RGIE ??? Independent Contract & Structural Verifier (`rgie_verify.asm`)
; Pure x64 MASM | Zero Deps | No CRT | Delimiter Balance & Byte Audit
; ==============================================================================

OPTION CASEMAP:NONE

PUBLIC rgie_verify_output
PUBLIC rgie_verify_delimiters

.CODE

; ------------------------------------------------------------------------------
; rgie_verify_delimiters(RCX = const char* buf, RDX = uint64_t len) -> EAX = 1/0
; Verifies balanced `()`, `[]`, and `{}` across `buf[0..len-1]`.
; ------------------------------------------------------------------------------
rgie_verify_delimiters PROC FRAME
    @@rgie_verify_delimiters_endprolog
    test    rcx, rcx
    jz      @@vd_fail

    xor     r8d, r8d                    ; paren_depth
    xor     r9d, r9d                    ; bracket_depth
    xor     r10d, r10d                  ; brace_depth
    xor     rax, rax

@@vd_loop:
    cmp     rax, rdx
    jae     @@vd_check_zero
    movzx   r11d, BYTE PTR [rcx + rax]

    cmp     r11b, '('
    je      @@inc_p
    cmp     r11b, ')'
    je      @@dec_p
    cmp     r11b, '['
    je      @@inc_b
    cmp     r11b, ']'
    je      @@dec_b
    cmp     r11b, '{'
    je      @@inc_c
    cmp     r11b, '}'
    je      @@dec_c
    jmp     @@vd_next

@@inc_p:
    inc     r8d
    jmp     @@vd_next
@@dec_p:
    dec     r8d
    js      @@vd_fail
    jmp     @@vd_next
@@inc_b:
    inc     r9d
    jmp     @@vd_next
@@dec_b:
    dec     r9d
    js      @@vd_fail
    jmp     @@vd_next
@@inc_c:
    inc     r10d
    jmp     @@vd_next
@@dec_c:
    dec     r10d
    js      @@vd_fail

@@vd_next:
    inc     rax
    jmp     @@vd_loop

@@vd_check_zero:
    or      r8d, r9d
    or      r8d, r10d
    jnz     @@vd_fail
    mov     eax, 1
    ret

@@vd_fail:
    xor     eax, eax
    ret
rgie_verify_delimiters ENDP

; ------------------------------------------------------------------------------
; rgie_verify_output(RCX = const char* buf, RDX = uint64_t len, R8 = min_len)
; Returns EAX = 1 if valid (len >= min_len, no C0 control chars, balanced pairs).
; ------------------------------------------------------------------------------
rgie_verify_output PROC FRAME
    sub     rsp, 40
    @@rgie_verify_output_allocstack 40
    @@rgie_verify_output_endprolog

    test    rcx, rcx
    jz      @@vo_fail
    cmp     rdx, r8
    jb      @@vo_fail

    xor     rax, rax
@@vo_scan:
    cmp     rax, rdx
    jae     @@vo_delims
    movzx   r9d, BYTE PTR [rcx + rax]
    cmp     r9b, 20h
    jae     @@vo_ok_b
    cmp     r9b, 10
    je      @@vo_ok_b
    cmp     r9b, 13
    je      @@vo_ok_b
    cmp     r9b, 9
    je      @@vo_ok_b
    jmp     @@vo_fail
@@vo_ok_b:
    inc     rax
    jmp     @@vo_scan

@@vo_delims:
    call    rgie_verify_delimiters
    add     rsp, 40
    ret

@@vo_fail:
    xor     eax, eax
    add     rsp, 40
    ret
rgie_verify_output ENDP

END

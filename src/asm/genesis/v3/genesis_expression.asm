; ==============================================================================
; genesis_expression.asm — Numerical expression & argument parser
; Pure x64 MASM | Zero-CRT | No imports | Windows x64 ABI
;
; Parses caller input of the form:
;     min(20,9)      -> op="min", args=[20,9]
;     max(5,3)       -> op="max", args=[5,3]
;     min 20 9       -> op="min", args=[20,9]
;     20,9           -> op="",   args=[20,9]
;
; Output buffer layout (caller-owned, min 104 bytes):
;   +00  BYTE op_name[32]   NUL-terminated operation name (may be empty)
;   +32  WORD op_len        length of op name excluding NUL
;   +34  WORD arg_count     number of parsed u64 arguments
;   +36  QWORD args[8]      up to 8 unsigned 64-bit argument values
; ==============================================================================

OPTION CASEMAP:NONE

PUBLIC ExprParse

MAX_EXPR_ARGS   EQU 8
EXPR_OP_NAME_LEN EQU 32
EXPR_OUT_SIZE   EQU 104

.code

; ------------------------------------------------------------------------------
; ExprParse
; RCX = input NUL-terminated ASCII string
; RDX = output buffer (>= EXPR_OUT_SIZE bytes)
; R8D = output buffer capacity (must be >= EXPR_OUT_SIZE)
; RAX = 1 parsed OK, 0 parse error or insufficient capacity
; ------------------------------------------------------------------------------

ExprParse PROC FRAME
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
    push    rbp
    .pushreg rbp
    sub     rsp, 28h
    .allocstack 28h
    .endprolog

    mov     rbx, rcx                 ; rbx = input cursor
    mov     rsi, rdx                 ; rsi = output buffer base
    mov     r12d, r8d                ; r12d = output capacity
    test    rbx, rbx
    jz      ep_fail
    test    rsi, rsi
    jz      ep_fail
    xor     ebp, ebp                 ; ebp = 1 inside parentheses
    cmp     r12d, EXPR_OUT_SIZE
    jb      ep_fail                  ; insufficient capacity

    ; Zero the output buffer.
    mov     rdi, rsi
    mov     ecx, EXPR_OUT_SIZE / 8
    xor     eax, eax
    cld
    rep     stosq

    ; ------------------------------------------------------------------
    ; Phase 1: skip leading whitespace
    ; ------------------------------------------------------------------
ep_skip_ws:
    movzx   eax, BYTE PTR [rbx]
    cmp     al, ' '
    je      ep_ws_advance
    cmp     al, 9
    je      ep_ws_advance
    cmp     al, 10
    je      ep_ws_advance
    cmp     al, 13
    je      ep_ws_advance
    cmp     al, 0
    je      ep_fail                  ; empty input
    jmp     ep_read_op

ep_ws_advance:
    inc     rbx
    jmp     ep_skip_ws

; ------------------------------------------------------------------
; Phase 2: read operation name (alphabetic + underscore)
; ------------------------------------------------------------------
ep_read_op:
    lea     rdi, [rsi + 0]           ; rdi = op_name destination
    mov     r13d, 0                  ; r13d = op name length

    cmp     BYTE PTR [rbx], '('
    je      ep_paren_args

ep_op_char:
    movzx   eax, BYTE PTR [rbx]
    cmp     al, '_'
    je      ep_op_store
    test    r13d, r13d
    jz      ep_op_alpha
    cmp     al, '0'
    jb      ep_op_done
    cmp     al, '9'
    jbe     ep_op_store
ep_op_alpha:
    cmp     al, 'A'
    jb      ep_op_done
    cmp     al, 'Z'
    jbe     ep_op_store
    cmp     al, 'a'
    jb      ep_op_done
    cmp     al, 'z'
    jbe     ep_op_store
    jmp     ep_op_done

ep_op_store:
    cmp     r13d, EXPR_OP_NAME_LEN - 1
    jae     ep_fail                  ; op name too long
    mov     BYTE PTR [rdi + r13], al
    inc     r13
    inc     rbx
    jmp     ep_op_char

ep_op_done:
    mov     BYTE PTR [rdi + r13], 0  ; NUL-terminate
    mov     WORD PTR [rsi + 32], r13w ; op_len

    cmp     r13, 0
    je      ep_no_op                 ; no operation name read

    ; Skip whitespace after op name.
ep_ws_after_op:
    movzx   eax, BYTE PTR [rbx]
    cmp     al, ' '
    je      ep_ws_advance_after_op
    cmp     al, 9
    je      ep_ws_advance_after_op
    cmp     al, 10
    je      ep_ws_advance_after_op
    cmp     al, 13
    je      ep_ws_advance_after_op
    jmp     ep_check_paren

ep_ws_advance_after_op:
    inc     rbx
    jmp     ep_ws_after_op

ep_no_op:
    ; No operation name. Input may be just numbers (e.g. "20,9").
    jmp     ep_parse_args

ep_check_paren:
    cmp     BYTE PTR [rbx], '('
    je      ep_paren_args
    ; No '(' -> treat remainder as space/comma-separated args.
    jmp     ep_parse_args

; ------------------------------------------------------------------
; Phase 3a: parenthesized argument list "(20,9,...)"
; ------------------------------------------------------------------
ep_paren_args:
    mov     ebp, 1
    inc     rbx                      ; skip '('
    jmp     ep_parse_args            ; fall into shared arg parser

; ------------------------------------------------------------------
; Phase 3b: parse comma/space-separated u64 arguments
; ------------------------------------------------------------------
ep_parse_args:
    mov     rdi, rsi                 ; rdi = output buffer base
    add     rdi, 36                  ; rdi = &args[0]
    xor     r13d, r13d               ; r13d = arg_count
    xor     r12d, r12d               ; r12d = comma was most recently seen

    ; Skip leading separators before the first number.
    jmp     ep_arg_sep

ep_arg_loop:
    cmp     r13d, MAX_EXPR_ARGS
    jae      ep_done                 ; max args reached

ep_arg_sep:
    movzx   eax, BYTE PTR [rbx]
    cmp     al, ' '
    je      ep_arg_ws
    cmp     al, 9
    je      ep_arg_ws
    cmp     al, 10
    je      ep_arg_ws
    cmp     al, 13
    je      ep_arg_ws
    cmp     al, ','
    je      ep_arg_comma
    cmp     al, ')'
    je      ep_arg_close
    cmp     al, 0
    je      ep_arg_end
    cmp     r13d, MAX_EXPR_ARGS
    jae     ep_fail                  ; ninth argument is a hard rejection
    jmp     ep_arg_number

ep_arg_ws:
    inc     rbx
    jmp     ep_arg_sep

ep_arg_comma:
    test    r13d, r13d
    jz      ep_fail                  ; leading comma
    cmp     r12d, 0
    jne     ep_fail                  ; repeated/leading comma
    mov     r12d, 1
    inc     rbx
    jmp     ep_arg_sep

ep_arg_close:
    test    ebp, ebp
    jz      ep_fail                  ; unmatched closing parenthesis
    cmp     r12d, 0
    jne     ep_fail                  ; trailing comma / missing argument
    cmp     r13d, 0
    je      ep_fail
    ep_tail:
    inc     rbx
    movzx   eax, BYTE PTR [rbx]
    cmp     al, ' '
    je      ep_tail
    cmp     al, 9
    je      ep_tail
    cmp     al, 10
    je      ep_tail
    cmp     al, 13
    je      ep_tail
    test    al, al
    jnz     ep_fail                  ; reject trailing syntax after ')'
    jmp     ep_done

ep_arg_end:
    test    ebp, ebp
    jnz     ep_fail                  ; unmatched opening parenthesis
    cmp     r12d, 0
    jne     ep_fail
    cmp     r13d, 0
    je      ep_fail
    jmp     ep_done

ep_arg_number:
    test    ebp, ebp
    jz      ep_arg_start
    test    r13d, r13d
    jz      ep_arg_start
    test    r12d, r12d
    jz      ep_fail                  ; parenthesized arguments need commas
ep_arg_start:
    ; Parse unsigned 64-bit decimal number at [rbx] with overflow rejection.
    xor     rax, rax                 ; rax = accumulated value
    xor     r14d, r14d               ; r14d = digits seen

ep_num_loop:
    movzx   r15, BYTE PTR [rbx]      ; r15 = next char
    cmp     r15b, '0'
    jb      ep_num_done
    cmp     r15b, '9'
    ja      ep_num_done
    sub     r15b, '0'                ; r15b = digit value 0-9
    movzx   r15, r15b                ; zero-extend digit
    mov     rdx, 1844674407370955161 ; UINT64_MAX / 10
    cmp     rax, rdx
    ja      ep_fail
    jne     ep_num_accumulate
    cmp     r15d, 5                  ; UINT64_MAX remainder
    ja      ep_fail
ep_num_accumulate:
    imul    rax, 10                  ; rax = rax * 10 (mod 2^64)
    add     rax, r15                 ; rax = rax + digit
    inc     rbx
    inc     r14d
    jmp     ep_num_loop

ep_num_done:
    cmp     r14d, 0
    je      ep_fail                  ; a separator cannot terminate a number
    xor     r12d, r12d
    mov     QWORD PTR [rdi + r13*8], rax
    inc     r13d
    jmp     ep_arg_sep

; ------------------------------------------------------------------
; Completion
; ------------------------------------------------------------------
ep_done:
    mov     WORD PTR [rsi + 34], r13w ; arg_count
    mov     eax, 1
    jmp     ep_exit

ep_fail:
    xor     eax, eax

ep_exit:
    add     rsp, 28h
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
ExprParse ENDP

END

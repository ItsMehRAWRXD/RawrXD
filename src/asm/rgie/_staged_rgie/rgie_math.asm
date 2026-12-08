EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC
__IMPL_RgieMath_Add64 EQU 1
__IMPL_RgieMath_Sub64 EQU 1
__IMPL_RgieMath_Mul64 EQU 1
__IMPL_RgieMath_Div64 EQU 1
__IMPL_RgieMath_Gcd EQU 1
__IMPL_RgieMath_IsPrime EQU 1
__IMPL_RgieMath_Eval EQU 1
;==============================================================================
; rgie_math.asm ??? Mathematical Execution (RGIE Module 020)
; Exact integer arithmetic, expression parsing/eval, GCD, prime check.
;==============================================================================

INCLUDE rgie.inc

.CODE

;---------------------------------------------------------------------------
; RgieMath_Add64
;   rcx = a, rdx = b
; Returns: rax = a+b, carry in CF (caller checks via setc)
;---------------------------------------------------------------------------
PUBLIC RgieMath_Add64
RgieMath_Add64 PROC
    mov rax, rcx
    add rax, rdx
    ret
RgieMath_Add64 ENDP

;---------------------------------------------------------------------------
; RgieMath_Sub64
;   rcx = a, rdx = b
; Returns: rax = a-b, borrow in CF
;---------------------------------------------------------------------------
PUBLIC RgieMath_Sub64
RgieMath_Sub64 PROC
    mov rax, rcx
    sub rax, rdx
    ret
RgieMath_Sub64 ENDP

;---------------------------------------------------------------------------
; RgieMath_Mul64
;   rcx = a, rdx = b
; Returns: rax = a*b (low 64), rdx = hi 64
;---------------------------------------------------------------------------
PUBLIC RgieMath_Mul64
RgieMath_Mul64 PROC
    mov rax, rcx
    mul rdx
    ret
RgieMath_Mul64 ENDP

;---------------------------------------------------------------------------
; RgieMath_Div64
;   rcx = a, rdx = b
; Returns: rax = quotient, rdx = remainder
;---------------------------------------------------------------------------
PUBLIC RgieMath_Div64
RgieMath_Div64 PROC
    test rdx, rdx
    jz @@RgieMath_Div64_div0
    mov rax, rcx
    xor rdx, rdx
    div rdx
    ret
@@div0:
    xor rax, rax
    xor rdx, rdx
    ret
RgieMath_Div64 ENDP

;---------------------------------------------------------------------------
; RgieMath_Gcd
;   rcx = a, rdx = b
; Returns: rax = gcd(a,b)
;---------------------------------------------------------------------------
PUBLIC RgieMath_Gcd
RgieMath_Gcd PROC
    push rbx
    mov rax, rcx
    mov rbx, rdx
    test rbx, rbx
    jz @@RgieMath_Gcd_done
@@gcd_loop:
    xor rdx, rdx
    div rbx
    mov rax, rbx
    mov rbx, rdx
    test rbx, rbx
    jnz @@RgieMath_Gcd_gcd_loop
@@done:
    pop rbx
    ret
RgieMath_Gcd ENDP

;---------------------------------------------------------------------------
; RgieMath_IsPrime
;   rcx = n (>= 2)
; Returns: rax = 1 if prime, 0 otherwise
;---------------------------------------------------------------------------
PUBLIC RgieMath_IsPrime
RgieMath_IsPrime PROC
    push rbx
    push rsi
    push rdi
    mov rax, rcx
    cmp rax, 2
    jb @@RgieMath_IsPrime_not_prime
    je @@RgieMath_IsPrime_prime
    test al, 1
    jz @@RgieMath_IsPrime_not_prime
    mov rbx, 3
    mov rsi, rax
@@sqrt_loop:
    mul rbx
    cmp rdx, 0
    jne @@RgieMath_IsPrime_sqrt_done
    cmp rax, rsi
    jbe @@RgieMath_IsPrime_sqrt_loop
@@sqrt_done:
    mov rdi, rax
    mov rax, rsi
    xor rdx, rdx
    div rbx
    test rdx, rdx
    jz @@RgieMath_IsPrime_not_prime
    add rbx, 2
    cmp rbx, rdi
    jbe @@RgieMath_IsPrime_sqrt_loop
@@prime:
    mov eax, 1
    jmp @@RgieMath_IsPrime_done
@@not_prime:
    xor eax, eax
@@done:
    pop rdi
    pop rsi
    pop rbx
    ret
RgieMath_IsPrime ENDP

;---------------------------------------------------------------------------
; RgieMath_Eval
;   rcx = expr_ptr (postfix RPN: numbers and +,-,*,/,%)
;   rdx = expr_len
; Returns: rax = result
;---------------------------------------------------------------------------
PUBLIC RgieMath_Eval
RgieMath_Eval PROC
    push rbx
    push rsi
    push rdi
    mov rsi, rcx
    mov rcx, rdx
    xor rdi, rdi
    sub rsp, 2048
@@loop:
    cmp rbx, rcx
    jae @@RgieMath_Eval_done
    movzx eax, byte [rsi + rbx]
    inc rbx
    cmp al, '0'
    jb @@RgieMath_Eval_check_op
    cmp al, '9'
    ja @@RgieMath_Eval_check_op
    sub al, '0'
    mov qword [rsp + rdi * 8], rax
    inc rdi
    jmp @@RgieMath_Eval_next
@@check_op:
    cmp al, '+'
    je @@RgieMath_Eval_do_add
    cmp al, '-'
    je @@RgieMath_Eval_do_sub
    cmp al, '*'
    je @@RgieMath_Eval_do_mul
    cmp al, '/'
    je @@RgieMath_Eval_do_div
    cmp al, '%'
    je @@RgieMath_Eval_do_mod
@@next:
    inc rbx
    jmp @@RgieMath_Eval_loop
@@do_add:
    dec rdi
    mov rax, [rsp + rdi * 8]
    dec rdi
    add rax, [rsp + rdi * 8]
    mov [rsp + rdi * 8], rax
    jmp @@RgieMath_Eval_next
@@do_sub:
    dec rdi
    mov rax, [rsp + rdi * 8]
    dec rdi
    sub rax, [rsp + rdi * 8]
    mov [rsp + rdi * 8], rax
    jmp @@RgieMath_Eval_next
@@do_mul:
    dec rdi
    mov rax, [rsp + rdi * 8]
    dec rdi
    imul rax, [rsp + rdi * 8]
    mov [rsp + rdi * 8], rax
    jmp @@RgieMath_Eval_next
@@do_div:
    dec rdi
    mov rax, [rsp + rdi * 8]
    dec rdi
    xor rdx, rdx
    div qword [rsp + rdi * 8]
    mov [rsp + rdi * 8], rax
    jmp @@RgieMath_Eval_next
@@do_mod:
    dec rdi
    mov rax, [rsp + rdi * 8]
    dec rdi
    xor rdx, rdx
    div qword [rsp + rdi * 8]
    mov [rsp + rdi * 8], rdx
    jmp @@RgieMath_Eval_next
@@done:
    mov rax, [rsp]
    add rsp, 2048
    pop rdi
    pop rsi
    pop rbx
    ret
RgieMath_Eval ENDP
END

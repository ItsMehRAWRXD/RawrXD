EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC
__IMPL_RgieLogic_EvalExpression EQU 1
__IMPL_RgieLogic_ModusPonens EQU 1
;==============================================================================
; rgie_logic.asm ??? Formal Logical Reasoning (RGIE Module 015)
; Propositional evaluation, modus ponens, simple theorem proving.
;==============================================================================

INCLUDE rgie.inc

.CODE

;---------------------------------------------------------------------------
; RgieLogic_EvalExpression
;   rcx = expr_ptr (postfix RPN: 0/1 values, operators: +,*,!,> for AND,OR,NOT,IMPLIES)
;   rdx = expr_len (bytes)
;   r8  = var_array (qwords, indexed by 0-255)
;   r9  = var_count
; Returns: rax = 0/1 result
;---------------------------------------------------------------------------
PUBLIC RgieLogic_EvalExpression
RgieLogic_EvalExpression PROC
    push rbx
    push rsi
    push rdi
    mov rsi, rcx              ; expr
    mov rcx, rdx              ; len
    xor rdi, rdi              ; stack pointer
    ; Use local stack array for eval: 256 qwords at rsp
    sub rsp, 2048             ; 256 * 8
@@loop:
    cmp rbx, rcx
    jae @@RgieLogic_EvalExpression_done
    movzx eax, byte [rsi + rbx]
    inc rbx
    cmp al, '0'
    je @@RgieLogic_EvalExpression_push0
    cmp al, '1'
    je @@RgieLogic_EvalExpression_push1
    cmp al, '+'
    je @@RgieLogic_EvalExpression_do_or
    cmp al, '*'
    je @@RgieLogic_EvalExpression_do_and
    cmp al, '!'
    je @@RgieLogic_EvalExpression_do_not
    cmp al, '>'
    je @@RgieLogic_EvalExpression_do_imp
    jmp @@RgieLogic_EvalExpression_next
@@push0:
    mov qword [rsp + rdi * 8], 0
    inc rdi
    jmp @@RgieLogic_EvalExpression_next
@@push1:
    mov qword [rsp + rdi * 8], 1
    inc rdi
    jmp @@RgieLogic_EvalExpression_next
@@do_or:
    dec rdi
    mov rax, [rsp + rdi * 8]
    dec rdi
    mov rdx, [rsp + rdi * 8]
    or rax, rdx
    mov [rsp + rdi * 8], rax
    jmp @@RgieLogic_EvalExpression_next
@@do_and:
    dec rdi
    mov rax, [rsp + rdi * 8]
    dec rdi
    mov rdx, [rsp + rdi * 8]
    and rax, rdx
    mov [rsp + rdi * 8], rax
    jmp @@RgieLogic_EvalExpression_next
@@do_not:
    dec rdi
    mov rax, [rsp + rdi * 8]
    xor rax, 1
    mov [rsp + rdi * 8], rax
    jmp @@RgieLogic_EvalExpression_next
@@do_imp:
    dec rdi
    mov rax, [rsp + rdi * 8]  ; consequent
    dec rdi
    mov rdx, [rsp + rdi * 8]  ; antecedent
    ; a -> b = !a | b
    xor rdx, 1
    or rax, rdx
    mov [rsp + rdi * 8], rax
    jmp @@RgieLogic_EvalExpression_next
@@next:
    inc rbx
    jmp @@RgieLogic_EvalExpression_loop
@@done:
    mov rax, [rsp]
    add rsp, 2048
    pop rdi
    pop rsi
    pop rbx
    ret
RgieLogic_EvalExpression ENDP

;---------------------------------------------------------------------------
; RgieLogic_ModusPonens
;   rcx = antecedent_id, rdx = consequent_id
;   r8  = rule_base (array of {ant, cons} pairs, terminated by 0,0)
; Returns: rax = 1 if rule exists and antecedent matches, else 0
;---------------------------------------------------------------------------
PUBLIC RgieLogic_ModusPonens
RgieLogic_ModusPonens PROC
    push rbx
    push rsi
    mov rbx, r8               ; rule base
    xor rsi, rsi              ; index
@@loop:
    mov rax, [rbx + rsi * 16]     ; antecedent
    test rax, rax
    jz @@RgieLogic_ModusPonens_not_found
    cmp rax, rcx
    jne @@RgieLogic_ModusPonens_next
    mov rax, [rbx + rsi * 16 + 8] ; consequent
    cmp rax, rdx
    je @@RgieLogic_ModusPonens_found
@@next:
    inc rsi
    jmp @@RgieLogic_ModusPonens_loop
@@found:
    mov rax, 1
    jmp @@RgieLogic_ModusPonens_done
@@not_found:
    xor rax, rax
@@done:
    pop rsi
    pop rbx
    ret
RgieLogic_ModusPonens ENDP
END

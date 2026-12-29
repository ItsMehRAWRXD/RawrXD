INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC



__IMPL_RgieInference_ForwardChain EQU 1;============================================================================== ; rgie_inference.asm ??? Learned and Symbolic Inference (RGIE Module 016) ; Forward chaining on rules. ;==============================================================================  INCLUDE rgie.inc  .code  ;--------------------------------------------------------------------------- ; RgieInference_ForwardChain ;   rcx = ctx ;   rdx = rule_base_ptr ;   r8  = rule_count ;   r9  = fact_array (qwords, 0=unknown, 1=true, 2=false) ; Runs forward chaining until fixpoint. Returns RGIE_OK. ;--------------------------------------------------------------------------- PUBLIC RgieInference_ForwardChain RgieInference_ForwardChain PROC     push rbx     push rsi     push rdi     mov rbx, rcx     mov rsi, rdx     mov rcx, r8     test rcx, rcx     jz .done     xor rdi, rdi              ; changed flag .loop:     xor rdi, rdi     xor rax, rax              ; rule index .rule_loop:     cmp rax, rcx     jae .check_changed     mov rdx, [rsi + rax * 16]     ; antecedent     mov r8, [rsi + rax * 16 + 8]  ; consequent     test rdx, rdx     jz .next_rule     ; check if antecedent is true in facts     mov r9, rdx     cmp byte [r9 + r9], 1         ; fact[r9] == 1?     jne .next_rule     ; antecedent true, set consequent to true     mov byte [r9 + r8], 1     mov rdi, 1 .next_rule:     inc rax     jmp .rule_loop .check_changed:     test rdi, rdi     jz .done     jmp .loop .done:     mov eax, RGIE_OK     pop rdi     pop rsi     pop rbx     ret RgieInference_ForwardChain ENDP
END

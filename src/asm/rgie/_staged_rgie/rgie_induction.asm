INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC



__IMPL_RgieInduction_Generalize EQU 1;============================================================================== ; rgie_induction.asm ??? Inductive Reasoning (RGIE Module 018) ; Generalize from examples (simple sequence/pattern induction). ;==============================================================================  INCLUDE rgie.inc  .code  ;--------------------------------------------------------------------------- ; RgieInduction_Generalize ;   rcx = examples_ptr (array of qword sequences, each terminated by -1) ;   rdx = example_count ;   r8  = max_pattern_len ;   r9  = out_pattern_ptr ; Returns: rax = pattern length, or 0 if no pattern found ;--------------------------------------------------------------------------- PUBLIC RgieInduction_Generalize RgieInduction_Generalize PROC     push rbx     push rsi     push rdi     mov rbx, rcx              ; examples     mov rcx, rdx              ; count     mov rdi, r9               ; output     test rcx, rcx     jz .fail     ; Find common prefix across all examples     xor rsi, rsi              ; position .prefix_loop:     cmp rsi, r8     jae .done     mov rax, [rbx + rsi * 8]  ; first example's element     xor r10, r10              ; check all .check_all:     cmp r10, rcx     jae .match     cmp rax, [rbx + r10 * 8 + rsi * 8]     jne .fail     inc r10     jmp .check_all .match:     mov [rdi + rsi * 8], rax     inc rsi     jmp .prefix_loop .fail:     xor eax, eax     jmp .done .done:     mov rax, rsi     pop rdi     pop rsi     pop rbx     ret RgieInduction_Generalize ENDP
END

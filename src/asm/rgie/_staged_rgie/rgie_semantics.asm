INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC



__IMPL_RgieSemantics_BuildFrame EQU 1;============================================================================== ; rgie_semantics.asm ??? Semantic Representation (RGIE Module 006) ; Builds a simple semantic frame from tokens: predicate + arguments list. ;==============================================================================  INCLUDE rgie.inc  .code  ;--------------------------------------------------------------------------- ; RgieSemantics_BuildFrame ;   rcx = ctx ;   rdx = tokens_ptr ;   r8  = token_count ; Returns: rax = RGIE_OK. Stores predicate token index at CTX_aux_ptr+0 ; and argument count at CTX_aux_ptr+8. ;--------------------------------------------------------------------------- PUBLIC RgieSemantics_BuildFrame RgieSemantics_BuildFrame PROC     push rbx     push rsi     mov rsi, rdx              ; tokens     mov rdx, r8               ; count     test rdx, rdx     jz .empty     xor rbx, rbx              ; i     xor r10, r10              ; predicate index = -1 sentinel     mov r10, -1     xor r11, r11              ; arg count .find_pred:     cmp rbx, rdx     jge .store     mov rax, [rsi + rbx * TOK_RECORD_SIZE + TOK_type]     cmp rax, TOK_TYPE_WORD     je .pred_found     inc rbx     jmp .find_pred .pred_found:     mov r10, rbx              ; predicate index     inc rbx                   ; start args after predicate .count_args:     cmp rbx, rdx     jge .store     mov rax, [rsi + rbx * TOK_RECORD_SIZE + TOK_type]     cmp rax, TOK_TYPE_SPACE     je .next_i2     cmp rax, TOK_TYPE_PUNCT     je .next_i2     inc r11                   ; argument .next_i2:     inc rbx     jmp .count_args .store:     mov [rcx + CTX_aux_ptr], r10     mov [rcx + CTX_aux_ptr + 8], r11     mov qword [rcx + CTX_aux_used], 16     mov eax, RGIE_OK     pop rsi     pop rbx     ret .empty:     mov qword [rcx + CTX_aux_ptr], -1     mov qword [rcx + CTX_aux_ptr + 8], 0     mov qword [rcx + CTX_aux_used], 16     mov eax, RGIE_OK     pop rsi     pop rbx     ret RgieSemantics_BuildFrame ENDP
END

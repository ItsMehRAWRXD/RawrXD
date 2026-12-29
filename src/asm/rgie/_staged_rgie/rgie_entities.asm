INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC



__IMPL_RgieEntities_Extract EQU 1;============================================================================== ; rgie_entities.asm ??? Entity Extraction (RGIE Module 008) ; Extracts candidate entity spans: runs of word tokens, capitalized starts. ;==============================================================================  INCLUDE rgie.inc  .code  ;--------------------------------------------------------------------------- ; RgieEntities_Extract ;   rcx = ctx ;   rdx = tokens_ptr ;   r8  = token_count ; Returns: rax = RGIE_OK. Stores entity count at CTX_aux_ptr+24. ;--------------------------------------------------------------------------- PUBLIC RgieEntities_Extract RgieEntities_Extract PROC     push rbx     push rsi     mov rsi, rdx     mov rdx, r8     test rdx, rdx     jz .none     xor rbx, rbx              ; i     xor r10, r10              ; entity count .scan:     cmp rbx, rdx     jge .store     mov rax, [rsi + rbx * TOK_RECORD_SIZE + TOK_type]     cmp rax, TOK_TYPE_WORD     je .word_tok     inc rbx     jmp .scan .word_tok:     ; count consecutive word tokens as one entity     inc r10 .skip_words:     inc rbx     cmp rbx, rdx     jge .store     mov rax, [rsi + rbx * TOK_RECORD_SIZE + TOK_type]     cmp rax, TOK_TYPE_WORD     je .skip_words     jmp .scan .none: .store:     mov [rcx + CTX_aux_ptr + 24], r10     mov qword [rcx + CTX_aux_used], 32     mov eax, RGIE_OK     pop rsi     pop rbx     ret RgieEntities_Extract ENDP
END

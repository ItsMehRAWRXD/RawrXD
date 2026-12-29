INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC



__IMPL_RgieSearch_BestFirst EQU 1;============================================================================== ; rgie_search.asm ??? Candidate Search (RGIE Module 023) ; Beam/best-first search over candidate space with scoring. ;==============================================================================  INCLUDE rgie.inc  .code  ;--------------------------------------------------------------------------- ; RgieSearch_BestFirst ;   rcx = ctx ;   rdx = candidate_count ;   r8  = beam_width ; Returns: rax = best candidate index ;--------------------------------------------------------------------------- PUBLIC RgieSearch_BestFirst RgieSearch_BestFirst PROC     push rbx     push rsi     push rdi     mov rbx, rcx     mov rcx, rdx              ; count     mov rdi, r8               ; beam width     test rcx, rcx     jz .none     xor rax, rax              ; best index     mov rsi, [rbx + CTX_candidates_ptr]     xor rbx, rbx              ; best score .best_loop:     cmp rax, rcx     jge .done     mov rdx, [rsi + rax * CAN_RECORD_SIZE + CAN_score]     cmp rdx, rbx     jbe .next     mov rbx, rdx     mov rdi, rax .next:     inc rax     jmp .best_loop .done:     mov rax, rdi     pop rdi     pop rsi     pop rbx     ret .none:     xor eax, eax     pop rdi     pop rsi     pop rbx     ret RgieSearch_BestFirst ENDP
END

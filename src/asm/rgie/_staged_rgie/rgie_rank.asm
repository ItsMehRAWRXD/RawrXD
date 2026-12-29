INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC



__IMPL_RgieRank_ScoreCandidates EQU 1;============================================================================== ; rgie_rank.asm ??? Candidate Evaluation (RGIE Module 026) ; Scores candidates (relevance, confidence, length, evidence). ;==============================================================================  INCLUDE rgie.inc  .code  ;--------------------------------------------------------------------------- ; RgieRank_ScoreCandidates ;   rcx = ctx ;   rdx = candidate_ptr ;   r8  = candidate_count ; Returns: rax = index of best candidate ;--------------------------------------------------------------------------- PUBLIC RgieRank_ScoreCandidates RgieRank_ScoreCandidates PROC     push rbx     push rsi     push rdi     mov rbx, rcx     mov rsi, rdx     mov rcx, r8     test rcx, rcx     jz .none     xor rax, rax              ; best index     xor rbx, rbx              ; best score     xor rdi, rdi              ; index .best_loop:     cmp rdi, rcx     jge .done     mov rax, [rsi + rdi * CAN_RECORD_SIZE + CAN_score]     cmp rax, rbx     jbe .next     mov rbx, rax     mov rax, rdi .next:     inc rdi     jmp .best_loop .done:     pop rdi     pop rsi     pop rbx     ret .none:     xor eax, eax     pop rdi     pop rsi     pop rbx     ret RgieRank_ScoreCandidates ENDP
END

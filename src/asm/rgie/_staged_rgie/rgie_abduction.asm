INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC



__IMPL_RgieAbduction_Hypothesize EQU 1;============================================================================== ; rgie_abduction.asm ??? Hypothesis Construction (RGIE Module 019) ; Abduce possible causes for an observation from rules. ;==============================================================================  INCLUDE rgie.inc  .code  ;--------------------------------------------------------------------------- ; RgieAbduction_Hypothesize ;   rcx = ctx ;   rdx = observation_ptr ;   r8  = obs_len ;   r9  = rule_base_ptr ;   [rsp+40] = rule_count ;   [rsp+48] = out_hypotheses_ptr ; Returns: rax = hypothesis count ;--------------------------------------------------------------------------- PUBLIC RgieAbduction_Hypothesize RgieAbduction_Hypothesize PROC     push rbx     push rsi     push rdi     push r12     push r13     sub rsp, 48     .endprolog      mov rbx, rcx     mov rsi, rdx              ; observation     mov r12, r8               ; obs len     mov r13, r9               ; rule base     mov rdi, [rsp + 48]       ; rule count     mov rax, [rsp + 56]       ; out array      xor rbx, rbx              ; hypothesis count     xor rdi, rdi              ; rule index .hypo_loop:     cmp rdi, [rsp + 48]       ; rule_count     jae .done     mov rcx, [r13 + rdi * 16 + 8] ; consequent     ; check if observation matches consequent     call .str_match     test eax, eax     jz .next_hypo     ; observation matches consequent -> antecedent is a hypothesis     mov rdx, [r13 + rdi * 16] ; antecedent     mov [rax + rbx * 8], rdx     inc rbx .next_hypo:     inc rdi     jmp .hypo_loop .done:     mov rax, rbx     jmp .exit .str_match:     ; rsi = obs, rcx = consequent     push rdi     push rsi     xor rdi, rdi .match_loop:     movzx r8d, byte [rsi + rdi]     movzx r9d, byte [rcx + rdi]     cmp r8b, r9b     jne .match_no     test r8b, r8b     jz .match_yes     inc rdi     jmp .match_loop .match_yes:     mov eax, 1     jmp .match_done .match_no:     xor eax, eax .match_done:     pop rsi     pop rdi     ret  .exit:     add rsp, 48     pop r13     pop r12     pop rdi     pop rsi     pop rbx     ret RgieAbduction_Hypothesize ENDP
END

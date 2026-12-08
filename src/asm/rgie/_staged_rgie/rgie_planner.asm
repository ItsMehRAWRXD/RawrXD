INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC



__IMPL_RgiePlan_Decompose EQU 1;============================================================================== ; rgie_planner.asm ??? Problem Decomposition (RGIE Module 022) ; Breaks request into ordered subtasks (dependency list). ;==============================================================================  INCLUDE rgie.inc  .code  ;--------------------------------------------------------------------------- ; RgiePlan_Decompose ;   rcx = ctx ;   rdx = intent_id ;   r8  = entity_count ;   r9  = relation_count ; Returns: rax = subtask count, writes plan to ctx aux memory ;--------------------------------------------------------------------------- PUBLIC RgiePlan_Decompose RgiePlan_Decompose PROC     push rbx     push rsi     mov rbx, rcx     mov rax, rdx              ; intent     mov rcx, r8               ; entities     mov rdx, r9               ; relations     test rax, rax     jz .generic     ; intent-based decomposition     cmp rax, INTENT_QUESTION     je .decompose_q     cmp rax, INTENT_COMMAND     je .decompose_c .decompose_q:     ; question: retrieve -> verify -> answer     mov qword [rbx + CTX_aux_ptr + 64], 3     mov qword [rbx + CTX_aux_ptr + 72], 1  ; retrieve     mov qword [rbx + CTX_aux_ptr + 80], 2  ; verify     mov qword [rbx + CTX_aux_ptr + 88], 3  ; answer     mov rax, 3     jmp .done .decompose_c:     ; command: execute -> verify     mov qword [rbx + CTX_aux_ptr + 64], 2     mov qword [rbx + CTX_aux_ptr + 72], 4  ; execute     mov qword [rbx + CTX_aux_ptr + 80], 2  ; verify     mov rax, 2     jmp .done .generic:     ; generic: analyze -> execute -> verify     mov qword [rbx + CTX_aux_ptr + 64], 3     mov qword [rbx + CTX_aux_ptr + 72], 5  ; analyze     mov qword [rbx + CTX_aux_ptr + 80], 6  ; execute     mov qword [rbx + CTX_aux_ptr + 88], 2  ; verify     mov rax, 3 .done:     mov qword [rbx + CTX_aux_used], 96     pop rsi     pop rbx     ret RgiePlan_Decompose ENDP
END

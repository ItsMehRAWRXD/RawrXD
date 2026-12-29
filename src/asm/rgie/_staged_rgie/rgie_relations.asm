INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC



__IMPL_RgieRelations_Build EQU 1;============================================================================== ; rgie_relations.asm ??? Relationship Construction (RGIE Module 009) ; Builds simple co-occurrence edges between entity spans. ;==============================================================================  INCLUDE rgie.inc  .code  ;--------------------------------------------------------------------------- ; RgieRelations_Build ;   rcx = ctx ;   rdx = entity_count ; Returns: rax = RGIE_OK. Stores edge count estimate at CTX_aux_ptr+32. ;--------------------------------------------------------------------------- PUBLIC RgieRelations_Build RgieRelations_Build PROC     push rbx     mov rcx, rdx               ; entity count     test rdx, rdx     jz .none     ; edges = n*(n-1)/2 (complete co-occurrence graph estimate)     mov rax, rdx     dec rax     imul rax, rdx     shr rax, 1     mov [rcx + CTX_aux_ptr + 32], rax     mov qword [rcx + CTX_aux_used], 40     mov eax, RGIE_OK     pop rbx     ret .none:     mov qword [rcx + CTX_aux_ptr + 32], 0     mov qword [rcx + CTX_aux_used], 40     mov eax, RGIE_OK     pop rbx     ret RgieRelations_Build ENDP
END

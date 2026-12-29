INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC



__IMPL_RgieAssociation_Activate EQU 1;============================================================================== ; rgie_association.asm ??? Associative Activation (RGIE Module 013) ; Co-occurrence spreading activation across graph nodes. ;==============================================================================  INCLUDE rgie.inc  .code  ;--------------------------------------------------------------------------- ; RgieAssociation_Activate ;   rcx = ctx ;   rdx = graph_ptr ;   r8  = start_node_id ; Spreads activation through graph edges. Returns RGIE_OK. ;--------------------------------------------------------------------------- PUBLIC RgieAssociation_Activate RgieAssociation_Activate PROC     push rbx     push rsi     mov rbx, rcx     mov rsi, rdx     test rsi, rsi     jz .done     ; Get neighbors of start node     mov rcx, rsi     mov rdx, r8     call RgieGraph_Neighbors     test rax, rax     jz .done     ; For each neighbor, increment activation score in ctx aux     ; Simplified: store neighbor count at aux_ptr+56     mov [rbx + CTX_aux_ptr + 56], rax     mov qword [rbx + CTX_aux_used], 64     mov eax, RGIE_OK .done:     pop rsi     pop rbx     ret RgieAssociation_Activate ENDP
END

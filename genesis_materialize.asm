; B28 native proposition materialization over the existing RAMF context.
INCLUDE genesis_g19.inc

MAT_OK EQU 0
MAT_ERR_ARGS EQU 1
MAT_ERR_CAPACITY EQU 2
MAT_ERR_ID EQU 3

.CONST
rel_none DB ' relates to '
rel_transition DB ' transitions to '
rel_is_a DB ' is a '
rel_has_part DB ' has part '
rel_causes DB ' causes '
rel_requires DB ' requires '
rel_defines DB ' defines '
rel_calls DB ' calls '
rel_references DB ' references '
rel_contradicts DB ' contradicts '
.CODE

; RCX=context, RDX=hypothesis, R8=destination, R9D=capacity.
; Returns EAX=MAT_* and writes bytes including no terminator on failure.
PUBLIC GenesisMaterializeHypothesis
GenesisMaterializeHypothesis PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    push r12
    .PUSHREG r12
    push r13
    .PUSHREG r13
    push r14
    .PUSHREG r14
    push r15
    .PUSHREG r15
    .ENDPROLOG
    test rcx,rcx
    jz mat_args
    test rdx,rdx
    jz mat_args
    test r8,r8
    jz mat_args
    mov rbx,rcx
    mov rdi,r8
    mov r15,r8
    mov r12d,r9d
    mov eax,DWORD PTR [rdx].GENESIS_HYPOTHESIS.subject_id
    mov r13d,DWORD PTR [rdx].GENESIS_HYPOTHESIS.object_id
    cmp eax,DWORD PTR [rbx].GENESIS_CTX.concept_count
    jae mat_id
    cmp r13d,DWORD PTR [rbx].GENESIS_CTX.concept_count
    jae mat_id
    mov rsi,[rbx].GENESIS_CTX.pConcepts
    imul rax,SIZEOF CONCEPT_REC
    movzx r11d,WORD PTR [rsi+rax+0Ch]
    mov eax,DWORD PTR [rsi+rax+8]
    mov r13d,DWORD PTR [rdx].GENESIS_HYPOTHESIS.object_id
    imul r13,SIZEOF CONCEPT_REC
    movzx r10d,WORD PTR [rsi+r13+0Ch]
    add r11d,r10d
    add r11d,12
    cmp r11d,r12d
    ja mat_capacity
    mov r13d,DWORD PTR [rdx].GENESIS_HYPOTHESIS.subject_id
    imul r13,SIZEOF CONCEPT_REC
    mov rsi,[rbx].GENESIS_CTX.pLexicon
    mov r14,[rbx].GENESIS_CTX.pConcepts
    ; subject text
    mov r10d,DWORD PTR [r14+r13+8]
    add r10,rsi
    movzx ecx,WORD PTR [r14+r13+0Ch]
    mov rsi,r10
    rep movsb
    mov eax,DWORD PTR [rdx].GENESIS_HYPOTHESIS.predicate_id
    cmp eax,REL_CONTRADICTS
    ja mat_id
    lea r11,rel_none
    mov ecx,12
    cmp eax,REL_CAUSES
    jne @F
    lea r11,rel_causes
    mov ecx,8
@@:
    cmp eax,REL_IS_A
    jne @F
    lea r11,rel_is_a
    mov ecx,6
@@: mov r10,r11
    mov rsi,r10
    rep movsb
    mov r13d,DWORD PTR [rdx].GENESIS_HYPOTHESIS.object_id
    imul r13,SIZEOF CONCEPT_REC
    mov rsi,[rbx].GENESIS_CTX.pLexicon
    mov r10d,DWORD PTR [r14+r13+8]
    add r10,rsi
    movzx ecx,WORD PTR [r14+r13+0Ch]
    mov rsi,r10
    rep movsb
    mov BYTE PTR [rdi],0
    mov rdx,rdi
    sub rdx,r15
    xor eax,eax
    jmp mat_done
mat_args: xor edx,edx
    mov eax,MAT_ERR_ARGS
    jmp mat_done
mat_capacity: xor edx,edx
    mov eax,MAT_ERR_CAPACITY
    jmp mat_done
mat_id: xor edx,edx
    mov eax,MAT_ERR_ID
mat_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
GenesisMaterializeHypothesis ENDP
END

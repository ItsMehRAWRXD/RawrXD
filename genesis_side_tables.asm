; B30 bounded operational storage for the epistemic side tables.
INCLUDE genesis_g19.inc

STORE_OK EQU 0
STORE_ERR_ARGS EQU 1
STORE_ERR_FULL EQU 2
STORE_MAGIC EQU 31525347h ; 'GSR1'
STORE_VERSION EQU 1

.CODE

; RCX=store, RDX=hypothesis buffer, R8=check buffer,
; R9=evidence buffer, [rsp+28h]=strategy buffer,
; [rsp+30h]=hypothesis capacity, [rsp+38h]=check capacity,
; [rsp+40h]=evidence capacity, [rsp+48h]=strategy capacity.
PUBLIC GenesisReasoningStoreInit
GenesisReasoningStoreInit PROC FRAME
    push rbx
    .PUSHREG rbx
    .ENDPROLOG
    test rcx,rcx
    jz store_init_bad
    test rdx,rdx
    jz store_init_bad
    test r8,r8
    jz store_init_bad
    test r9,r9
    jz store_init_bad
    mov rbx,rcx
    mov QWORD PTR [rbx].GENESIS_REASONING_STORE.pHypotheses,rdx
    mov QWORD PTR [rbx].GENESIS_REASONING_STORE.pChecks,r8
    mov QWORD PTR [rbx].GENESIS_REASONING_STORE.pEvidence,r9
    mov rax,QWORD PTR [rsp+30h]
    mov QWORD PTR [rbx].GENESIS_REASONING_STORE.pStrategies,rax
    mov eax,DWORD PTR [rsp+38h]
    mov DWORD PTR [rbx].GENESIS_REASONING_STORE.cap_hypotheses,eax
    mov eax,DWORD PTR [rsp+40h]
    mov DWORD PTR [rbx].GENESIS_REASONING_STORE.cap_checks,eax
    mov eax,DWORD PTR [rsp+48h]
    mov DWORD PTR [rbx].GENESIS_REASONING_STORE.cap_evidence,eax
    mov eax,DWORD PTR [rsp+50h]
    mov DWORD PTR [rbx].GENESIS_REASONING_STORE.cap_strategies,eax
    xor eax,eax
    mov DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses,eax
    mov DWORD PTR [rbx].GENESIS_REASONING_STORE.count_checks,eax
    mov DWORD PTR [rbx].GENESIS_REASONING_STORE.count_evidence,eax
    mov DWORD PTR [rbx].GENESIS_REASONING_STORE.count_strategies,eax
    xor eax,eax
    pop rbx
    ret
store_init_bad:
    mov eax,STORE_ERR_ARGS
    pop rbx
    ret
GenesisReasoningStoreInit ENDP

; RCX=store, RDX=record, R8D=kind (0=hypothesis,1=check,2=evidence,3=strategy).
PUBLIC GenesisReasoningStoreAppend
GenesisReasoningStoreAppend PROC FRAME
    cmp r8d,0
    je append_fixed_hypothesis
    cmp r8d,1
    je append_check
    cmp r8d,2
    je append_evidence
    cmp r8d,3
    je append_strategy
    mov eax,STORE_ERR_ARGS
    ret
append_check:
    ; fall through to fixed-width copy helper with the check table.
    jmp append_fixed_check
append_fixed_hypothesis:
    jmp append_fixed
append_evidence:
    jmp append_fixed_evidence
append_strategy:
    jmp append_fixed_strategy
append_fixed_check:
    jmp append_fixed
append_fixed_evidence:
    jmp append_fixed
append_fixed_strategy:
    jmp append_fixed
append_fixed:
    ; Dispatch is intentionally kept explicit; the helper below selects
    ; table fields from R8D after preserving the public ABI arguments.
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    .ENDPROLOG
    test rcx,rcx
    jz append2_bad
    test rdx,rdx
    jz append2_bad
    mov rbx,rcx
    mov rsi,rdx
    cmp r8d,1
    je append2_check
    cmp r8d,2
    je append2_evidence
    cmp r8d,0
    je append2_hypothesis
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_strategies
    cmp eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.cap_strategies
    jae append2_full
    mov rdi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pStrategies
    imul rax,SIZEOF GENESIS_STRATEGY_REC
    add rdi,rax
    jmp append2_copy
append2_check:
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_checks
    cmp eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.cap_checks
    jae append2_full
    mov rdi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pChecks
    imul rax,SIZEOF GENESIS_CHECK_REC
    add rdi,rax
    jmp append2_copy
append2_evidence:
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_evidence
    cmp eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.cap_evidence
    jae append2_full
    mov rdi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pEvidence
    imul rax,SIZEOF GENESIS_EVIDENCE_REC
    add rdi,rax
    jmp append2_copy
append2_hypothesis:
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses
    cmp eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.cap_hypotheses
    jae append2_full
    mov rdi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pHypotheses
    imul rax,SIZEOF GENESIS_HYPOTHESIS
    add rdi,rax
append2_copy:
    mov ecx,8
    rep movsq
    cmp r8d,1
    je append2_inc_check
    cmp r8d,2
    je append2_inc_evidence
    cmp r8d,0
    je append2_inc_hypothesis
    inc DWORD PTR [rbx].GENESIS_REASONING_STORE.count_strategies
    jmp append2_ok
append2_inc_check:
    inc DWORD PTR [rbx].GENESIS_REASONING_STORE.count_checks
    jmp append2_ok
append2_inc_evidence:
    inc DWORD PTR [rbx].GENESIS_REASONING_STORE.count_evidence
    jmp append2_ok
append2_inc_hypothesis:
    inc DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses
append2_ok: xor eax,eax
    jmp append2_done
append2_bad: mov eax,STORE_ERR_ARGS
    jmp append2_done
append2_full: mov eax,STORE_ERR_FULL
append2_done:
    pop rdi
    pop rsi
    pop rbx
    ret
GenesisReasoningStoreAppend ENDP

; RCX=store, RDX=destination record, R8D=kind, R9D=index.
; Copies one complete 64-byte record without exposing internal table pointers.
PUBLIC GenesisReasoningStoreGet
GenesisReasoningStoreGet PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    .ENDPROLOG
    test rcx,rcx
    jz get_bad
    test rdx,rdx
    jz get_bad
    mov rbx,rcx
    mov rdi,rdx
    cmp r8d,0
    je get_hyp
    cmp r8d,1
    je get_check
    cmp r8d,2
    je get_evidence
    cmp r8d,3
    je get_strategy
    jmp get_bad
get_hyp:
    cmp r9d,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses
    jae get_range
    mov rsi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pHypotheses
    imul rax,r9,SIZEOF GENESIS_HYPOTHESIS
    add rsi,rax
    jmp get_copy
get_check:
    cmp r9d,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_checks
    jae get_range
    mov rsi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pChecks
    imul rax,r9,SIZEOF GENESIS_CHECK_REC
    add rsi,rax
    jmp get_copy
get_evidence:
    cmp r9d,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_evidence
    jae get_range
    mov rsi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pEvidence
    imul rax,r9,SIZEOF GENESIS_EVIDENCE_REC
    add rsi,rax
    jmp get_copy
get_strategy:
    cmp r9d,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_strategies
    jae get_range
    mov rsi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pStrategies
    imul rax,r9,SIZEOF GENESIS_STRATEGY_REC
    add rsi,rax
get_copy:
    mov ecx,8
    rep movsq
    xor eax,eax
    jmp get_done
get_bad: mov eax,STORE_ERR_ARGS
    jmp get_done
get_range: mov eax,STORE_ERR_RANGE
get_done:
    pop rdi
    pop rsi
    pop rbx
    ret
GenesisReasoningStoreGet ENDP

; RCX=store. Reset logical contents while retaining caller-owned buffers and
; capacities. Existing records are intentionally not scrubbed; counts are the
; sole ownership boundary and a subsequent append overwrites each live slot.
PUBLIC GenesisReasoningStoreReset
GenesisReasoningStoreReset PROC FRAME
    .ENDPROLOG
    test rcx,rcx
    jz reset_bad
    mov DWORD PTR [rcx].GENESIS_REASONING_STORE.count_hypotheses,0
    mov DWORD PTR [rcx].GENESIS_REASONING_STORE.count_checks,0
    mov DWORD PTR [rcx].GENESIS_REASONING_STORE.count_evidence,0
    mov DWORD PTR [rcx].GENESIS_REASONING_STORE.count_strategies,0
    xor eax,eax
    ret
reset_bad:
    mov eax,STORE_ERR_ARGS
    ret
GenesisReasoningStoreReset ENDP

; RCX=store, RDX=destination, R8D=capacity, R9=bytes-written pointer.
PUBLIC GenesisReasoningStoreSerialize
GenesisReasoningStoreSerialize PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    push r12
    .PUSHREG r12
    .ENDPROLOG
    test rcx,rcx
    jz ser_bad
    test rdx,rdx
    jz ser_bad
    test r9,r9
    jz ser_bad
    mov DWORD PTR [r9],0
    mov rbx,rcx
    mov rdi,rdx
    xor r12d,r12d
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses
    add r12d,eax
    jc ser_capacity
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_checks
    add r12d,eax
    jc ser_capacity
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_evidence
    add r12d,eax
    jc ser_capacity
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_strategies
    add r12d,eax
    jc ser_capacity
    imul r12,64
    add r12,32
    cmp r12d,r8d
    ja ser_capacity
    mov DWORD PTR [rdi].GENESIS_REASONING_SNAPSHOT.magic,STORE_MAGIC
    mov DWORD PTR [rdi].GENESIS_REASONING_SNAPSHOT.version,STORE_VERSION
    mov DWORD PTR [rdi].GENESIS_REASONING_SNAPSHOT.header_bytes,32
    mov DWORD PTR [rdi].GENESIS_REASONING_SNAPSHOT.reserved,0
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses
    mov DWORD PTR [rdi].GENESIS_REASONING_SNAPSHOT.count_hypotheses,eax
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_checks
    mov DWORD PTR [rdi].GENESIS_REASONING_SNAPSHOT.count_checks,eax
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_evidence
    mov DWORD PTR [rdi].GENESIS_REASONING_SNAPSHOT.count_evidence,eax
    mov eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_strategies
    mov DWORD PTR [rdi].GENESIS_REASONING_SNAPSHOT.count_strategies,eax
    lea rdi,[rdi+32]
    mov rsi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pHypotheses
    mov ecx,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses
    imul ecx,16
    rep movsq
    mov rsi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pChecks
    mov ecx,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_checks
    imul ecx,16
    rep movsq
    mov rsi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pEvidence
    mov ecx,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_evidence
    imul ecx,16
    rep movsq
    mov rsi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pStrategies
    mov ecx,DWORD PTR [rbx].GENESIS_REASONING_STORE.count_strategies
    imul ecx,16
    rep movsq
    mov DWORD PTR [r9],r12d
    xor eax,eax
    jmp ser_done
ser_bad: mov eax,STORE_ERR_ARGS
    jmp ser_done
ser_capacity: mov eax,STORE_ERR_FULL
ser_done:
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
GenesisReasoningStoreSerialize ENDP

; RCX=store, RDX=snapshot, R8D=available bytes. Counts publish last.
PUBLIC GenesisReasoningStoreDeserialize
GenesisReasoningStoreDeserialize PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    push r12
    .PUSHREG r12
    .ENDPROLOG
    test rcx,rcx
    jz deser_bad
    test rdx,rdx
    jz deser_bad
    cmp r8d,32
    jb deser_format
    cmp DWORD PTR [rdx].GENESIS_REASONING_SNAPSHOT.magic,STORE_MAGIC
    jne deser_format
    cmp DWORD PTR [rdx].GENESIS_REASONING_SNAPSHOT.version,STORE_VERSION
    jne deser_format
    cmp DWORD PTR [rdx].GENESIS_REASONING_SNAPSHOT.header_bytes,32
    jne deser_format
    mov rbx,rcx
    mov eax,DWORD PTR [rdx].GENESIS_REASONING_SNAPSHOT.count_hypotheses
    cmp eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.cap_hypotheses
    ja deser_full
    mov r12d,eax
    mov eax,DWORD PTR [rdx].GENESIS_REASONING_SNAPSHOT.count_checks
    cmp eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.cap_checks
    ja deser_full
    add r12d,eax
    mov eax,DWORD PTR [rdx].GENESIS_REASONING_SNAPSHOT.count_evidence
    cmp eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.cap_evidence
    ja deser_full
    add r12d,eax
    mov eax,DWORD PTR [rdx].GENESIS_REASONING_SNAPSHOT.count_strategies
    cmp eax,DWORD PTR [rbx].GENESIS_REASONING_STORE.cap_strategies
    ja deser_full
    add r12d,eax
    imul r12,64
    add r12,32
    cmp r12d,r8d
    ja deser_format
    lea rsi,[rdx+32]
    mov rdi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pHypotheses
    mov ecx,DWORD PTR [rdx].GENESIS_REASONING_SNAPSHOT.count_hypotheses
    imul ecx,16
    rep movsq
    mov rdi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pChecks
    mov ecx,DWORD PTR [rdx].GENESIS_REASONING_SNAPSHOT.count_checks
    imul ecx,16
    rep movsq
    mov rdi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pEvidence
    mov ecx,DWORD PTR [rdx].GENESIS_REASONING_SNAPSHOT.count_evidence
    imul ecx,16
    rep movsq
    mov rdi,QWORD PTR [rbx].GENESIS_REASONING_STORE.pStrategies
    mov ecx,DWORD PTR [rdx].GENESIS_REASONING_SNAPSHOT.count_strategies
    imul ecx,16
    rep movsq
    mov eax,DWORD PTR [rdx].GENESIS_REASONING_SNAPSHOT.count_hypotheses
    mov DWORD PTR [rbx].GENESIS_REASONING_STORE.count_hypotheses,eax
    mov eax,DWORD PTR [rdx].GENESIS_REASONING_SNAPSHOT.count_checks
    mov DWORD PTR [rbx].GENESIS_REASONING_STORE.count_checks,eax
    mov eax,DWORD PTR [rdx].GENESIS_REASONING_SNAPSHOT.count_evidence
    mov DWORD PTR [rbx].GENESIS_REASONING_STORE.count_evidence,eax
    mov eax,DWORD PTR [rdx].GENESIS_REASONING_SNAPSHOT.count_strategies
    mov DWORD PTR [rbx].GENESIS_REASONING_STORE.count_strategies,eax
    xor eax,eax
    jmp deser_done
deser_bad: mov eax,STORE_ERR_ARGS
    jmp deser_done
deser_format: mov eax,STORE_ERR_FORMAT
    jmp deser_done
deser_full: mov eax,STORE_ERR_FULL
deser_done:
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
GenesisReasoningStoreDeserialize ENDP
END

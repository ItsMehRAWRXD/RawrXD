; B26 bounded persistent-strategy primitives. Standalone side-table logic.
INCLUDE genesis_g19.inc

STRATEGY_OK EQU 0
STRATEGY_ERR_ARGS EQU 1
STRATEGY_ERR_EMPTY EQU 2

.CODE

; RCX=record, EDX=strategy id, R8D=provenance id, R9D=cost_q16.
PUBLIC GenesisStrategyInit
GenesisStrategyInit PROC FRAME
    .ENDPROLOG
    test rcx,rcx
    jz init_error
    mov DWORD PTR [rcx].GENESIS_STRATEGY_REC.strategy_id,edx
    mov DWORD PTR [rcx].GENESIS_STRATEGY_REC.state,0
    mov DWORD PTR [rcx].GENESIS_STRATEGY_REC.success_count,0
    mov DWORD PTR [rcx].GENESIS_STRATEGY_REC.failure_count,0
    mov DWORD PTR [rcx].GENESIS_STRATEGY_REC.confidence_q16,CONF_ZERO
    mov DWORD PTR [rcx].GENESIS_STRATEGY_REC.last_result,CHECK_NOT_RUN
    mov DWORD PTR [rcx].GENESIS_STRATEGY_REC.provenance_id,r8d
    mov QWORD PTR [rcx].GENESIS_STRATEGY_REC.generation,0
    mov DWORD PTR [rcx].GENESIS_STRATEGY_REC.cost_q16,r9d
    mov DWORD PTR [rcx].GENESIS_STRATEGY_REC.flags,0
    xor eax,eax
    ret
init_error: mov eax,STRATEGY_ERR_ARGS
    ret
GenesisStrategyInit ENDP

; RCX=record, EDX=result. Updates counts and bounded Q16 confidence.
PUBLIC GenesisStrategyUpdate
GenesisStrategyUpdate PROC FRAME
    .ENDPROLOG
    test rcx,rcx
    jz update_error
    cmp edx,CHECK_PASS
    je update_success
    cmp edx,CHECK_FAIL
    jne update_error
    inc DWORD PTR [rcx].GENESIS_STRATEGY_REC.failure_count
    mov DWORD PTR [rcx].GENESIS_STRATEGY_REC.last_result,CHECK_FAIL
    mov DWORD PTR [rcx].GENESIS_STRATEGY_REC.state,2
    jmp update_confidence
update_success:
    inc DWORD PTR [rcx].GENESIS_STRATEGY_REC.success_count
    mov DWORD PTR [rcx].GENESIS_STRATEGY_REC.last_result,CHECK_PASS
    mov DWORD PTR [rcx].GENESIS_STRATEGY_REC.state,1
update_confidence:
    mov eax,DWORD PTR [rcx].GENESIS_STRATEGY_REC.success_count
    mov r8d,DWORD PTR [rcx].GENESIS_STRATEGY_REC.failure_count
    add r8d,eax
    jz update_done
    mov r11d,r8d
    imul rax,10000h
    xor edx,edx
    div r11
    mov DWORD PTR [rcx].GENESIS_STRATEGY_REC.confidence_q16,eax
update_done:
    xor eax,eax
    ret
update_error: mov eax,STRATEGY_ERR_ARGS
    ret
GenesisStrategyUpdate ENDP

; RCX=array, EDX=count, R8D=required state. Returns pointer in RAX.
PUBLIC GenesisStrategySelectBest
GenesisStrategySelectBest PROC FRAME
    .ENDPROLOG
    test rcx,rcx
    jz select_empty
    test edx,edx
    jz select_empty
    xor r9d,r9d
    xor r10d,r10d
    xor rax,rax
select_loop:
    cmp r9d,edx
    jae select_done
    cmp DWORD PTR [rcx].GENESIS_STRATEGY_REC.state,r8d
    jne select_next
    mov r11d,DWORD PTR [rcx].GENESIS_STRATEGY_REC.confidence_q16
    cmp r11d,r10d
    jbe select_next
    mov r10d,r11d
    mov rax,rcx
select_next:
    add rcx,SIZEOF GENESIS_STRATEGY_REC
    inc r9d
    jmp select_loop
select_done:
    test rax,rax
    jnz select_ok
select_empty: xor eax,eax
    ret
select_ok: xor edx,edx
    ret
GenesisStrategySelectBest ENDP
END

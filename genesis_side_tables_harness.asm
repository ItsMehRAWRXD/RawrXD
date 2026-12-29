; B30 operational side-table storage harness.
INCLUDE genesis_g19.inc
EXTERN ExitProcess:PROC
EXTERN GenesisReasoningStoreInit:PROC
EXTERN GenesisReasoningStoreAppend:PROC
EXTERN GenesisReasoningStoreGet:PROC
EXTERN GenesisReasoningStoreReset:PROC
EXTERN GenesisReasoningStoreSerialize:PROC
EXTERN GenesisReasoningStoreDeserialize:PROC

.DATA
ALIGN 8
g_store GENESIS_REASONING_STORE <>
g_hyp GENESIS_HYPOTHESIS <>
g_check GENESIS_CHECK_REC <>
g_evidence GENESIS_EVIDENCE_REC <>
g_strategy GENESIS_STRATEGY_REC <>
g_hyps GENESIS_HYPOTHESIS 1 DUP(<>)
g_checks GENESIS_CHECK_REC 1 DUP(<>)
g_evidence_buf GENESIS_EVIDENCE_REC 1 DUP(<>)
g_strategies GENESIS_STRATEGY_REC 1 DUP(<>)
g_blob DB 512 DUP(0)
g_blob_bytes DD 0

.CODE
PUBLIC reasoningStoreHarnessCRTStartup
reasoningStoreHarnessCRTStartup PROC FRAME
    sub rsp,58h
    .ALLOCSTACK 58h
    .ENDPROLOG
    lea rcx,g_store
    lea rdx,g_hyps
    lea r8,g_checks
    lea r9,g_evidence_buf
    lea rax,g_strategies
    mov QWORD PTR [rsp+20h],rax
    mov DWORD PTR [rsp+28h],1
    mov DWORD PTR [rsp+30h],1
    mov DWORD PTR [rsp+38h],1
    mov DWORD PTR [rsp+40h],1
    call GenesisReasoningStoreInit
    test eax,eax
    jnz fail
    lea rcx,g_store
    lea rdx,g_hyp
    mov r8d,0
    call GenesisReasoningStoreAppend
    test eax,eax
    jnz fail
    cmp DWORD PTR [g_store].GENESIS_REASONING_STORE.count_hypotheses,1
    jne fail
    lea rcx,g_store
    lea rdx,g_check
    mov r8d,1
    call GenesisReasoningStoreAppend
    test eax,eax
    jnz fail
    lea rcx,g_store
    lea rdx,g_check
    mov r8d,1
    call GenesisReasoningStoreAppend
    cmp eax,STORE_ERR_FULL
    jne fail
    lea rcx,g_store
    lea rdx,g_evidence
    mov r8d,2
    call GenesisReasoningStoreAppend
    test eax,eax
    jnz fail
    lea rcx,g_store
    lea rdx,g_strategy
    mov r8d,3
    call GenesisReasoningStoreAppend
    test eax,eax
    jnz fail
    cmp DWORD PTR [g_store].GENESIS_REASONING_STORE.count_checks,1
    jne fail
    cmp DWORD PTR [g_store].GENESIS_REASONING_STORE.count_evidence,1
    jne fail
    cmp DWORD PTR [g_store].GENESIS_REASONING_STORE.count_strategies,1
    jne fail
    lea rcx,g_store
    lea rdx,g_blob
    mov r8d,512
    lea r9,g_blob_bytes
    call GenesisReasoningStoreSerialize
    test eax,eax
    jnz fail
    cmp DWORD PTR [g_blob_bytes],288
    jne fail
    lea rcx,g_store
    call GenesisReasoningStoreReset
    test eax,eax
    jnz fail
    lea rcx,g_store
    lea rdx,g_blob
    mov r8d,288
    call GenesisReasoningStoreDeserialize
    test eax,eax
    jnz fail
    cmp DWORD PTR [g_store].GENESIS_REASONING_STORE.count_hypotheses,1
    jne fail
    cmp DWORD PTR [g_store].GENESIS_REASONING_STORE.count_checks,1
    jne fail
    cmp DWORD PTR [g_store].GENESIS_REASONING_STORE.count_evidence,1
    jne fail
    cmp DWORD PTR [g_store].GENESIS_REASONING_STORE.count_strategies,1
    jne fail
    lea rcx,g_store
    lea rdx,g_hyp
    mov r8d,0
    xor r9d,r9d
    call GenesisReasoningStoreGet
    test eax,eax
    jnz fail
    cmp DWORD PTR [g_hyp].GENESIS_HYPOTHESIS.hypothesis_id,0
    jne fail
    lea rcx,g_store
    lea rdx,g_check
    mov r8d,1
    mov r9d,1
    call GenesisReasoningStoreGet
    cmp eax,STORE_ERR_RANGE
    jne fail
    lea rcx,g_store
    call GenesisReasoningStoreReset
    test eax,eax
    jnz fail
    cmp DWORD PTR [g_store].GENESIS_REASONING_STORE.count_hypotheses,0
    jne fail
    cmp DWORD PTR [g_store].GENESIS_REASONING_STORE.cap_hypotheses,1
    jne fail
    lea rcx,g_store
    lea rdx,g_hyp
    xor r8d,r8d
    call GenesisReasoningStoreAppend
    test eax,eax
    jnz fail
    cmp DWORD PTR [g_store].GENESIS_REASONING_STORE.count_hypotheses,1
    jne fail
    xor ecx,ecx
    call ExitProcess
fail:
    mov ecx,1
    call ExitProcess
reasoningStoreHarnessCRTStartup ENDP
END

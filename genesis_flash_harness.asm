; B27 integration harness for B20-B26 side-table primitives.
INCLUDE genesis_g19.inc
EXTERN ExitProcess:PROC
EXTERN GenesisHypothesisSeed:PROC
EXTERN GenesisApplyCheckResult:PROC
EXTERN GenesisReconcileCheck:PROC
EXTERN GenesisStrategyInit:PROC
EXTERN GenesisStrategyUpdate:PROC
EXTERN GenesisStrategySelectBest:PROC
EXTERN GenesisSynthesize:PROC

.DATA
ALIGN 8
g_hyp GENESIS_HYPOTHESIS <>
g_check GENESIS_CHECK_REC <>
g_strategy GENESIS_STRATEGY_REC <>
g_output DB 128 DUP(0)
g_written DD 0
g_prop DB 'alpha causes beta'

.CODE
PUBLIC flashHarnessCRTStartup
flashHarnessCRTStartup PROC FRAME
    sub rsp,48h
    .ALLOCSTACK 48h
    .ENDPROLOG
    mov r15d,1

    lea rcx,g_hyp
    mov edx,1
    mov r8d,2
    mov r9d,3
    mov DWORD PTR [rsp+20h],7
    mov DWORD PTR [rsp+28h],11
    call GenesisHypothesisSeed
    test eax,eax
    jnz harness_fail
    cmp DWORD PTR [g_hyp].GENESIS_HYPOTHESIS.epistemic_state,EPI_HYPOTHESIS
    jne harness_fail

    mov r15d,2
    mov DWORD PTR [g_check].GENESIS_CHECK_REC.result,CHECK_PASS
    mov DWORD PTR [g_check].GENESIS_CHECK_REC.check_id,7
    mov DWORD PTR [g_check].GENESIS_CHECK_REC.hypothesis_id,INVALID_ID
    mov DWORD PTR [g_check].GENESIS_CHECK_REC.provenance_id,11
    lea rcx,g_hyp
    lea rdx,g_check
    call GenesisApplyCheckResult
    cmp eax,CHECK_PASS
    jne harness_fail
    cmp DWORD PTR [g_hyp].GENESIS_HYPOTHESIS.epistemic_state,EPI_VERIFIED
    jne harness_fail

    mov r15d,3
    mov DWORD PTR [g_check].GENESIS_CHECK_REC.result,CHECK_FAIL
    lea rcx,g_hyp
    lea rdx,g_check
    call GenesisReconcileCheck
    cmp eax,CHECK_INCONCLUSIVE
    jne harness_fail
    cmp DWORD PTR [g_hyp].GENESIS_HYPOTHESIS.epistemic_state,EPI_CONFLICTED
    jne harness_fail

    mov r15d,4
    lea rcx,g_strategy
    mov edx,1
    mov r8d,11
    mov r9d,100
    call GenesisStrategyInit
    test eax,eax
    jnz harness_fail
    lea rcx,g_strategy
    mov edx,CHECK_PASS
    call GenesisStrategyUpdate
    test eax,eax
    jnz harness_fail
    lea rcx,g_strategy
    mov edx,1
    mov r8d,1
    call GenesisStrategySelectBest
    test rax,rax
    jz harness_fail

    mov r15d,5
    lea rcx,g_hyp
    lea rdx,g_prop
    mov r8d,LENGTHOF g_prop
    lea r9,g_output
    mov DWORD PTR [rsp+20h],128
    lea rax,g_written
    mov QWORD PTR [rsp+28h],rax
    call GenesisSynthesize
    test eax,eax
    jnz harness_fail
    cmp DWORD PTR [g_written],0
    je harness_fail

    xor ecx,ecx
    call ExitProcess
harness_fail:
    mov ecx,r15d
    call ExitProcess
flashHarnessCRTStartup ENDP
END

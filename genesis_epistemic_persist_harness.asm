INCLUDE genesis_g19.inc
INCLUDE genesis_epistemic_format.inc
EXTERN ExitProcess:PROC
EXTERN GenesisReasoningStoreInit:PROC
EXTERN GenesisReasoningStoreAppend:PROC
EXTERN GenesisReasoningStoreReset:PROC
EXTERN GenesisEpistemicBuild:PROC
EXTERN GenesisEpistemicValidate:PROC
EXTERN GenesisEpistemicSaveFile:PROC
EXTERN GenesisEpistemicReopenValidate:PROC
EXTERN GenesisEpistemicRestore:PROC
EXTERN CreateFileW:PROC
EXTERN CloseHandle:PROC
.DATA
ALIGN 8
s GENESIS_REASONING_STORE <>
h GENESIS_HYPOTHESIS <>
c GENESIS_CHECK_REC <>
e GENESIS_EVIDENCE_REC <>
t GENESIS_STRATEGY_REC <>
hb GENESIS_HYPOTHESIS 1 DUP(<>)
cb GENESIS_CHECK_REC 1 DUP(<>)
eb GENESIS_EVIDENCE_REC 1 DUP(<>)
tb GENESIS_STRATEGY_REC 1 DUP(<>)
blob DB 512 DUP(0)
written DD 0
pathW WORD 0046h,003Ah,005Ch,0072h,0061h,0077h,0072h,0078h,0064h,005Ch,0067h,0065h,0070h,0069h,005Fh,0070h,0072h,006Fh,0062h,0065h,002Eh,0074h,006Dh,0070h,0
.CODE
PUBLIC epistemicPersistHarnessCRTStartup
epistemicPersistHarnessCRTStartup PROC FRAME
    sub rsp,58h
    .ALLOCSTACK 58h
    .ENDPROLOG
    ; Control call before any Genesis routine.
    lea rcx,pathW
    mov edx,40000000h
    xor r8d,r8d
    xor r9d,r9d
    mov QWORD PTR [rsp+20h],2
    mov QWORD PTR [rsp+28h],80h
    mov QWORD PTR [rsp+30h],0
    call CreateFileW
    cmp rax,-1
    je direct_open_fail
    mov rcx,rax
    call CloseHandle
    lea rcx,s
    lea rdx,hb
    lea r8,cb
    lea r9,eb
    lea rax,tb
    mov [rsp+20h],rax
    mov DWORD PTR [rsp+28h],1
    mov DWORD PTR [rsp+30h],1
    mov DWORD PTR [rsp+38h],1
    mov DWORD PTR [rsp+40h],1
    call GenesisReasoningStoreInit
    test eax,eax
    jnz fail
    lea rcx,s
    lea rdx,h
    xor r8d,r8d
    call GenesisReasoningStoreAppend
    test eax,eax
    jnz fail
    lea rcx,s
    lea rdx,c
    mov r8d,1
    call GenesisReasoningStoreAppend
    test eax,eax
    jnz fail
    lea rcx,s
    lea rdx,blob
    mov r8d,512
    lea r9,written
    call GenesisEpistemicBuild
    test eax,eax
    jnz fail
    cmp DWORD PTR [written],448
    jne fail
    lea rcx,pathW
    mov edx,40000000h
    xor r8d,r8d
    xor r9d,r9d
    mov QWORD PTR [rsp+20h],2
    mov QWORD PTR [rsp+28h],80h
    mov QWORD PTR [rsp+30h],0
    call CreateFileW
    cmp rax,-1
    je after_build_fail
    mov rcx,rax
    call CloseHandle
    lea rcx,blob
    mov edx,448
    call GenesisEpistemicValidate
    test eax,eax
    jnz fail
    mov DWORD PTR [blob].GEPI_HDR.magic,0
    lea rcx,blob
    mov edx,448
    call GenesisEpistemicValidate
    test eax,eax
    jz fail
    lea rcx,s
    lea rdx,pathW
    lea r8,blob
    mov r9d,512
    call GenesisEpistemicSaveFile
    test eax,eax
    jz save_ok
    mov ecx,eax
    call ExitProcess
save_ok:
    lea rcx,pathW
    lea rdx,blob
    mov r8d,512
    call GenesisEpistemicReopenValidate
    test eax,eax
    jnz fail
    lea rcx,s
    call GenesisReasoningStoreReset
    test eax,eax
    jnz fail
    lea rcx,s
    lea rdx,blob
    mov r8d,448
    call GenesisEpistemicRestore
    test eax,eax
    jnz fail
    cmp DWORD PTR [s].GENESIS_REASONING_STORE.count_hypotheses,1
    jne fail
    cmp DWORD PTR [s].GENESIS_REASONING_STORE.count_checks,1
    jne fail
    xor ecx,ecx
    call ExitProcess
fail:
    mov ecx,1
    call ExitProcess
direct_open_fail:
    mov ecx,10
    call ExitProcess
after_build_fail:
    mov ecx,11
    call ExitProcess
epistemicPersistHarnessCRTStartup ENDP
END

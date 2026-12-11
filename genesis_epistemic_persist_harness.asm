INCLUDE genesis_g19.inc
INCLUDE genesis_epistemic_format.inc
EXTERN ExitProcess:PROC
EXTERN GenesisReasoningStoreInit:PROC
EXTERN GenesisReasoningStoreAppend:PROC
EXTERN GenesisEpistemicBuild:PROC
EXTERN GenesisEpistemicValidate:PROC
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
.CODE
PUBLIC epistemicPersistHarnessCRTStartup
epistemicPersistHarnessCRTStartup PROC FRAME
    sub rsp,58h
    .ALLOCSTACK 58h
    .ENDPROLOG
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
    xor ecx,ecx
    call ExitProcess
fail:
    mov ecx,1
    call ExitProcess
epistemicPersistHarnessCRTStartup ENDP
END

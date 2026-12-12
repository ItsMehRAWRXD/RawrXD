EXTERN GenesisVeh_Install:PROC
EXTERN GenesisVeh_SetBoundary:PROC
EXTERN ExitProcess:PROC

.CODE
PUBLIC mainCRTStartup
mainCRTStartup PROC
    sub rsp,28h
    call GenesisVeh_Install
    test eax,eax
    jnz fail
    lea rcx,mainCRTStartup
    call GenesisVeh_SetBoundary
    xor eax,eax
    mov rax,QWORD PTR [rax]
    mov ecx,2
    call ExitProcess
fail:
    mov ecx,1
    call ExitProcess
mainCRTStartup ENDP
END

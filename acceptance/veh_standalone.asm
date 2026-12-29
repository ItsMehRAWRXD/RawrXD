EXTERN GenesisVeh_Install:PROC
EXTERN GenesisVeh_SetBoundary:PROC
EXTERN ExitProcess:PROC

.CODE
PUBLIC mainCRTStartup
mainCRTStartup PROC
    sub rsp,28h
    call GenesisVeh_Install
    test eax,eax
    jnz install_fail
    lea rcx, mainCRTStartup
    call GenesisVeh_SetBoundary
    xor eax,eax
    mov BYTE PTR [rax],1
    mov ecx,0
    call ExitProcess
install_fail:
    mov ecx,1
    call ExitProcess
mainCRTStartup ENDP
END

EXTERN GenesisVeh_Install:PROC
EXTERN GenesisVeh_SetBoundary:PROC
EXTERN ExitProcess:PROC
EXTERN mainCRTStartup:PROC

.CODE
PUBLIC diag_entry
diag_entry PROC
    sub rsp,28h
    call GenesisVeh_Install
    test eax,eax
    jnz fail
    lea rcx,mainCRTStartup
    call GenesisVeh_SetBoundary
    call mainCRTStartup
    ret
fail:
    mov ecx,1
    call ExitProcess
diag_entry ENDP
END

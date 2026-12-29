; Recorder-only self-test entry. No Genesis code is called.
EXTERN GenesisDiagOpen:PROC
EXTERN GenesisDiagHandler:PROC
EXTERN AddVectoredExceptionHandler:PROC
EXTERN RaiseException:PROC
EXTERN ExitProcess:PROC
.CODE
PUBLIC mainCRTStartup
mainCRTStartup PROC
    ret
mainCRTStartup ENDP
PUBLIC diagSelftestCRTStartup
diagSelftestCRTStartup PROC FRAME
    sub rsp,28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    call GenesisDiagOpen
    test eax,eax
    jz diag_selftest_open_ok
    mov ecx,eax
    call ExitProcess
diag_selftest_open_ok:
    mov ecx,1
    lea rdx,GenesisDiagHandler
    call AddVectoredExceptionHandler
    mov ecx,0C0000005h
    xor edx,edx
    xor r8d,r8d
    xor r9d,r9d
    call RaiseException
    xor ecx,ecx
    call ExitProcess
diagSelftestCRTStartup ENDP
END

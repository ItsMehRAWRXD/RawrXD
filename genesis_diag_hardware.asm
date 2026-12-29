; Recorder-only hardware fault test. No Genesis code is called.
EXTERN GenesisDiagOpen:PROC
EXTERN GenesisDiagHandler:PROC
EXTERN AddVectoredExceptionHandler:PROC
EXTERN ExitProcess:PROC
.CODE
PUBLIC mainCRTStartup
mainCRTStartup PROC
    ret
mainCRTStartup ENDP
PUBLIC diagHardwareCRTStartup
diagHardwareCRTStartup PROC FRAME
    sub rsp,28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    call GenesisDiagOpen
    test eax,eax
    jz hw_open_ok
    mov ecx,eax
    call ExitProcess
hw_open_ok:
    mov ecx,1
    lea rdx,GenesisDiagHandler
    call AddVectoredExceptionHandler
    test rax,rax
    jnz hw_veh_ok
    mov ecx,5
    call ExitProcess
hw_veh_ok:
    xor eax,eax
    mov rax,QWORD PTR [rax]
    mov ecx,99
    call ExitProcess
diagHardwareCRTStartup ENDP
END

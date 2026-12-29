EXTERN ExitProcess:PROC
.CODE
PUBLIC mainCRTStartup
mainCRTStartup PROC
    sub rsp,28h
    xor ecx,ecx
    call ExitProcess
mainCRTStartup ENDP
END

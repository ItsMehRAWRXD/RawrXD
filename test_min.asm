option casemap:none

EXTERN ExitProcess:PROC

.code

start PROC
    sub     rsp, 28h

    mov     ecx, 42
    call    ExitProcess

    int     3

start ENDP

END

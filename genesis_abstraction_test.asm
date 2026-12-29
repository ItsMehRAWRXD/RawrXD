option casemap:none

EXTERN ga_selftest:PROC
EXTERN ExitProcess:PROC

PUBLIC start

.code

start PROC
    sub rsp,28h

    call ga_selftest

    mov ecx,eax
    call ExitProcess

start ENDP

END

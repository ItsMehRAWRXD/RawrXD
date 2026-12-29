option casemap:none

EXTERN genesis_intelligence_selftest:PROC
EXTERN ExitProcess:PROC

PUBLIC start

.code

start PROC

    sub rsp,28h

    call genesis_intelligence_selftest

    mov ecx,eax

    call ExitProcess

start ENDP

END

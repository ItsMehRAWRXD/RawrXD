; Mock test driver (x64): exercises build artifact, exits 0
OPTION CASEMAP:NONE

EXTERN ExitProcess:PROC
INCLUDELIB kernel32.lib

PUBLIC main

.code

main PROC FRAME
    sub rsp,28h
    .allocstack 28h
    .endprolog

    mov ecx,0
    call ExitProcess

    add rsp,28h
    ret

main ENDP

END
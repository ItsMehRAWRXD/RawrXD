OPTION CASEMAP:NONE
EXTERNDEF ExitProcess:PROC
PUBLIC MinimalMain
.CODE
MinimalMain PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    mov     ecx, 0
    call    ExitProcess
    add     rsp, 28h
    ret
MinimalMain ENDP
END

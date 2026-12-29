; Minimal DllMain isolation test DLL
; R09-C02: Diagnostic isolation build
; Pure x64 MASM | Win64 ABI | No CRT | No external deps except kernel32

OPTION CASEMAP:NONE

EXTERN ExitProcess:PROC

INCLUDELIB kernel32.lib

PUBLIC DllMain

.code

DllMain PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog

    mov     eax, 1            ; Return TRUE for all reasons

    add     rsp, 28h
    ret
DllMain ENDP

END
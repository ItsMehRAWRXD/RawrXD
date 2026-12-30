OPTION CASEMAP:NONE

EXTERN G3SelfTest:PROC
EXTERN ExitProcess:PROC

INCLUDELIB kernel32.lib

PUBLIC mainCRTStartup

.data?

ALIGN 16

MetacognitiveArena db 14400 dup(?)

.code

mainCRTStartup PROC FRAME

    sub rsp,28h
    .allocstack 28h
    .endprolog

    lea rcx,MetacognitiveArena

    call G3SelfTest

    mov ecx,eax

    call ExitProcess

mainCRTStartup ENDP

END
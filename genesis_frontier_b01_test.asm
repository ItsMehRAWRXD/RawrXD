OPTION CASEMAP:NONE

EXTERN G1SelfTest:PROC
EXTERN ExitProcess:PROC

INCLUDELIB kernel32.lib

PUBLIC main

.data?

ALIGN 16

TestArena db 6208 dup(?)

ALIGN 16

TestWork db 65600 dup(?)

ALIGN 16

TestFork db 6208 dup(?)

.code

main PROC FRAME

    sub rsp,28h
    .allocstack 28h
    .endprolog

    lea rcx,TestArena
    lea rdx,TestWork
    lea r8,TestFork

    call G1SelfTest

    mov ecx,eax

    call ExitProcess

main ENDP

END
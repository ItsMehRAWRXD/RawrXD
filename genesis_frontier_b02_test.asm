OPTION CASEMAP:NONE

EXTERN G2SelfTest:PROC
EXTERN ExitProcess:PROC

INCLUDELIB kernel32.lib

PUBLIC main

.data?

ALIGN 16

SemanticArena db 20544 dup(?)

ALIGN 16

SemanticSnapshot db 20576 dup(?)

ALIGN 16

RestoredArena db 20544 dup(?)

.code

main PROC FRAME

    sub rsp,28h
    .allocstack 28h
    .endprolog

    lea rcx,SemanticArena
    lea rdx,SemanticSnapshot
    lea r8,RestoredArena

    call G2SelfTest

    mov ecx,eax
    call ExitProcess

main ENDP

END
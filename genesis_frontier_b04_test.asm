OPTION CASEMAP:NONE

EXTERN G4SelfTest:PROC
EXTERN G4ArenaBytes:QWORD
EXTERN ExitProcess:PROC

INCLUDELIB kernel32.lib

PUBLIC main

ARENA_CAPACITY EQU 9600

.data?

ALIGN 16

ExecutiveArena db ARENA_CAPACITY dup(?)

.code

main PROC FRAME

    sub rsp,28h
    .allocstack 28h
    .endprolog

    cmp qword ptr [G4ArenaBytes],ARENA_CAPACITY

    ja arena_invalid

    lea rcx,ExecutiveArena

    call G4SelfTest

    mov ecx,eax

    call ExitProcess

arena_invalid:

    mov ecx,255

    call ExitProcess

main ENDP

END
OPTION CASEMAP:NONE

EXTERN gl_init:PROC
EXTERN gl_teach:PROC
EXTERN gl_parse:PROC
EXTERN ExitProcess:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC

PUBLIC start

GL_BYTES       EQU 6160
GL_TRAIN_BYTES EQU 84
GL_PARSE_BYTES EQU 84

GL_HEADER      EQU 16

GL_ASSERT      EQU 2

GL_SLOT_A      EQU 0FFFFFFFFh
GL_SLOT_B      EQU 0FFFFFFFEh

.const

gl_train_a LABEL DWORD
    dd 3
    dd GL_ASSERT
    dd 3
    dd 1
    dd 2
    dd 1,3,2
    dd 13 DUP(0)

gl_train_b LABEL DWORD
    dd 3
    dd GL_ASSERT
    dd 3
    dd 2
    dd 1
    dd 2,3,1
    dd 13 DUP(0)

.data

ALIGN 16

gl_model db GL_BYTES DUP(0)

.code

start PROC FRAME

    ; Entry: RSP % 16 = 8
    ; sub rsp, 8 -> RSP % 16 = 0 -> CALL aligned
    sub rsp, 8
    .ALLOCSTACK 8
    .ENDPROLOG

    ; Stage 1: Init model
    lea rcx, gl_model
    mov edx, GL_BYTES
    call gl_init
    cmp eax, 1
    jne fail1

    ; Stage 2: Teach "iris sees moss" = [1,3,2]
    lea rcx, gl_model
    lea rdx, gl_train_a
    mov r8d, GL_TRAIN_BYTES
    call gl_teach
    cmp eax, 1
    jne fail2

    ; Stage 3: Teach "moss sees iris" = [2,3,1]
    lea rcx, gl_model
    lea rdx, gl_train_b
    mov r8d, GL_TRAIN_BYTES
    call gl_teach
    cmp eax, 1
    jne fail3

    ; Stage 4: Parse "iris sees moss" → intent=ASSERT(2), pred=3
    mov DWORD PTR [rsp+40h+0],   3
    mov DWORD PTR [rsp+40h+4],   0
    mov DWORD PTR [rsp+40h+8],   0
    mov DWORD PTR [rsp+40h+12],  0
    mov DWORD PTR [rsp+40h+16],  0
    mov DWORD PTR [rsp+40h+20],  1
    mov DWORD PTR [rsp+40h+24],  3
    mov DWORD PTR [rsp+40h+28],  2

    lea rcx, gl_model
    lea rdx, [rsp+40h]
    mov r9d, GL_PARSE_BYTES
    lea r8,  [rsp+60h]
    call gl_parse
    cmp eax, 1
    jne fail4

    cmp DWORD PTR [rsp+60h+0], 2
    jne fail4b
    cmp DWORD PTR [rsp+60h+4], 3
    jne fail4b

    ; Stage 5: Parse "moss sees iris" → intent=ASSERT(2), pred=3
    mov DWORD PTR [rsp+40h+20], 2
    mov DWORD PTR [rsp+40h+24], 3
    mov DWORD PTR [rsp+40h+28], 1

    lea rcx, gl_model
    lea rdx, [rsp+40h]
    mov r9d, GL_PARSE_BYTES
    lea r8, [rsp+60h]
    call gl_parse
    cmp eax, 1
    jne fail5

    cmp DWORD PTR [rsp+60h+0], 2
    jne fail5b
    cmp DWORD PTR [rsp+60h+4], 3
    jne fail5b

    ; Stage 6: Unknown subject → return 0 (abstain)
    mov DWORD PTR [rsp+40h+20], 999
    mov DWORD PTR [rsp+40h+24], 3
    mov DWORD PTR [rsp+40h+28], 2

    lea rcx, gl_model
    lea rdx, [rsp+40h]
    mov r9d, GL_PARSE_BYTES
    lea r8, [rsp+60h]
    call gl_parse
    test eax, eax
    jnz fail6

    xor ecx, ecx
    call ExitProcess

fail1:
    mov ecx, 1
    jmp exit_fail
fail2:
    mov ecx, 2
    jmp exit_fail
fail3:
    mov ecx, 3
    jmp exit_fail
fail4:
    mov ecx, 4
    jmp exit_fail
fail4b:
    mov ecx, 5
    jmp exit_fail
fail5:
    mov ecx, 6
    jmp exit_fail
fail5b:
    mov ecx, 7
    jmp exit_fail
fail6:
    mov ecx, 8
    jmp exit_fail

exit_fail:
    add ecx, 1000
    call ExitProcess

start ENDP

END

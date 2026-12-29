option casemap:none

EXTERN ExitProcess:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN gl_init:PROC
EXTERN gl_validate:PROC

PUBLIC start

GL_BYTES    EQU 6160

.data
msg_before db "before validate",13,10,0
msg_after  db "after validate",13,10,0

.data?
gl_model    db GL_BYTES dup(?)

.code

start PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 30h
    .ALLOCSTACK 30h
    .ENDPROLOG

    ; Print "before"
    mov ecx, -11
    call GetStdHandle
    mov rbx, rax
    lea rdx, msg_before
    mov r8d, 15
    lea r9, [rsp+20h]
    mov QWORD PTR [rsp+20h], 0
    mov QWORD PTR [rsp+28h], 0
    mov rcx, rbx
    call WriteFile

    ; Init model
    lea rcx, gl_model
    mov edx, GL_BYTES
    call gl_init

    ; Validate
    lea rcx, gl_model
    mov edx, GL_BYTES
    call gl_validate

    ; Print "after"
    mov ecx, -11
    call GetStdHandle
    mov rbx, rax
    lea rdx, msg_after
    mov r8d, 13
    lea r9, [rsp+20h]
    mov QWORD PTR [rsp+20h], 0
    mov QWORD PTR [rsp+28h], 0
    mov rcx, rbx
    call WriteFile

    xor eax, eax
    mov ecx, eax
    call ExitProcess

start ENDP
END

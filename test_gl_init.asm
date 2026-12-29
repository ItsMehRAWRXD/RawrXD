option casemap:none

EXTERN ExitProcess:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN gl_init:PROC
EXTERN gl_validate:PROC

PUBLIC start

GL_BYTES    EQU 6160

.data
msg_init    db "gl_init...",13,10,0
msg_validate_empty db "gl_validate empty...",13,10,0
msg_init_ok db "gl_init OK",13,10,0
msg_val_ok  db "gl_validate empty OK",13,10,0
msg_fail    db "FAILED",13,10,0

.data?
gl_model    db GL_BYTES dup(?)

.code

print_str PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    mov rbx, rcx
    xor ecx, ecx
@@count:
    cmp BYTE PTR [rbx+rcx], 0
    je @@done_count
    inc ecx
    jmp @@count
@@done_count:

    mov rdx, rbx
    mov r8, rcx
    lea r9, [rsp+20h]
    mov QWORD PTR [rsp+20h], 0
    mov QWORD PTR [rsp+28h], 0
    mov ecx, -11
    call GetStdHandle
    mov rcx, rax
    call WriteFile

    add rsp, 20h
    pop rbx
    ret
print_str ENDP

start PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    ; Test gl_init
    lea rcx, msg_init
    call print_str
    lea rcx, gl_model
    mov edx, GL_BYTES
    call gl_init
    test eax, eax
    jnz init_fail

    lea rcx, msg_init_ok
    call print_str

    ; Test gl_validate on empty model
    lea rcx, msg_validate_empty
    call print_str
    lea rcx, gl_model
    mov edx, GL_BYTES
    call gl_validate
    test eax, eax
    jnz val_fail

    lea rcx, msg_val_ok
    call print_str

    xor eax, eax
    jmp exit_now

init_fail:
    lea rcx, msg_fail
    call print_str
    mov eax, 1
    jmp exit_now

val_fail:
    lea rcx, msg_fail
    call print_str
    mov eax, 2

exit_now:
    mov ecx, eax
    call ExitProcess

start ENDP
END

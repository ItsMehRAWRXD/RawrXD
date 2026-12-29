option casemap:none

EXTERN ExitProcess:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN gl_selftest:PROC

PUBLIC start

GL_BYTES    EQU 6160

.data
msg_start   db "GL selftest starting...",13,10,0
msg_done    db "GL selftest PASSED",13,10,0
msg_fail    db "GL selftest FAILED",13,10,0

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

    lea rcx, msg_start
    call print_str

    lea rcx, gl_model
    call gl_selftest
    test eax, eax
    jnz gl_fail

    lea rcx, msg_done
    call print_str
    xor eax, eax
    jmp exit_now

gl_fail:
    lea rcx, msg_fail
    call print_str

exit_now:
    mov ecx, eax
    call ExitProcess

start ENDP
END

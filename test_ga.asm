option casemap:none

EXTERN ExitProcess:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ga_selftest:PROC

PUBLIC start

.data
msg_ga    db "GA selftest...",13,10,0
msg_done  db "GA selftest PASSED",13,10,0
msg_fail  db "GA selftest FAILED",13,10,0

.code

start PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 30h
    .ALLOCSTACK 30h
    .ENDPROLOG

    ; Print "GA selftest..."
    mov ecx, -11
    call GetStdHandle
    mov rbx, rax
    lea rdx, msg_ga
    mov r8d, 16
    lea r9, [rsp+20h]
    mov QWORD PTR [rsp+20h], 0
    mov QWORD PTR [rsp+28h], 0
    mov rcx, rbx
    call WriteFile

    ; Call ga_selftest
    call ga_selftest
    test eax, eax
    jnz ga_fail

    ; Print "GA selftest PASSED"
    mov ecx, -11
    call GetStdHandle
    mov rbx, rax
    lea rdx, msg_done
    mov r8d, 21
    lea r9, [rsp+20h]
    mov QWORD PTR [rsp+20h], 0
    mov QWORD PTR [rsp+28h], 0
    mov rcx, rbx
    call WriteFile

    xor eax, eax
    jmp exit_now

ga_fail:
    ; Print "GA selftest FAILED"
    mov ecx, -11
    call GetStdHandle
    mov rbx, rax
    lea rdx, msg_fail
    mov r8d, 22
    lea r9, [rsp+20h]
    mov QWORD PTR [rsp+20h], 0
    mov QWORD PTR [rsp+28h], 0
    mov rcx, rbx
    call WriteFile

    mov eax, 1

exit_now:
    mov ecx, eax
    call ExitProcess

start ENDP
END

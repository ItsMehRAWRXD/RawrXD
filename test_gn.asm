option casemap:none

EXTERN ExitProcess:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN gn_state_selftest:PROC

PUBLIC start

.data
msg_gn    db "GN selftest...",13,10,0
msg_done  db "GN selftest PASSED",13,10,0
msg_fail  db "GN selftest FAILED",13,10,0

.code

start PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 30h
    .ALLOCSTACK 30h
    .ENDPROLOG

    mov ecx, -11
    call GetStdHandle
    mov rbx, rax
    lea rdx, msg_gn
    mov r8d, 16
    lea r9, [rsp+20h]
    mov QWORD PTR [rsp+20h], 0
    mov QWORD PTR [rsp+28h], 0
    mov rcx, rbx
    call WriteFile

    call gn_state_selftest
    test eax, eax
    jnz gn_fail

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

gn_fail:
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

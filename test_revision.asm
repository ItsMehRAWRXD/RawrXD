option casemap:none

EXTERN genesis_generated:PROC
EXTERN ExitProcess:PROC

PUBLIC generated_test_entry

.code

generated_test_entry PROC FRAME

    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog

    mov rcx, 5
    mov rdx, 3
    call genesis_generated
    cmp rax, 3
    jne test_failed

    mov rcx, 2
    mov rdx, 9
    call genesis_generated
    cmp rax, 2
    jne verify_failed

    mov rcx, 7
    mov rdx, 7
    call genesis_generated
    cmp rax, 7
    jne verify_failed

    mov rcx, 0
    mov rdx, 10
    call genesis_generated
    cmp rax, 0
    jne test_failed

    mov ecx, 0
    jmp test_exit

verify_failed:
    mov ecx, 21
    jmp test_exit

test_failed:
    mov ecx, 22
    jmp test_exit

test_exit:
    call ExitProcess

    int 3

generated_test_entry ENDP

END
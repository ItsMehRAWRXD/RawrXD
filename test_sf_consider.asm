option casemap:none
EXTERN Genesis_TestConsider:PROC
EXTERN ExitProcess:PROC
PUBLIC sf_consider_test_entry

.data
ALIGN 8
desc LABEL BYTE
    dd 4,4
    dq 7,3,3
    dq 3,7,3
    dq 9,4,4
    dq 0,5,0
    dq 12 dup(0)
    dq 7,3,3
    dq 3,7,3
    dq 9,4,4
    dq 0,5,0

.code
sf_consider_test_entry PROC
    sub rsp,28h
    lea rcx,desc
    mov edx,9
    mov r8d,0
    mov r9d,1
    call Genesis_TestConsider
    cmp eax,1
    jne fail

    lea rcx,desc
    mov edx,3
    mov r8d,0
    mov r9d,1
    call Genesis_TestConsider
    test eax,eax
    jnz fail

    lea rcx,desc
    mov edx,0FFFFFFFFh
    mov r8d,0
    mov r9d,1
    call Genesis_TestConsider
    test eax,eax
    jnz fail

    xor ecx,ecx
    call ExitProcess
fail:
    mov ecx,1
    call ExitProcess
sf_consider_test_entry ENDP
END

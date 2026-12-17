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

    ; ============================================================
    ; GI08: Persistent Cross-Assignment Knowledge Transfer
    ; Test: Genesis learns min(x,y) from examples where x <= y,
    * then correctly handles x > y cases (counterexample correction)
    * ============================================================

    ; Test 1: min(5,3) = 3 (training example)
    mov rcx, 5
    mov rdx, 3
    call genesis_generated
    cmp rax, 3
    jne test_failed

    ; Test 2: min(2, 9) = 2
    mov rcx, 2
    mov rdx, 9
    call genesis_generated
    cmp rax, 2
    jne verify_failed

    ; Test 3: min(7, 7) = 7
    mov rcx, 7
    mov rdx, 7
    call genesis_generated
    cmp rax, 7
    jne verify_failed

    mov ecx, 0
    jmp test_exit

verify_failed:
    mov ecx, 21
    jmp test_exit

test_exit:
    call ExitProcess

    int 3

generated_test_entry ENDP

END
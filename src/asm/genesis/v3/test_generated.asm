option casemap:none

EXTERN genesis_generated:PROC
EXTERN ExitProcess:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC

PUBLIC mainCRTStartup

BOUNDARY_COUNT EQU 8
RANDOM_COUNT   EQU 10000
EXPECTED_COUNT EQU 10064

.data

ALIGN 8

verify_boundaries LABEL QWORD
    dq 0
    dq 1
    dq 2
    dq 7
    dq 07FFFFFFFFFFFFFFFh
    dq 08000000000000000h
    dq 0FFFFFFFFFFFFFFFEh
    dq 0FFFFFFFFFFFFFFFFh

verify_passed dq 0
verify_input_a dq 0
verify_input_b dq 0
verify_actual dq 0
verify_expected dq 0
verify_written dq 0
verify_msg db "GENERATED_CHECKS=10064",13,10
VERIFY_MSG_LEN EQU $-verify_msg

.code

verify_pair PROC FRAME

    push rbx
    .pushreg rbx

    push rsi
    .pushreg rsi

    sub rsp, 28h
    .allocstack 28h

    .endprolog

    mov rbx, rcx
    mov rsi, rdx

    mov QWORD PTR [verify_input_a], rbx
    mov QWORD PTR [verify_input_b], rsi

    mov rcx, rbx
    mov rdx, rsi
    call genesis_generated

    mov QWORD PTR [verify_actual], rax

    cmp rbx, rsi
    jbe vp_use_a

    mov rdx, rsi
    jmp vp_compare

vp_use_a:
    mov rdx, rbx

vp_compare:
    mov QWORD PTR [verify_expected], rdx

    cmp rax, rdx
    jne vp_failure

    inc QWORD PTR [verify_passed]

    mov eax, 1
    jmp vp_done

vp_failure:
    xor eax, eax

vp_done:
    add rsp, 28h

    pop rsi
    pop rbx

    ret

verify_pair ENDP

verify_next_random PROC

    mov rax, rcx

    mov rdx, rax
    shl rdx, 13
    xor rax, rdx

    mov rdx, rax
    shr rdx, 7
    xor rax, rdx

    mov rdx, rax
    shl rdx, 17
    xor rax, rdx

    ret

verify_next_random ENDP

mainCRTStartup PROC FRAME

    push rbx
    .pushreg rbx

    push rsi
    .pushreg rsi

    push rdi
    .pushreg rdi

    push r12
    .pushreg r12

    push r13
    .pushreg r13

    sub rsp, 30h
    .allocstack 30h

    .endprolog

    mov QWORD PTR [verify_passed], 0

    lea rbx, verify_boundaries

    xor esi, esi

vt_boundary_outer:
    cmp esi, BOUNDARY_COUNT
    jae vt_random_init

    xor edi, edi

vt_boundary_inner:
    cmp edi, BOUNDARY_COUNT
    jae vt_boundary_advance

    mov rcx, QWORD PTR [rbx + rsi * 8]
    mov rdx, QWORD PTR [rbx + rdi * 8]

    call verify_pair

    cmp eax, 1
    jne vt_boundary_failed

    inc edi
    jmp vt_boundary_inner

vt_boundary_advance:
    inc esi
    jmp vt_boundary_outer

vt_random_init:
    mov rbx, 0D1342543DE82EF95h
    mov esi, RANDOM_COUNT

vt_random_loop:
    test esi, esi
    jz vt_validate_count

    mov rcx, rbx
    call verify_next_random

    mov rbx, rax
    mov r12, rax

    mov rcx, rbx
    call verify_next_random

    mov rbx, rax
    mov r13, rax

    mov rcx, r12
    mov rdx, r13
    call verify_pair

    cmp eax, 1
    jne vt_random_failed

    dec esi
    jmp vt_random_loop

vt_validate_count:
    cmp QWORD PTR [verify_passed], EXPECTED_COUNT
    jne vt_count_failed

    mov ecx, -11
    call GetStdHandle
    mov rcx, rax
    lea rdx, verify_msg
    mov r8d, VERIFY_MSG_LEN
    lea r9, verify_written
    mov qword ptr [rsp+20h], 0
    call WriteFile
    xor ecx, ecx
    jmp vt_exit

vt_boundary_failed:
    mov ecx, 21
    jmp vt_exit

vt_random_failed:
    mov ecx, 22
    jmp vt_exit

vt_count_failed:
    mov ecx, 23

vt_exit:
    call ExitProcess

    int 3

mainCRTStartup ENDP

END
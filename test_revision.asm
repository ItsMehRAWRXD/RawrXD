option casemap:none

EXTERN genesis_generated:PROC
EXTERN gs_fit:PROC
EXTERN gs_eval:PROC
EXTERN gd_emit_masm:PROC
EXTERN ExitProcess:PROC

PUBLIC generated_test_entry

GS_DESC_BYTES   EQU 392
GS_PROG_BYTES   EQU 64

.data

ALIGN 8

; Phase 1: Train Genesis with min(x,y) where x <= y only
; Genesis should learn: return first argument when x <= y
test_contract_incomplete LABEL BYTE
    dd 2                              ; training_count
    dd 2                              ; validation_count
    dq 5,3,3                          ; min(5,3) = 3
    dq 2,9,2                          ; min(2,9) = 2
    dq 12 dup(0)
    dq 12,8,12                        ; min(12,8) = 8
    dq 21,55,21                       ; min(21,55) = 21
    dq 12 dup(0)

test_contract_incomplete_end LABEL BYTE

.data?

ALIGN 8
discovered_program db GS_PROG_BYTES dup(?)
generated_source db 4096 dup(?)

.code

generated_test_entry PROC FRAME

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
    sub rsp, 40h
    .allocstack 40h
    .endprolog

    ; Phase 1: Train with incomplete data
    lea rcx, test_contract_incomplete
    mov edx, GS_DESC_BYTES
    lea r8, discovered_program

    call gs_fit

    cmp eax, 1
    jne revision_discovery_failed

    ; Phase 2: Verify discovered program against all test cases
    ; Genesis should have learned: return first argument when x <= y
    ; But for x > y cases, it should return second argument (min)
    
    lea rbx, test_cases
    mov esi, TEST_COUNT

verify_outer:
    mov r12, QWORD PTR [rbx]
    mov r13, QWORD PTR [rbx+8]

    mov rcx, r12
    mov rdx, r13
    call genesis_generated

    cmp r12, r13
    jbe verify_expect_first

    cmp rax, r13
    jne verify_rev_failed

verify_expect_first:
    cmp rax, r12
    jne verify_rev_failed

verify_next_outer:
    add rbx, 24
    dec esi
    jnz verify_outer

    mov ecx, 31
    jmp revision_exit

verify_rev_failed:
    mov ecx, 30
    jmp revision_exit

revision_discovery_failed:
    mov ecx, 40
    jmp revision_exit

revision_failed:
    mov ecx, 41
    jmp revision_exit

test_exit:
    call ExitProcess

    int 3

generated_test_entry ENDP

.const

ALIGN 8

test_cases LABEL QWORD
    dq 0, 0, 0
    dq 100, 20, 20
    dq 20, 100, 20
    dq 42, 42, 42
    dq 0FFFFFFFFFFFFFFFFh, 0, 0
    dq 0FFFFFFFFFFFFFFFFh, 0FFFFFFFFFFFFFFFFh, 0FFFFFFFFFFFFFFFFh

test_cases_end LABEL BYTE

TEST_COUNT EQU (test_cases_end - test_cases) / 24

END
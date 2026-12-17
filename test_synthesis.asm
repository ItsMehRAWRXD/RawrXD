option casemap:none

EXTERN gs_fit:PROC
EXTERN gs_eval:PROC
EXTERN gd_emit_masm:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC

PUBLIC synthesis_test_entry

GS_DESC_BYTES   EQU 392
GS_PROG_BYTES   EQU 64
SOURCE_CAP      EQU 4096

.data

ALIGN 8

test_contract LABEL BYTE
    dd 4                              ; training_count
    dd 4                              ; validation_count
    dq 5,3,3                          ; min(5,3) = 3
    dq 2,9,2                          ; min(2,9) = 2
    dq 7,7,7                          ; min(7,7) = 7
    dq 0,10,0                         ; min(0,10) = 0
    dq 12 dup(0)
    dq 12,8,8                         ; min(12,8) = 8
    dq 21,55,21                       ; min(21,55) = 21
    dq 0FFFFFFFFFFFFFFFFh,1,1         ; min(0xFF..FF, 1) = 1
    dq 08000000000000000h
    dq 07FFFFFFFFFFFFFFFh
    dq 07FFFFFFFFFFFFFFFh
    dq 12 dup(0)

test_contract_end LABEL BYTE

.ERRNZ (test_contract_end - test_contract) - GS_DESC_BYTES

.data?

ALIGN 8
discovered_program db GS_PROG_BYTES dup(?)
generated_source db SOURCE_CAP dup(?)

.code

; ============================================================
; SYNTHESIS_TEST_ENTRY
; Tests gs_fit + gd_emit_masm pipeline
; ============================================================

synthesis_test_entry PROC FRAME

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
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    ; --------------------------------------------------------
    ; Discover program using gs_fit
    ; --------------------------------------------------------

    lea rcx, test_contract
    mov edx, GS_DESC_BYTES
    lea r8, discovered_program

    call gs_fit

    cmp eax, 1
    jne test_discovery_failed

    ; --------------------------------------------------------
    ; Verify with gs_eval against independent test cases
    ; --------------------------------------------------------

    lea rbx, test_cases
    mov esi, TEST_COUNT

test_verify_loop:

    cmp esi, 0
    jae test_emit

    lea rcx, discovered_program
    mov rdx, QWORD PTR [rbx]
    mov r8, QWORD PTR [rbx+8]
    lea r9, [rsp+30h]

    call gs_eval

    cmp eax, 1
    jne test_evaluator_failed

    mov rax, QWORD PTR [rsp+30h]
    cmp rax, QWORD PTR [rbx+16]
    jne test_behavior_failed

    add rbx, 24
    dec esi
    jmp test_verify_loop

    ; --------------------------------------------------------
    ; Generate MASM source
    ; --------------------------------------------------------

test_emit:

    lea rcx, discovered_program
    mov edx, GS_PROG_BYTES
    lea r8, generated_source
    mov r9d, SOURCE_CAP

    call gd_emit_masm

    test eax, eax
    jle test_emission_failed

    ; Write generated source to stdout
    mov ecx, -11                       ; STD_OUTPUT_HANDLE
    call GetStdHandle

    test rax, rax
    jz test_output_failed

    cmp rax, -1
    je test_output_failed

    mov rcx, rax
    lea rdx, generated_source
    mov r8d, eax                       ; bytes written
    lea r9, [rsp+28h]                  ; lpNumberOfBytesWritten
    mov DWORD PTR [rsp+28h], 0         ; lpOverlapped = NULL
    call WriteFile

    test eax, eax
    jz test_output_failed

    mov ecx, DWORD PTR [rsp+28h]
    cmp ecx, eax
    jne test_output_failed

    xor ecx, ecx
    jmp test_exit

test_discovery_failed:
    mov ecx, 11
    jmp test_exit

test_evaluator_failed:
    mov ecx, 12
    jmp test_exit

test_behavior_failed:
    mov ecx, 13
    jmp test_exit

test_emission_failed:
    mov ecx, 14
    jmp test_exit

test_output_failed:
    mov ecx, 15

test_exit:

    call ExitProcess

    int 3

synthesis_test_entry ENDP

; --------------------------------------------------------
; Independent test cases for verification
; --------------------------------------------------------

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
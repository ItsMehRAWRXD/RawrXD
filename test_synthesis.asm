option casemap:none

EXTERN gs_fit:PROC
EXTERN gs_eval:PROC
EXTERN gd_emit_masm:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC
EXTERN CreateFileA:PROC
EXTERN CloseHandle:PROC
EXTERN GetLastError:PROC
EXTERN gsf_checkpoint:DWORD
EXTERN sf_count:DWORD
EXTERN sf_budget:DWORD
EXTERN sf_seed:DWORD
EXTERN genesis_capture_nodes:BYTE
EXTERN genesis_capture_candidate:BYTE
EXTERN genesis_capture_descriptor:QWORD
EXTERN genesis_capture_sf_count:DWORD
EXTERN genesis_capture_sf_limit:DWORD
EXTERN genesis_capture_sf_cost:DWORD
EXTERN genesis_capture_sf_opcode:DWORD
EXTERN genesis_capture_sf_i:DWORD
EXTERN genesis_capture_sf_j:DWORD
EXTERN genesis_capture_return:QWORD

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

.data

mark_s01 db "S01_HARNESS_ENTER",13,10
mark_s02 db "S02_DESCRIPTOR_READY",13,10
mark_s03 db "S03_GS_FIT_BEGIN",13,10
mark_s04 db "S04_GS_FIT_END",13,10
mark_s05 db "S05_EMITTER_BEGIN",13,10
mark_s06 db "S06_EMITTER_END",13,10
mark_s07 db "S07_LENGTH_VALIDATED",13,10
mark_s08 db "S08_OUTPUT_BEGIN",13,10
mark_s09 db "S09_OUTPUT_END",13,10
mark_s10 db "S10_CLEAN_EXIT",13,10
snapshot_name db "F:\rawrxd\genesis_sf_capture.bin",0
snapshot_magic db "GSFCAP01"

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
    ; Five nonvolatile pushes leave RSP at 0 mod 16; reserve 80 bytes so
    ; the call-site alignment remains 16-byte aligned.
    sub rsp, 50h
    .allocstack 50h
    .endprolog

    lea rcx, mark_s01
    mov edx, LENGTHOF mark_s01
    call WriteMarker

    ; --------------------------------------------------------
    ; Discover program using gs_fit
    ; --------------------------------------------------------

    lea rcx, test_contract
    mov edx, GS_DESC_BYTES
    lea r8, discovered_program

    lea rcx, mark_s02
    mov edx, LENGTHOF mark_s02
    call WriteMarker
    lea rcx, mark_s03
    mov edx, LENGTHOF mark_s03
    call WriteMarker

    lea rcx, test_contract
    mov edx, GS_DESC_BYTES
    lea r8, discovered_program

    call gs_fit

    lea rcx, mark_s04
    mov edx, LENGTHOF mark_s04
    call WriteMarker

    cmp eax, 1
    jne test_discovery_failed

    ; --------------------------------------------------------
    ; Verify with gs_eval against independent test cases
    ; --------------------------------------------------------

    lea rbx, test_cases
    mov esi, TEST_COUNT

test_verify_loop:

    cmp esi, 0
    jbe test_emit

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

    lea rcx, mark_s05
    mov edx, LENGTHOF mark_s05
    call WriteMarker

    lea rcx, discovered_program
    mov edx, GS_PROG_BYTES
    lea r8, generated_source
    mov r9d, SOURCE_CAP

    call gd_emit_masm

    lea rcx, mark_s06
    mov edx, LENGTHOF mark_s06
    call WriteMarker

    mov DWORD PTR [rsp+20h], eax      ; preserve emitted byte count

    test eax, eax
    jle test_emission_failed

    lea rcx, mark_s07
    mov edx, LENGTHOF mark_s07
    call WriteMarker

    ; Write generated source to stdout
    lea rcx, mark_s08
    mov edx, LENGTHOF mark_s08
    call WriteMarker
    mov ecx, -11                       ; STD_OUTPUT_HANDLE
    call GetStdHandle

    test rax, rax
    jz test_output_failed

    cmp rax, -1
    je test_output_failed

    mov rcx, rax
    lea rdx, generated_source
    mov r8d, DWORD PTR [rsp+20h]       ; bytes written
    lea r9, [rsp+28h]                  ; lpNumberOfBytesWritten
    mov DWORD PTR [rsp+28h], 0         ; lpOverlapped = NULL
    mov rcx, rax
    lea rdx, generated_source
    mov r8d, DWORD PTR [rsp+20h]
    lea r9, [rsp+28h]
    call WriteFile

    lea rcx, mark_s09
    mov edx, LENGTHOF mark_s09
    call WriteMarker

    test eax, eax
    jz test_output_failed

    mov ecx, DWORD PTR [rsp+28h]
    cmp ecx, DWORD PTR [rsp+20h]
    jne test_output_failed

    xor ecx, ecx
    jmp test_exit

test_discovery_failed:
    call ExportCapture
    test eax,eax
    jnz capture_ok
    call GetLastError
    add eax,200
    mov ecx,eax
    jmp test_exit
capture_ok:
    ; Diagnostic exit encodes the actual search-control checkpoint.
    mov eax, DWORD PTR [gsf_checkpoint]
    and eax, 0FFh
    add eax, 100
    mov ecx, eax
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

    mov DWORD PTR [rsp+20h], ecx       ; preserve acceptance status
    lea rcx, mark_s10
    mov edx, LENGTHOF mark_s10
    call WriteMarker
    mov ecx, DWORD PTR [rsp+20h]

    call ExitProcess

    int 3

synthesis_test_entry ENDP

WriteMarker PROC FRAME
    sub rsp, 48h
    .allocstack 48h
    .endprolog
    mov QWORD PTR [rsp+20h], rcx
    mov DWORD PTR [rsp+28h], edx
    mov ecx, -11
    call GetStdHandle
    mov rcx, rax
    mov rdx, QWORD PTR [rsp+20h]
    mov r8d, DWORD PTR [rsp+28h]
    lea r9, [rsp+30h]
    mov DWORD PTR [rsp+30h], 0
    mov QWORD PTR [rsp+38h], 0
    call WriteFile
    add rsp, 48h
    ret
WriteMarker ENDP

ExportCapture PROC FRAME
    sub rsp, 58h
    .allocstack 58h
    .endprolog
    ; CreateFileA(path, GENERIC_WRITE, share=0, security=NULL,
    ;             CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, template=NULL)
    lea rcx, snapshot_name
    mov edx, 40000000h
    xor r8d, r8d
    xor r9d, r9d
    mov dword ptr [rsp+20h],2
    mov dword ptr [rsp+28h],80h
    mov qword ptr [rsp+30h],0
    call CreateFileA
    cmp rax,-1
    je ec_fail
    mov QWORD PTR [rsp+48h],rax

    ; Fixed relocatable header: magic, version, node bytes, descriptor bytes,
    ; counters and captured return value.
    lea rdx, snapshot_magic
    mov rcx, rax
    mov r8d, 8
    lea r9, [rsp+40h]
    mov dword ptr [rsp+40h],0
    mov qword ptr [rsp+20h],0
    call WriteFile

    mov rcx,QWORD PTR [rsp+48h]
    lea rdx,genesis_capture_nodes
    mov r8d,163840
    lea r9,[rsp+40h]
    mov qword ptr [rsp+20h],0
    call WriteFile

    mov rcx,QWORD PTR [rsp+48h]
    lea rdx,genesis_capture_candidate
    mov r8d,80
    lea r9,[rsp+40h]
    mov qword ptr [rsp+20h],0
    call WriteFile

    mov rcx,QWORD PTR [rsp+48h]
    mov rdx,QWORD PTR [genesis_capture_descriptor]
    mov r8d,392
    lea r9,[rsp+40h]
    mov qword ptr [rsp+20h],0
    call WriteFile

    mov rcx,QWORD PTR [rsp+48h]
    call CloseHandle
    mov eax,1
    jmp ec_done
ec_fail:
    xor eax,eax
ec_done:
    add rsp,58h
    ret
ExportCapture ENDP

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

OPTION CASEMAP:NONE

EXTERN gl_init:PROC
EXTERN gl_validate:PROC
EXTERN gl_teach:PROC
EXTERN ExitProcess:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC

PUBLIC start

GL_BYTES       EQU 6160
GL_TRAIN_BYTES EQU 84

GL_HCOUNT      EQU 8
GL_HEADER      EQU 16
GL_CONFIRMED   EQU 24

GL_ASSERT      EQU 2

.const

gl_probe_train_a LABEL DWORD
    dd 3
    dd GL_ASSERT
    dd 3
    dd 1
    dd 2
    dd 1,3,2
    dd 13 DUP(0)

gl_probe_train_b LABEL DWORD
    dd 3
    dd GL_ASSERT
    dd 3
    dd 2
    dd 1
    dd 2,3,1
    dd 13 DUP(0)

.data

ALIGN 16

gl_probe_model db GL_BYTES DUP(0)

gl_probe_stage  dd 0
gl_probe_result dd 0

.code

print_dword PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov rbx, rcx
    mov ecx, 8
    lea rsi, [rsp+20h]
@@hex_loop:
    dec ecx
    mov edx, ebx
    and edx, 0Fh
    cmp edx, 9
    jbe @@hex_digit
    add edx, 'a' - '0' - 10
@@hex_digit:
    add edx, '0'
    mov BYTE PTR [rsi+rcx], dl
    shr ebx, 4
    test ecx, ecx
    jnz @@hex_loop
    mov BYTE PTR [rsi+8], 13
    mov BYTE PTR [rsi+9], 10

    mov ecx, -11
    call GetStdHandle
    mov rbx, rax
    mov rdx, rsi
    mov r8, 10
    lea r9, [rsp+38h]
    mov QWORD PTR [rsp+20h], 0
    mov QWORD PTR [rsp+28h], 0
    mov rcx, rbx
    call WriteFile

    add rsp, 28h
    pop rbx
    ret
print_dword ENDP

start PROC FRAME

    sub rsp,28h
    .allocstack 28h
    .endprolog

    mov DWORD PTR [gl_probe_stage],1

    lea rcx,gl_probe_model
    mov edx,GL_BYTES
    call gl_init
    mov DWORD PTR [gl_probe_result],eax
    cmp eax,1
    jne probe_fail

    mov DWORD PTR [gl_probe_stage],2
    lea rcx,gl_probe_model
    mov edx,GL_BYTES
    call gl_validate
    mov DWORD PTR [gl_probe_result],eax
    cmp eax,1
    jne probe_fail

    mov DWORD PTR [gl_probe_stage],3
    lea rcx,gl_probe_model
    lea rdx,gl_probe_train_a
    mov r8d,GL_TRAIN_BYTES
    call gl_teach
    mov DWORD PTR [gl_probe_result],eax
    cmp eax,1
    jne probe_fail

    mov DWORD PTR [gl_probe_stage],4
    lea r10,gl_probe_model
    cmp DWORD PTR [r10+GL_HCOUNT],1
    jne probe_fail
    cmp DWORD PTR [r10+GL_HEADER+GL_CONFIRMED],0
    jne probe_fail

    mov DWORD PTR [gl_probe_stage],5
    lea rcx,gl_probe_model
    lea rdx,gl_probe_train_a
    mov r8d,GL_TRAIN_BYTES
    call gl_teach
    mov DWORD PTR [gl_probe_result],eax
    cmp eax,2
    jne probe_fail
    lea r10,gl_probe_model
    cmp DWORD PTR [r10+GL_HCOUNT],1
    jne probe_fail
    cmp DWORD PTR [r10+GL_HEADER+GL_CONFIRMED],0
    jne probe_fail

    mov DWORD PTR [gl_probe_stage],6
    lea rcx,gl_probe_model
    lea rdx,gl_probe_train_b
    mov r8d,GL_TRAIN_BYTES
    call gl_teach
    mov DWORD PTR [gl_probe_result],eax

    ; Print stage 6 result
    mov ebx, eax
    call print_dword

    cmp eax,1
    jne probe_fail

    mov DWORD PTR [gl_probe_stage],7
    lea r10,gl_probe_model
    cmp DWORD PTR [r10+GL_HCOUNT],1
    jne probe_fail_hcount
    cmp DWORD PTR [r10+GL_HEADER+GL_CONFIRMED],1
    jne probe_fail_confirmed

    mov DWORD PTR [gl_probe_stage],8
    lea rcx,gl_probe_model
    mov edx,GL_BYTES
    call gl_validate
    mov DWORD PTR [gl_probe_result],eax
    cmp eax,1
    jne probe_fail

    mov DWORD PTR [gl_probe_stage],9
    xor ecx,ecx
    call ExitProcess

probe_fail_hcount:
    mov ecx, DWORD PTR [r10+GL_HCOUNT]
    mov ebx, ecx
    call print_dword
    mov ecx, 7
    add ecx, 1000
    call ExitProcess

probe_fail_confirmed:
    mov ecx, DWORD PTR [r10+GL_HEADER+GL_CONFIRMED]
    mov ebx, ecx
    call print_dword
    mov ecx, 7
    add ecx, 1000
    call ExitProcess

probe_fail:
    mov ecx,DWORD PTR [gl_probe_stage]
    add ecx,1000
    call ExitProcess

start ENDP

END

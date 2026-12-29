OPTION CASEMAP:NONE

EXTERN gl_init:PROC
EXTERN gl_teach:PROC
EXTERN gl_parse:PROC
EXTERN ExitProcess:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC

PUBLIC start

GL_BYTES       EQU 6160
GL_TRAIN_BYTES EQU 84
GL_PARSE_BYTES EQU 84

GL_HEADER      EQU 16

GL_ASSERT      EQU 2

GL_SLOT_A      EQU 0FFFFFFFFh
GL_SLOT_B      EQU 0FFFFFFFEh

.const

gl_train_a LABEL DWORD
    dd 3
    dd GL_ASSERT
    dd 3
    dd 1
    dd 2
    dd 1,3,2
    dd 13 DUP(0)

gl_train_b LABEL DWORD
    dd 3
    dd GL_ASSERT
    dd 3
    dd 2
    dd 1
    dd 2,3,1
    dd 13 DUP(0)

.data

msg_s1 db "S1",13,10,0
msg_s2 db "S2",13,10,0
msg_s3 db "S3",13,10,0
msg_s4 db "S4",13,10,0
msg_s5 db "S5",13,10,0
msg_s6 db "S6",13,10,0
msg_ok db "OK",13,10,0

ALIGN 16

gl_model db GL_BYTES DUP(0)

.code

print_str PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    sub rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    mov rbx, rcx
    xor ecx, ecx
@@count:
    cmp BYTE PTR [rbx+rcx], 0
    je @@done_count
    inc ecx
    jmp @@count
@@done_count:

    mov rsi, rbx
    mov rdx, rsi
    mov r8, rcx
    lea r9, [rsp+20h]
    mov QWORD PTR [rsp+20h], 0
    mov QWORD PTR [rsp+28h], 0
    mov ecx, -11
    call GetStdHandle
    mov rcx, rax
    call WriteFile

    add rsp, 20h
    pop rsi
    pop rbx
    ret
print_str ENDP

start PROC FRAME

    ; Entry: RSP % 16 = 8
    ; sub rsp, 8 -> RSP % 16 = 0 -> CALL aligned
    sub rsp, 8
    .ALLOCSTACK 8
    .ENDPROLOG

    lea rcx, msg_s1
    call print_str
    lea rcx, gl_model
    mov edx, GL_BYTES
    call gl_init
    cmp eax, 1
    jne fail1

    lea rcx, msg_s2
    call print_str
    lea rcx, gl_model
    lea rdx, gl_train_a
    mov r8d, GL_TRAIN_BYTES
    call gl_teach
    cmp eax, 1
    jne fail2

    lea rcx, msg_s3
    call print_str
    lea rcx, gl_model
    lea rdx, gl_train_b
    mov r8d, GL_TRAIN_BYTES
    call gl_teach
    cmp eax, 1
    jne fail3

    lea rcx, msg_s4
    call print_str

    mov DWORD PTR [rsp+40h+0],   3
    mov DWORD PTR [rsp+40h+4],   0
    mov DWORD PTR [rsp+40h+8],   0
    mov DWORD PTR [rsp+40h+12],  0
    mov DWORD PTR [rsp+40h+16],  0
    mov DWORD PTR [rsp+40h+20],  1
    mov DWORD PTR [rsp+40h+24],  3
    mov DWORD PTR [rsp+40h+28],  2

    lea rcx, gl_model
    lea rdx, [rsp+40h]
    mov r9d, GL_PARSE_BYTES
    lea r8,  [rsp+60h]
    call gl_parse

    lea rcx, msg_s5
    call print_str

    cmp eax, 1
    jne fail4

    cmp DWORD PTR [rsp+60h+0], 2
    jne fail4b
    cmp DWORD PTR [rsp+60h+4], 3
    jne fail4b

    lea rcx, msg_s6
    call print_str

    mov DWORD PTR [rsp+40h+20], 2
    mov DWORD PTR [rsp+40h+24], 3
    mov DWORD PTR [rsp+40h+28], 1

    lea rcx, gl_model
    lea rdx, [rsp+40h]
    mov r9d, GL_PARSE_BYTES
    lea r8, [rsp+60h]
    call gl_parse

    cmp eax, 1
    jne fail5

    cmp DWORD PTR [rsp+60h+0], 2
    jne fail5b
    cmp DWORD PTR [rsp+60h+4], 3
    jne fail5b

    lea rcx, msg_ok
    call print_str
    xor ecx, ecx
    call ExitProcess

fail1:
    mov ecx, 1001
    call ExitProcess
fail2:
    mov ecx, 1002
    call ExitProcess
fail3:
    mov ecx, 1003
    call ExitProcess
fail4:
    mov ecx, 1004
    call ExitProcess
fail4b:
    mov ecx, 1005
    call ExitProcess
fail5:
    mov ecx, 1006
    call ExitProcess
fail5b:
    mov ecx, 1007
    call ExitProcess

start ENDP

END

OPTION CASEMAP:NONE

EXTERN gl_init:PROC
EXTERN gl_teach:PROC
EXTERN ExitProcess:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN gn_init:PROC
EXTERN gn_state_export:PROC
EXTERN gn_state_crc:PROC

PUBLIC start

GL_BYTES       EQU 6160
GNS_BYTES    EQU 212376

.data

msg_gn_init db "gn_init...",13,10,0
msg_gn_save db "gn_save...",13,10,0
msg_ok      db "OK",13,10,0
msg_fail    db "FAIL",13,10,0

ALIGN 16

gn_state   db GNS_BYTES dup(0)

.code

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
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    sub rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    ; Test gn_init
    lea rcx, msg_gn_init
    call print_str
    lea rcx, gn_state
    mov edx, GNS_BYTES
    call gn_init
    cmp eax, 1
    jne fail_init

    lea rcx, msg_gn_save
    call print_str
    lea rcx, gn_state
    mov edx, GNS_BYTES
    call gn_state_export
    cmp eax, 1
    jne fail_save

    lea rcx, msg_ok
    call print_str
    xor ecx, ecx
    call ExitProcess

fail_init:
    lea rcx, msg_fail
    call print_str
    mov ecx, 1
    call ExitProcess

fail_save:
    lea rcx, msg_fail
    call print_str
    mov ecx, 2
    call ExitProcess

start ENDP

END

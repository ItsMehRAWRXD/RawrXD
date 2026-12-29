option casemap:none

EXTERN ExitProcess:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN gl_init:PROC
EXTERN gl_teach:PROC

PUBLIC start

GL_BYTES     EQU 6160
GL_TEACHBYTES EQU 84
GL_ASSERT    EQU 2

.data
msg_before    db "before teach1",13,10,0
msg_after1    db "after teach1 ret=",0
msg_ret_hex   db "00000000",13,10,0
msg_before2   db "before teach2",13,10,0
msg_after2    db "after teach2 ret=",0
msg_crash     db "CRASH in teach2",13,10,0
ret_val     dq 0

.data?
gl_model    db GL_BYTES dup(?)

.code

print_str PROC FRAME
    push rbx
    .PUSHREG rbx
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

    mov rdx, rbx
    mov r8, rcx
    lea r9, [rsp+20h]
    mov QWORD PTR [rsp+20h], 0
    mov QWORD PTR [rsp+28h], 0
    mov ecx, -11
    call GetStdHandle
    mov rcx, rax
    call WriteFile

    add rsp, 20h
    pop rbx
    ret
print_str ENDP

print_eax PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    lea rsi, [msg_ret_hex + 7]
    mov ebx, eax
    mov ecx, 8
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

    mov rbx, rcx
    mov ecx, -11
    call GetStdHandle
    mov rbx, rax
    lea rdx, msg_ret_hex
    mov r8d, 9
    lea r9, [rsp+20h]
    mov QWORD PTR [rsp+20h], 0
    mov QWORD PTR [rsp+28h], 0
    mov rcx, rbx
    call WriteFile

    add rsp, 20h
    pop rbx
    ret
print_eax ENDP

start PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 50h
    .ALLOCSTACK 50h
    .ENDPROLOG

    lea rcx, gl_model
    mov edx, GL_BYTES
    call gl_init

    lea rcx, msg_before
    call print_str

    lea rdx, [rsp+20h]
    mov DWORD PTR [rdx+0],   3
    mov DWORD PTR [rdx+4],   GL_ASSERT
    mov DWORD PTR [rdx+8],   3
    mov DWORD PTR [rdx+12],  1
    mov DWORD PTR [rdx+16],  2
    mov DWORD PTR [rdx+20],  1
    mov DWORD PTR [rdx+24],  3
    mov DWORD PTR [rdx+28],  2

    lea rcx, gl_model
    mov r8d, GL_TEACHBYTES
    call gl_teach

    mov DWORD PTR [ret_val], eax

    lea rcx, msg_after1
    call print_str

    mov eax, DWORD PTR [ret_val]
    call print_eax

    lea rcx, msg_before2
    call print_str

    lea rdx, [rsp+20h]
    mov DWORD PTR [rdx+0],   3
    mov DWORD PTR [rdx+4],   GL_ASSERT
    mov DWORD PTR [rdx+8],   3
    mov DWORD PTR [rdx+12],  2
    mov DWORD PTR [rdx+16],  1
    mov DWORD PTR [rdx+20],  2
    mov DWORD PTR [rdx+24],  3
    mov DWORD PTR [rdx+28],  1

    lea rcx, gl_model
    mov r8d, GL_TEACHBYTES
    call gl_teach

    lea rcx, msg_crash
    call print_str

    xor eax, eax
    mov ecx, eax
    call ExitProcess

start ENDP
END

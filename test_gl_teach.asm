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
GL_MAXSYM    EQU 512

.data
msg_before_teach db "before teach",13,10,0
msg_after_teach  db "after teach",13,10,0
msg_teach2       db "teach2 called",13,10,0
msg_after_teach2 db "after teach2",13,10,0

.data?
gl_model    db GL_BYTES dup(?)

.code

start PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 40h
    .ALLOCSTACK 40h
    .ENDPROLOG

    ; Init model
    lea rcx, gl_model
    mov edx, GL_BYTES
    call gl_init

    ; Print "before teach"
    mov ecx, -11
    call GetStdHandle
    mov rbx, rax
    lea rdx, msg_before_teach
    mov r8d, 13
    lea r9, [rsp+20h]
    mov QWORD PTR [rsp+20h], 0
    mov QWORD PTR [rsp+28h], 0
    mov rcx, rbx
    call WriteFile

    ; Build first training record: "iris sees moss" = [1,3,2]
    ; GL_TN=0, GL_TI=4, GL_TP=8, GL_TA=12, GL_TB=16, GL_TTOK=20
    lea rdx, [rsp+50h]       ; training record
    mov DWORD PTR [rdx+0],   3        ; token_count
    mov DWORD PTR [rdx+4],   GL_ASSERT ; intent
    mov DWORD PTR [rdx+8],   3        ; predicate
    mov DWORD PTR [rdx+12],  1        ; subject (iris)
    mov DWORD PTR [rdx+16],  2        ; object (moss)
    mov DWORD PTR [rdx+20],  1        ; token[0]
    mov DWORD PTR [rdx+24],  3        ; token[1]
    mov DWORD PTR [rdx+28],  2        ; token[2]

    ; Call gl_teach
    lea rcx, gl_model
    mov r8d, GL_TEACHBYTES
    call gl_teach

    ; Print "after teach"
    mov ecx, -11
    call GetStdHandle
    mov rbx, rax
    lea rdx, msg_after_teach
    mov r8d, 13
    lea r9, [rsp+20h]
    mov QWORD PTR [rsp+20h], 0
    mov QWORD PTR [rsp+28h], 0
    mov rcx, rbx
    call WriteFile

    ; Build second training record: "moss sees iris" = [2,3,1]
    lea rdx, [rsp+50h]
    mov DWORD PTR [rdx+0],   3        ; token_count
    mov DWORD PTR [rdx+4],   GL_ASSERT ; intent
    mov DWORD PTR [rdx+8],   3        ; predicate
    mov DWORD PTR [rdx+12],  2        ; subject (moss)
    mov DWORD PTR [rdx+16],  1        ; object (iris)
    mov DWORD PTR [rdx+20],  2        ; token[0]
    mov DWORD PTR [rdx+24],  3        ; token[1]
    mov DWORD PTR [rdx+28],  1        ; token[2]

    ; Print "teach2 called"
    mov ecx, -11
    call GetStdHandle
    mov rbx, rax
    lea rdx, msg_teach2
    mov r8d, 13
    lea r9, [rsp+20h]
    mov QWORD PTR [rsp+20h], 0
    mov QWORD PTR [rsp+28h], 0
    mov rcx, rbx
    call WriteFile

    ; Call gl_teach again (this is where the defect should show)
    lea rcx, gl_model
    mov r8d, GL_TEACHBYTES
    call gl_teach

    ; Print "after teach2"
    mov ecx, -11
    call GetStdHandle
    mov rbx, rax
    lea rdx, msg_after_teach2
    mov r8d, 14
    lea r9, [rsp+20h]
    mov QWORD PTR [rsp+20h], 0
    mov QWORD PTR [rsp+28h], 0
    mov rcx, rbx
    call WriteFile

    xor eax, eax
    mov ecx, eax
    call ExitProcess

start ENDP
END

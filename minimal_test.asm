option casemap:none

EXTERN ExitProcess:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC

PUBLIC start

.data
msg_test db "MINIMAL TEST OK",13,10,0

.code

start PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 30h
    .ALLOCSTACK 30h
    .ENDPROLOG

    mov ecx, -11
    call GetStdHandle
    mov rbx, rax
    
    lea rdx, msg_test      ; lpBuffer
    mov r8d, 15            ; nBytes
    lea r9, [rsp+20h]      ; lpNumberOfBytesWritten
    mov QWORD PTR [rsp+20h], 0
    mov QWORD PTR [rsp+28h], 0  ; lpOverlapped = NULL
    mov rcx, rbx           ; hFile
    call WriteFile
    
    xor eax, eax
    mov ecx, eax
    call ExitProcess

start ENDP
END

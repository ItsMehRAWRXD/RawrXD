OPTION CASEMAP:NONE

EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC

PUBLIC PrintA

.CODE
PrintA PROC
    push    rbx
    push    rsi
    push    rdi
    push    r12
    
    mov     r12, rcx
    mov     rsi, rdx
    
    xor     rax, rax
strlen_loop:
    cmp     byte ptr [rsi+rax], 0
    je      strlen_done
    inc     rax
    jmp     strlen_loop
strlen_done:
    mov     rdx, rsi        ; RDX = lpBuffer (string pointer)
    
    sub     rsp, 38h
    mov     rcx, r12        ; RCX = hFile
    mov     r8, rax         ; R8 = nNumberOfBytesToWrite
    lea     r9, [rsp+20h]   ; R9 = lpNumberOfBytesWritten
    mov     qword ptr [rsp+20h], 0  ; lpNumberOfBytesWritten = 0
    mov     qword ptr [rsp+28h], 0  ; lpOverlapped = NULL
    call    WriteFile
    add     rsp, 38h
    
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
PrintA ENDP

END
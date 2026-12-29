; Hello World Test Program
; Demonstrates basic MASM compilation

.data
    message db 'Hello from MASM!', 13, 10, 0

.code
    extern ExitProcess
    extern GetStdHandle
    extern WriteFile

main proc
    ; Get stdout
    mov rcx, -11
    call GetStdHandle
    mov rbx, rax
    
    ; Write message
    mov rcx, rbx
    lea rdx, [message]
    mov r8, 18
    sub rsp, 40
    lea r9, [rsp+32]
    mov qword ptr [rsp+32], 0
    call WriteFile
    add rsp, 40
    
    ; Exit
    xor rcx, rcx
    call ExitProcess
main endp

end main

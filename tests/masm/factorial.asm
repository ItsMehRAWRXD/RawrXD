; Factorial Calculation Test
; Tests arithmetic and procedure calls

.data
    result dq 0

.code
    extern ExitProcess

factorial proc
    cmp rcx, 1
    jle .base
    
    push rcx
    dec rcx
    call factorial
    pop rcx
    imul rax, rcx
    ret
    
.base:
    mov rax, 1
    ret
factorial endp

main proc
    mov rcx, 10
    call factorial
    mov [result], rax
    
    xor rcx, rcx
    call ExitProcess
main endp

end main

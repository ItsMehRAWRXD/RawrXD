OPTION CASEMAP:NONE

; RCX=target, RDX=a1, R8=a2, R9=a3, [rsp+28h]=a4
; Returns target EAX and writes guard flags to the caller record.
.code
PUBLIC GenesisGuardedInvoke
GenesisGuardedInvoke PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    push r12
    .PUSHREG r12
    push r13
    .PUSHREG r13
    push r14
    .PUSHREG r14
    push r15
    .PUSHREG r15
    sub rsp, 48h
    .ALLOCSTACK 48h
    .ENDPROLOG
    test rcx,rcx
    jz short ggi_invalid
    mov r10,rcx
    mov r11,[rsp+0A8h]
    mov [rsp+20h],r11
    mov rcx,rdx
    mov rdx,r8
    mov r8,r9
    mov r9,r11
    call r10
    mov r11,[rsp+20h]
    cmp r11,[rsp+0A8h]
    jne short ggi_stack_fail
    jmp short ggi_done
ggi_invalid:
    mov eax,0FFFFFFFFh
    jmp short ggi_done
ggi_stack_fail:
    mov eax,0FFFFFFFEh
ggi_done:
    add rsp,48h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
GenesisGuardedInvoke ENDP
END

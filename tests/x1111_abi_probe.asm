; Calls a kernel with sentinel values in every callee-saved register.
; uint64_t X1111AbiProbe(void* fn, const uint64_t args[6], uint64_t* result)
; Returns a bit mask of the registers the kernel changed.
OPTION CASEMAP:NONE
PUBLIC X1111AbiProbe
.code

SEED MACRO reg,n
    mov reg,5A5A0000A5A50000h+n
ENDM

VERIFY MACRO reg,n
    mov rax,5A5A0000A5A50000h+n
    cmp reg,rax
    je @F
    or r10,1 SHL n
@@:
ENDM

SEEDX MACRO reg,n
    mov rax,3C3C0000C3C30000h+n
    movq reg,rax
    punpcklqdq reg,reg
ENDM

VERIFYX MACRO reg,n
    mov rax,3C3C0000C3C30000h+n
    movq r11,reg
    cmp r11,rax
    jne @F
    movdqa xmm0,reg
    psrldq xmm0,8
    movq r11,xmm0
    cmp r11,rax
    je done&n
@@:
    or r10,1 SHL n
done&n:
ENDM

; 8 pushes + 0F8h keeps RSP aligned. [0..37h] args, [40h] result*, [50h..0EFh] xmm.
X1111AbiProbe PROC FRAME
    push rbx
    .PUSHREG rbx
    push rbp
    .PUSHREG rbp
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
    sub rsp,0F8h
    .ALLOCSTACK 0F8h
    movdqa xmmword ptr [rsp+50h],xmm6
    .SAVEXMM128 xmm6,50h
    movdqa xmmword ptr [rsp+60h],xmm7
    .SAVEXMM128 xmm7,60h
    movdqa xmmword ptr [rsp+70h],xmm8
    .SAVEXMM128 xmm8,70h
    movdqa xmmword ptr [rsp+80h],xmm9
    .SAVEXMM128 xmm9,80h
    movdqa xmmword ptr [rsp+90h],xmm10
    .SAVEXMM128 xmm10,90h
    movdqa xmmword ptr [rsp+0A0h],xmm11
    .SAVEXMM128 xmm11,0A0h
    movdqa xmmword ptr [rsp+0B0h],xmm12
    .SAVEXMM128 xmm12,0B0h
    movdqa xmmword ptr [rsp+0C0h],xmm13
    .SAVEXMM128 xmm13,0C0h
    movdqa xmmword ptr [rsp+0D0h],xmm14
    .SAVEXMM128 xmm14,0D0h
    movdqa xmmword ptr [rsp+0E0h],xmm15
    .SAVEXMM128 xmm15,0E0h
    .ENDPROLOG

    mov qword ptr [rsp+40h],r8
    mov r11,rcx
    mov r10,rdx
    mov rax,qword ptr [r10+32]
    mov qword ptr [rsp+20h],rax
    mov rax,qword ptr [r10+40]
    mov qword ptr [rsp+28h],rax
    mov rcx,qword ptr [r10]
    mov rdx,qword ptr [r10+8]
    mov r8,qword ptr [r10+16]
    mov r9,qword ptr [r10+24]
    SEED rbx,0
    SEED rbp,1
    SEED rsi,2
    SEED rdi,3
    SEED r12,4
    SEED r13,5
    SEED r14,6
    SEED r15,7
    SEEDX xmm6,8
    SEEDX xmm7,9
    SEEDX xmm8,10
    SEEDX xmm9,11
    SEEDX xmm10,12
    SEEDX xmm11,13
    SEEDX xmm12,14
    SEEDX xmm13,15
    SEEDX xmm14,16
    SEEDX xmm15,17
    call r11
    mov r11,qword ptr [rsp+40h]
    mov eax,eax
    mov qword ptr [r11],rax
    xor r10d,r10d
    VERIFY rbx,0
    VERIFY rbp,1
    VERIFY rsi,2
    VERIFY rdi,3
    VERIFY r12,4
    VERIFY r13,5
    VERIFY r14,6
    VERIFY r15,7
    VERIFYX xmm6,8
    VERIFYX xmm7,9
    VERIFYX xmm8,10
    VERIFYX xmm9,11
    VERIFYX xmm10,12
    VERIFYX xmm11,13
    VERIFYX xmm12,14
    VERIFYX xmm13,15
    VERIFYX xmm14,16
    VERIFYX xmm15,17
    mov rax,r10
    movdqa xmm6,xmmword ptr [rsp+50h]
    movdqa xmm7,xmmword ptr [rsp+60h]
    movdqa xmm8,xmmword ptr [rsp+70h]
    movdqa xmm9,xmmword ptr [rsp+80h]
    movdqa xmm10,xmmword ptr [rsp+90h]
    movdqa xmm11,xmmword ptr [rsp+0A0h]
    movdqa xmm12,xmmword ptr [rsp+0B0h]
    movdqa xmm13,xmmword ptr [rsp+0C0h]
    movdqa xmm14,xmmword ptr [rsp+0D0h]
    movdqa xmm15,xmmword ptr [rsp+0E0h]
    add rsp,0F8h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    ret
X1111AbiProbe ENDP
END

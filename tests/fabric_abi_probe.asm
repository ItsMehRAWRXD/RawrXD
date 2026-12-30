; Calls a four-argument function with sentinel values in every nonvolatile
; register and returns a bitmask of registers the callee changed.
; uint32 FabricAbiProbe(void* fn, uint64 a, uint64 b, uint64 c, uint64 d)

.code
PUBLIC FabricAbiProbe
FabricAbiProbe PROC FRAME
    push    rbx
    .pushreg rbx
    push    rbp
    .pushreg rbp
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    push    r14
    .pushreg r14
    push    r15
    .pushreg r15
    sub     rsp, 0D8h
    .allocstack 0D8h
    vmovups XMMWORD PTR [rsp+30h], xmm6
    vmovups XMMWORD PTR [rsp+40h], xmm7
    vmovups XMMWORD PTR [rsp+50h], xmm8
    vmovups XMMWORD PTR [rsp+60h], xmm9
    vmovups XMMWORD PTR [rsp+70h], xmm10
    vmovups XMMWORD PTR [rsp+80h], xmm11
    vmovups XMMWORD PTR [rsp+90h], xmm12
    vmovups XMMWORD PTR [rsp+0A0h], xmm13
    vmovups XMMWORD PTR [rsp+0B0h], xmm14
    vmovups XMMWORD PTR [rsp+0C0h], xmm15
    .endprolog

    mov     rax, rcx
    mov     rcx, rdx
    mov     rdx, r8
    mov     r8, r9
    mov     r9, QWORD PTR [rsp+0D8h+40h+28h]
    vmovq   xmm2, r8
    mov     rbx, 1111111111111111h
    mov     rbp, rbx
    mov     rsi, rbx
    mov     rdi, rbx
    mov     r12, rbx
    mov     r13, rbx
    mov     r14, rbx
    mov     r15, rbx
    vpcmpeqd xmm6, xmm6, xmm6
    vmovdqa xmm7, xmm6
    vmovdqa xmm8, xmm6
    vmovdqa xmm9, xmm6
    vmovdqa xmm10, xmm6
    vmovdqa xmm11, xmm6
    vmovdqa xmm12, xmm6
    vmovdqa xmm13, xmm6
    vmovdqa xmm14, xmm6
    vmovdqa xmm15, xmm6
    call    rax

    xor     eax, eax
    mov     rcx, 1111111111111111h
    IRP r, <rbx,rbp,rsi,rdi,r12,r13,r14,r15>
        cmp     r, rcx
        setne   dl
        movzx   edx, dl
        shl     eax, 1
        or      eax, edx
    ENDM
    vpcmpeqd xmm0, xmm0, xmm0
    IRP x, <xmm6,xmm7,xmm8,xmm9,xmm10>
        vpcmpeqb xmm1, x, xmm0
        vpmovmskb edx, xmm1
        cmp     edx, 0FFFFh
        setne   dl
        movzx   edx, dl
        shl     eax, 1
        or      eax, edx
    ENDM
    IRP x, <xmm11,xmm12,xmm13,xmm14,xmm15>
        vpcmpeqb xmm1, x, xmm0
        vpmovmskb edx, xmm1
        cmp     edx, 0FFFFh
        setne   dl
        movzx   edx, dl
        shl     eax, 1
        or      eax, edx
    ENDM

    vmovups xmm6, XMMWORD PTR [rsp+30h]
    vmovups xmm7, XMMWORD PTR [rsp+40h]
    vmovups xmm8, XMMWORD PTR [rsp+50h]
    vmovups xmm9, XMMWORD PTR [rsp+60h]
    vmovups xmm10, XMMWORD PTR [rsp+70h]
    vmovups xmm11, XMMWORD PTR [rsp+80h]
    vmovups xmm12, XMMWORD PTR [rsp+90h]
    vmovups xmm13, XMMWORD PTR [rsp+0A0h]
    vmovups xmm14, XMMWORD PTR [rsp+0B0h]
    vmovups xmm15, XMMWORD PTR [rsp+0C0h]
    add     rsp, 0D8h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbp
    pop     rbx
    ret
FabricAbiProbe ENDP
END

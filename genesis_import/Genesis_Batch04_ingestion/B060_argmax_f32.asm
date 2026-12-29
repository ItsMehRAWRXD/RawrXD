OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B060_argmax_f32
Genesis_B060_argmax_f32 PROC
    mov rax,-1
    test rdx,rdx
    jz done
    xor eax,eax
    movss xmm0,dword ptr [rcx]
    mov r8d,1
again:
    cmp r8,rdx
    jae done
    movss xmm1,dword ptr [rcx+r8*4]
    ucomiss xmm1,xmm0
    jbe nextitem
    movaps xmm0,xmm1
    mov rax,r8
nextitem:
    inc r8
    jmp again
done:
    ret
Genesis_B060_argmax_f32 ENDP
END

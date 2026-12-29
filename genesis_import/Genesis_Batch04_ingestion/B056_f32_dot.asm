OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B056_f32_dot
Genesis_B056_f32_dot PROC
    xorps xmm0,xmm0
    xor eax,eax
    test r8,r8
    jz done
again:
    movss xmm1,dword ptr [rcx+rax*4]
    mulss xmm1,dword ptr [rdx+rax*4]
    addss xmm0,xmm1
    inc rax
    cmp rax,r8
    jb again
done:
    ret
Genesis_B056_f32_dot ENDP
END

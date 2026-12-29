OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B057_f32_energy
Genesis_B057_f32_energy PROC
    xorps xmm0,xmm0
    xor eax,eax
    test rdx,rdx
    jz done
again:
    movss xmm1,dword ptr [rcx+rax*4]
    mulss xmm1,xmm1
    addss xmm0,xmm1
    inc rax
    cmp rax,rdx
    jb again
done:
    ret
Genesis_B057_f32_energy ENDP
END

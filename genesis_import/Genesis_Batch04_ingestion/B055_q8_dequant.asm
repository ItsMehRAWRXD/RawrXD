OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B055_q8_dequant
Genesis_B055_q8_dequant PROC
    xor eax,eax
    test r8,r8
    jz done
again:
    movsx r9d,byte ptr [rcx+rax]
    cvtsi2ss xmm0,r9d
    mulss xmm0,xmm3
    movss dword ptr [rdx+rax*4],xmm0
    inc rax
    cmp rax,r8
    jb again
done:
    ret
Genesis_B055_q8_dequant ENDP
END

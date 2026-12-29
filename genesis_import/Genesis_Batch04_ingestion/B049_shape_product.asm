OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B049_shape_product
Genesis_B049_shape_product PROC
    mov eax,1
    mov r8,rdx
    test r8,r8
    jz done
again:
    mul qword ptr [rcx]
    test rdx,rdx
    jnz bad
    add rcx,8
    dec r8
    jnz again
    jmp done
bad:
    xor eax,eax
done:
    ret
Genesis_B049_shape_product ENDP
END

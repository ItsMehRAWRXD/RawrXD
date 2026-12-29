OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B050_tensor_bytes
Genesis_B050_tensor_bytes PROC
    mov rax,rcx
    mul rdx
    test rdx,rdx
    jz done
    xor eax,eax
done:
    ret
Genesis_B050_tensor_bytes ENDP
END

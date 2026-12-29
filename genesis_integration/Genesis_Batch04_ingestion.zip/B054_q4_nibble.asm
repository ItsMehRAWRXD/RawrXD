OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B054_q4_nibble
Genesis_B054_q4_nibble PROC
    mov eax,-128
    cmp edx,1
    ja done
    mov eax,ecx
    test edx,edx
    jz lowpart
    shr eax,4
lowpart:
    and eax,15
    sub eax,8
done:
    ret
Genesis_B054_q4_nibble ENDP
END

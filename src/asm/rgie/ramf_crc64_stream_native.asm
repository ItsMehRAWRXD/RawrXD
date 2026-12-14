OPTION CASEMAP:NONE
PUBLIC Genesis_RamfCrc64StreamInit, Genesis_RamfCrc64StreamUpdate, Genesis_RamfCrc64StreamFinal
.CODE
Genesis_RamfCrc64StreamInit PROC
    test rcx,rcx
    jz  crci_bad
    mov rax,0FFFFFFFFFFFFFFFFh
    mov QWORD PTR [rcx],rax
    xor eax,eax
    ret
crci_bad:
    mov eax,1
    ret
Genesis_RamfCrc64StreamInit ENDP
Genesis_RamfCrc64StreamUpdate PROC
    test rcx,rcx
    jz crcu_bad
    test rdx,rdx
    jnz crcu_loop
    xor eax,eax
    ret
crcu_loop:
    movzx eax,BYTE PTR [rdx]
    xor rax,QWORD PTR [rcx]
    mov r9d,8
crcu_bits:
    mov r10,rax
    and r10,1
    neg r10
    shr rax,1
    mov r11,0C96C5795D7870F42h
    and r10,r11
    xor rax,r10
    dec r9d
    jnz crcu_bits
    mov QWORD PTR [rcx],rax
    inc rdx
    dec r8
    jnz crcu_loop
    xor eax,eax
    ret
crcu_bad:
    mov eax,1
    ret
Genesis_RamfCrc64StreamUpdate ENDP
Genesis_RamfCrc64StreamFinal PROC
    test rcx,rcx
    jz crcf_bad
    mov rax,QWORD PTR [rcx]
    not rax
    ret
crcf_bad:
    xor eax,eax
    ret
Genesis_RamfCrc64StreamFinal ENDP
END

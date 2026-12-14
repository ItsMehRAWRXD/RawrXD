OPTION CASEMAP:NONE
.CODE
PUBLIC Genesis_RamfCrc64XzNative

; RCX=data, RDX=length -> RAX=CRC64/XZ.
Genesis_RamfCrc64XzNative PROC FRAME
    push r12
    .pushreg r12
    .endprolog
    mov r8,rcx
    mov r9,rdx
    mov rax,0FFFFFFFFFFFFFFFFh
    mov r12,0C96C5795D7870F42h
crc_byte:
    test r9,r9
    jz crc_done
    movzx edx,BYTE PTR [r8]
    xor rax,rdx
    mov ecx,8
crc_bit:
    mov rdx,rax
    and edx,1
    neg rdx
    shr rax,1
    test rdx,rdx
    jz crc_next_bit
    xor rax,r12
crc_next_bit:
    dec ecx
    jnz crc_bit
    inc r8
    dec r9
    jmp crc_byte
crc_done:
    not rax
    pop r12
    ret
Genesis_RamfCrc64XzNative ENDP
END

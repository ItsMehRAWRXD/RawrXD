option casemap:none

.code
PUBLIC GB_FileCRC
GB_FileCRC PROC
    mov rax,-1
    mov r10,0C96C5795D7870F42h
    xor r8d,r8d
nextbyte:
    cmp r8,rdx
    jae done
    xor r9d,r9d
    cmp r8,40
    jb readbyte
    cmp r8,48
    jb mix
readbyte:
    movzx r9d,byte ptr [rcx+r8]
mix:
    xor rax,r9
    mov r11d,8
bitloop:
    shr rax,1
    jnc skipxor
    xor rax,r10
skipxor:
    dec r11d
    jnz bitloop
    inc r8
    jmp nextbyte
done:
    not rax
    ret
GB_FileCRC ENDP

END

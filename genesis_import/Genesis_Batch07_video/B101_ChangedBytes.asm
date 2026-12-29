OPTION CASEMAP:NONE
.code
PUBLIC G7_ChangedBytes
G7_ChangedBytes PROC
xor eax,eax
test r8,r8
jz done
again: mov r9b,[rcx]
cmp r9b,[rdx]
setne r10b
movzx r10,r10b
add rax,r10
inc rcx
inc rdx
dec r8
jnz again
done: ret
G7_ChangedBytes ENDP
END

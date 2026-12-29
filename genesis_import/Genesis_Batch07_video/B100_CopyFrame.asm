OPTION CASEMAP:NONE
.code
PUBLIC G7_CopyFrame
G7_CopyFrame PROC
xor eax,eax
cmp r8,r9
ja done
test r8,r8
jz ok
test rcx,rcx
jz done
test rdx,rdx
jz done
again: mov r10b,[rdx]
mov [rcx],r10b
inc rcx
inc rdx
dec r8
jnz again
ok: mov eax,1
done: ret
G7_CopyFrame ENDP
END

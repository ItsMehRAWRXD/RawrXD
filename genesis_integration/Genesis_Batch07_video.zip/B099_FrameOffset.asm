OPTION CASEMAP:NONE
.code
PUBLIC G7_FrameOffset
G7_FrameOffset PROC
test rdx,rdx
jz bad
mov r9,rdx
mov rax,rcx
mul rdx
test rdx,rdx
jnz bad
mov r10,rax
add r10,r9
jc bad
cmp r10,r8
ja bad
ret
bad: mov rax,-1
ret
G7_FrameOffset ENDP
END

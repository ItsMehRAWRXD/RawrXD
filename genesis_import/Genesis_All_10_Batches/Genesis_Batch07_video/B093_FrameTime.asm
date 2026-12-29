OPTION CASEMAP:NONE
.code
PUBLIC G7_FrameTime
G7_FrameTime PROC
test rdx,rdx
jz bad
mov r8,rdx
mov rax,rcx
mov ecx,1000
mul rcx
test rdx,rdx
jnz bad
div r8
ret
bad: mov rax,-1
ret
G7_FrameTime ENDP
END

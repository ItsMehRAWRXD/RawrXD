OPTION CASEMAP:NONE
.code
PUBLIC G7_FrameCount
G7_FrameCount PROC
mov rax,rcx
mul rdx
test rdx,rdx
jnz bad
mov ecx,1000
div rcx
ret
bad: mov rax,-1
ret
G7_FrameCount ENDP
END

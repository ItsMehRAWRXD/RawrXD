OPTION CASEMAP:NONE
.code
PUBLIC G7_FrameBytes
G7_FrameBytes PROC
mov rax,rcx
mul rdx
test rdx,rdx
jnz bad
mov rdx,4
mul rdx
test rdx,rdx
jnz bad
ret
bad: xor eax,eax
ret
G7_FrameBytes ENDP
END

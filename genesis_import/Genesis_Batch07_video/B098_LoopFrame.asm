OPTION CASEMAP:NONE
.code
PUBLIC G7_LoopFrame
G7_LoopFrame PROC
test rdx,rdx
jz bad
mov r8,rdx
mov rax,rcx
xor edx,edx
div r8
mov rax,rdx
ret
bad: mov rax,-1
ret
G7_LoopFrame ENDP
END

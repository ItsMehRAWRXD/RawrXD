OPTION CASEMAP:NONE
.code
PUBLIC G7_ChunkBytes
G7_ChunkBytes PROC
mov rax,rcx
and ecx,1
add rax,rcx
jc bad
add rax,8
jc bad
ret
bad: mov rax,-1
ret
G7_ChunkBytes ENDP
END

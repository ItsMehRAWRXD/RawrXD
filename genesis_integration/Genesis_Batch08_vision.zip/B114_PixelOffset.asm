; ECX x, EDX y, R8D width, R9D height -> RAX BGRA offset or -1; tightly packed
.code
PUBLIC B114_PixelOffset
B114_PixelOffset PROC
cmp ecx,r8d
jae bad
cmp edx,r9d
jae bad
mov eax,edx
mov r8d,r8d
mul r8
mov ecx,ecx
add rax,rcx
jc bad
mov r10,3FFFFFFFFFFFFFFFh
cmp rax,r10
ja bad
shl rax,2
ret
bad:
mov rax,-1
ret
B114_PixelOffset ENDP
END

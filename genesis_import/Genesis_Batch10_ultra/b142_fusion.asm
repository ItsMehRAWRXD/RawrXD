OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B142_fusion
Genesis_B142_fusion PROC
cmp ecx,65535
ja bad
cmp edx,65535
ja bad
cmp r8d,256
ja bad
imul ecx,r8d
mov eax,256
sub eax,r8d
imul eax,edx
add eax,ecx
shr eax,8
ret
bad:
mov eax,-1
ret
Genesis_B142_fusion ENDP
END

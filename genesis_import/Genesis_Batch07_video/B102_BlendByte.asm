OPTION CASEMAP:NONE
.code
PUBLIC G7_BlendByte
G7_BlendByte PROC
mov eax,255
sub eax,r8d
imul eax,ecx
imul edx,r8d
add eax,edx
add eax,127
xor edx,edx
mov ecx,255
div ecx
ret
G7_BlendByte ENDP
END

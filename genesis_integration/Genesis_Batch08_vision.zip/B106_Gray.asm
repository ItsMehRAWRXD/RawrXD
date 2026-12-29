; ECX packed BGRA -> EAX luminance (integer BT.601 approximation)
.code
PUBLIC B106_Gray
B106_Gray PROC
mov eax,ecx
and eax,255
imul eax,29
mov edx,ecx
shr edx,8
and edx,255
imul edx,150
add eax,edx
shr ecx,16
and ecx,255
imul ecx,77
add eax,ecx
add eax,128
shr eax,8
ret
B106_Gray ENDP
END

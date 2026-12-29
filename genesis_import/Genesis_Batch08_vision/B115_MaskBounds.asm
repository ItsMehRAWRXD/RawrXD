; RCX mask, EDX width, R8D height, R9 output 4 DWORDs xmin,ymin,xmax,ymax; EAX 1 found, 0 empty; inclusive
.code
PUBLIC B115_MaskBounds
B115_MaskBounds PROC
test edx,edx
jz empty
test r8d,r8d
jz empty
mov dword ptr [r9],-1
mov dword ptr [r9+4],-1
mov dword ptr [r9+8],0
mov dword ptr [r9+12],0
xor r10d,r10d
rowloop:
xor r11d,r11d
colloop:
cmp byte ptr [rcx],0
je nextpixel
cmp r11d,[r9]
jae skipminx
mov [r9],r11d
skipminx:
cmp r10d,[r9+4]
jae skipminy
mov [r9+4],r10d
skipminy:
cmp r11d,[r9+8]
jbe skipmaxx
mov [r9+8],r11d
skipmaxx:
mov [r9+12],r10d
nextpixel:
inc rcx
inc r11d
cmp r11d,edx
jb colloop
inc r10d
cmp r10d,r8d
jb rowloop
xor eax,eax
cmp dword ptr [r9],-1
setne al
ret
empty:
xor eax,eax
ret
B115_MaskBounds ENDP
END

OPTION CASEMAP:NONE
; ECX and EDX unsigned 8-bit samples, R8D weight 0..256; EAX blended sample.
.code
PUBLIC Genesis_GA054_frame_blend
Genesis_GA054_frame_blend PROC
mov eax,256
sub eax,r8d
imul eax,ecx
imul edx,r8d
add eax,edx
shr eax,8
ret
Genesis_GA054_frame_blend ENDP
END

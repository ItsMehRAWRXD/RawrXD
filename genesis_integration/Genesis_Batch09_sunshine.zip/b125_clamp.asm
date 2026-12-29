; Signed integer clamp: ECX=value, EDX=min, R8D=max; EAX=result; min<=max required.
OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B125_clamp
Genesis_B125_clamp PROC
mov eax,ecx
cmp eax,edx
cmovl eax,edx
cmp eax,r8d
cmovg eax,r8d
ret
Genesis_B125_clamp ENDP
END

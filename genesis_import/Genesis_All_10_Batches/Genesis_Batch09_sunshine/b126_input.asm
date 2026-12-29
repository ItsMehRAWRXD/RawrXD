; Input transition: ECX=previous mask, EDX=current mask; EAX=newly pressed bits.
OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B126_input
Genesis_B126_input PROC
mov eax,ecx
not eax
and eax,edx
ret
Genesis_B126_input ENDP
END

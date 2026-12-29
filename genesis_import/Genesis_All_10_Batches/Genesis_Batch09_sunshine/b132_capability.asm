; Capability mask: RCX=available, RDX=required; EAX=boolean.
OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B132_capability
Genesis_B132_capability PROC
and rcx,rdx
xor eax,eax
cmp rcx,rdx
sete al
ret
Genesis_B132_capability ENDP
END

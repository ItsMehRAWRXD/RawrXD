OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA034_compose_masks
; RCX available mask, RDX first requirement, R8 second requirement; EAX boolean
Genesis_GA034_compose_masks PROC
or rdx,r8
and rcx,rdx
xor eax,eax
cmp rcx,rdx
sete al
ret
Genesis_GA034_compose_masks ENDP
END

OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA043_permission_check
; RCX granted capability mask, RDX requested mask; EAX boolean; does not execute tools
Genesis_GA043_permission_check PROC
and rcx,rdx
xor eax,eax
cmp rcx,rdx
sete al
ret
Genesis_GA043_permission_check ENDP
END

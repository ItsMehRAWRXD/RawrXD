OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA045_acceptance
; RCX required mask, RDX observed mask; RAX missing mask
Genesis_GA045_acceptance PROC
not rdx
mov rax,rcx
and rax,rdx
ret
Genesis_GA045_acceptance ENDP
END

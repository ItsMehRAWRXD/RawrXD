OPTION CASEMAP:NONE
; RCX required mask, RDX observed mask; RAX missing bits.
.code
PUBLIC Genesis_GA060_acceptance
Genesis_GA060_acceptance PROC
mov rax,rdx
not rax
and rax,rcx
ret
Genesis_GA060_acceptance ENDP
END

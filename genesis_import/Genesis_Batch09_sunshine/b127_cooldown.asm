; Cooldown: RCX=remaining ticks, RDX=elapsed; RAX=saturating remainder.
OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B127_cooldown
Genesis_B127_cooldown PROC
xor eax,eax
sub rcx,rdx
cmovae rax,rcx
ret
Genesis_B127_cooldown ENDP
END

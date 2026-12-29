OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA061_context
Genesis_GA061_context PROC
 xor eax,eax
 cmp qword ptr [rcx],1
 jne done
 cmp [rcx+8],rdx
 sete al
 done: ret
Genesis_GA061_context ENDP
END

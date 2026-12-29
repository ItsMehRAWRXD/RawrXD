OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA065_retention
Genesis_GA065_retention PROC
 xor eax,eax
 cmp rdx,rcx
 ja done
 sub rcx,rdx
 cmp r8,rcx
 setbe al
 done: ret
Genesis_GA065_retention ENDP
END

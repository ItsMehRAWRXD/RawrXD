OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B6_ClampU8
Genesis_B6_ClampU8 PROC
 xor eax,eax
 test ecx,ecx
 js done
 mov eax,255
 cmp ecx,eax
 cmovle eax,ecx
 done: ret
Genesis_B6_ClampU8 ENDP
END

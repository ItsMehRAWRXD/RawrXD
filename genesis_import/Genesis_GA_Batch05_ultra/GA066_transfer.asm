OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA066_transfer
Genesis_GA066_transfer PROC
 and rcx,rdx
 xor eax,eax
 scan: test rcx,rcx
 jz done
 lea rdx,[rcx-1]
 and rcx,rdx
 inc eax
 jmp scan
 done: ret
Genesis_GA066_transfer ENDP
END

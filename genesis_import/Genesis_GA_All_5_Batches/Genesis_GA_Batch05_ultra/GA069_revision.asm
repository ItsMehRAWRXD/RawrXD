OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA069_revision
Genesis_GA069_revision PROC
 xor eax,eax
 test r8d,r8d
 jz done
 cmp r8d,r9d
 jne done
 cmp ecx,r8d
 ja done
 cmp edx,ecx
 setb al
 done: ret
Genesis_GA069_revision ENDP
END

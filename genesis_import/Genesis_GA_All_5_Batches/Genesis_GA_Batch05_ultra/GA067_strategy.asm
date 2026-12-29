OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA067_strategy
Genesis_GA067_strategy PROC
 mov eax,-1
 test edx,edx
 jz done
 xor eax,eax
 mov r8d,[rcx]
 mov r9d,1
 scan: cmp r9d,edx
 jae done
 mov r10d,[rcx+r9*4]
 cmp r10d,r8d
 jle nextitem
 mov r8d,r10d
 mov eax,r9d
 nextitem: inc r9d
 jmp scan
 done: ret
Genesis_GA067_strategy ENDP
END

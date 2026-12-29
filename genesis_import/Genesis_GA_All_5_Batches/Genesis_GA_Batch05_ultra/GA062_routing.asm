OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA062_routing
Genesis_GA062_routing PROC
 xor eax,eax
 scan: cmp eax,edx
 jae miss
 mov r9,[rcx+rax*8]
 and r9,r8
 cmp r9,r8
 je done
 inc eax
 jmp scan
 miss: mov eax,-1
 done: ret
Genesis_GA062_routing ENDP
END

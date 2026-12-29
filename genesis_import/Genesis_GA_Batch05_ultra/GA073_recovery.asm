OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA073_recovery
Genesis_GA073_recovery PROC
 xor r9d,r9d
 scan: cmp r9,r8
 jae equalval
 mov al,[rcx+r9]
 cmp al,[rdx+r9]
 jne bad
 inc r9
 jmp scan
 equalval: mov eax,1
 ret
 bad: xor eax,eax
 ret
Genesis_GA073_recovery ENDP
END

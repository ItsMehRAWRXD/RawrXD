OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA010_clarification_gate
Genesis_GA010_clarification_gate PROC
mov eax,1
cmp ecx,edx
jbe done
sub ecx,edx
cmp ecx,r8d
jb done
xor eax,eax
done: ret
Genesis_GA010_clarification_gate ENDP
END

; Entity lookup: RCX=QWORD IDs, RDX=count, R8=id; RAX=index or -1.
OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B130_entity_find
Genesis_B130_entity_find PROC
xor eax,eax
L1: cmp rax,rdx
jae missing
cmp [rcx+rax*8],r8
je done
inc rax
jmp L1
missing: mov rax,-1
done: ret
Genesis_B130_entity_find ENDP
END

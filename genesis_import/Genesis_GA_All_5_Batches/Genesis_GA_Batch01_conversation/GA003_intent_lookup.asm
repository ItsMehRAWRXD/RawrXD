OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA003_intent_lookup
Genesis_GA003_intent_lookup PROC
xor eax,eax
L1: cmp rax,rdx
jae miss
cmp [rcx+rax*8],r8
je done
inc rax
jmp L1
miss: mov rax,-1
done: ret
Genesis_GA003_intent_lookup ENDP
END

OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA005_context_score
Genesis_GA005_context_score PROC
xor eax,eax
L1: test rdx,rdx
jz done
cmp [rcx],r8
jne next
inc rax
next: add rcx,8
dec rdx
jmp L1
done: ret
Genesis_GA005_context_score ENDP
END

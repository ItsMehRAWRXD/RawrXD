OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA001_token_span
Genesis_GA001_token_span PROC
xor eax,eax
L1: cmp rax,rdx
jae done
cmp byte ptr [rcx+rax],32
jbe done
inc rax
jmp L1
done: ret
Genesis_GA001_token_span ENDP
END

OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA016_document_lines
Genesis_GA016_document_lines PROC
xor eax,eax
L1: test rdx,rdx
jz L2
cmp byte ptr [rcx],10
jne L3
inc rax
L3: inc rcx
dec rdx
jmp L1
L2: ret
Genesis_GA016_document_lines ENDP
END

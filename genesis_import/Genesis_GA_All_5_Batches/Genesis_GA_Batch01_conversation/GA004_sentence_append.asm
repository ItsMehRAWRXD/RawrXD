OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA004_sentence_append
Genesis_GA004_sentence_append PROC
cmp r9,rdx
ja fail
xor eax,eax
L1: cmp rax,r9
jae done
mov r10b,[r8+rax]
mov [rcx+rax],r10b
inc rax
jmp L1
fail: mov rax,-1
done: ret
Genesis_GA004_sentence_append ENDP
END

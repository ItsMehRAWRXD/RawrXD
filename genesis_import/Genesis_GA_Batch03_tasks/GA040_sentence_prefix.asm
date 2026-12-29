OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA040_sentence_prefix
; RCX text, RDX length, R8 maximum bytes; RAX last sentence boundary within limit or 0
Genesis_GA040_sentence_prefix PROC
cmp rdx,r8
cmova rdx,r8
xor eax,eax
xor r9d,r9d
scan: cmp r9,rdx
jae done
mov r10b,[rcx+r9]
inc r9
cmp r10b,46
je boundary
cmp r10b,33
je boundary
cmp r10b,63
jne scan
boundary: mov rax,r9
jmp scan
done:
ret
Genesis_GA040_sentence_prefix ENDP
END

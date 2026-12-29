OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA037_first_difference
; RCX buffer A, RDX buffer B, R8 length; RAX first differing offset or length
Genesis_GA037_first_difference PROC
xor eax,eax
scan: cmp rax,r8
jae done
mov r9b,[rcx+rax]
cmp r9b,[rdx+rax]
jne done
inc rax
jmp scan
done:
ret
Genesis_GA037_first_difference ENDP
END

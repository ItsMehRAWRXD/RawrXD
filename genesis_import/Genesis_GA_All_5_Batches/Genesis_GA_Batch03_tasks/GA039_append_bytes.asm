OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA039_append_bytes
; RCX destination, RDX capacity, R8 source, R9 length; RAX length or -1; nonoverlapping buffers
Genesis_GA039_append_bytes PROC
mov rax,-1
cmp r9,rdx
ja done
xor eax,eax
scan: cmp rax,r9
jae done
mov r10b,[r8+rax]
mov [rcx+rax],r10b
inc rax
jmp scan
done:
ret
Genesis_GA039_append_bytes ENDP
END

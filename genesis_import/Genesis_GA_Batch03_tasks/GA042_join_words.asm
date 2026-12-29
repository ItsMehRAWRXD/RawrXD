OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA042_join_words
; RCX output, RDX capacity, R8 first word byte, R9 second word byte; writes byte-space-byte; EAX 3 or 0
Genesis_GA042_join_words PROC
xor eax,eax
cmp rdx,3
jb done
mov [rcx],r8b
mov BYTE PTR [rcx+1],32
mov [rcx+2],r9b
mov eax,3
done:
ret
Genesis_GA042_join_words ENDP
END

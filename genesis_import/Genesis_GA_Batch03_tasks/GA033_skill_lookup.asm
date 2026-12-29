OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA033_skill_lookup
; RCX QWORD ID array, RDX count, R8 ID; RAX index or -1
Genesis_GA033_skill_lookup PROC
xor eax,eax
scan: cmp rax,rdx
jae absent
cmp [rcx+rax*8],r8
je done
inc rax
jmp scan
absent: mov rax,-1
done:
ret
Genesis_GA033_skill_lookup ENDP
END

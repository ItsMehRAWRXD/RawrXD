OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA063_experience
Genesis_GA063_experience PROC
 test r8d,r8d
 jz failcase
 cmp ecx,-1
 je pack
 inc ecx
 jmp pack
 failcase: cmp edx,-1
 je pack
 inc edx
 pack: mov eax,ecx
 shl rdx,32
 or rax,rdx
 ret
Genesis_GA063_experience ENDP
END

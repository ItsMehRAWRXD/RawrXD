OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B6_ImageBytes
Genesis_B6_ImageBytes PROC
 mov eax,ecx
 mov edx,edx
 imul rax,rdx
 mov r8,3fffffffffffffffh
 cmp rax,r8
 ja bad
 shl rax,2
 ret
 bad: xor eax,eax
 ret
Genesis_B6_ImageBytes ENDP
END

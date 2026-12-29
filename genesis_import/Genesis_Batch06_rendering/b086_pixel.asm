OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B6_PutPixel
Genesis_B6_PutPixel PROC
 cmp r9d,edx
 jae bad
 mov eax,DWORD PTR [rsp+40]
 cmp eax,r8d
 jae bad
 mov edx,edx
 imul rax,rdx
 mov r9d,r9d
 add rax,r9
 mov r10,3fffffffffffffffh
 cmp rax,r10
 ja bad
 mov r10d,DWORD PTR [rsp+48]
 mov DWORD PTR [rcx+rax*4],r10d
 mov eax,1
 ret
 bad: xor eax,eax
 ret
Genesis_B6_PutPixel ENDP
END

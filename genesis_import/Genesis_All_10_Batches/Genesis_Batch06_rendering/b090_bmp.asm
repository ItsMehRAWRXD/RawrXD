OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B6_BmpHeader
Genesis_B6_BmpHeader PROC
 test edx,edx
 jle bad
 test r8d,r8d
 jle bad
 mov eax,edx
 mov r10d,r8d
 imul rax,r10
 mov r10d,3ffffff2h
 cmp rax,r10
 ja bad
 shl rax,2
 cmp eax,r9d
 jne bad
 add eax,54
 mov WORD PTR [rcx],4d42h
 mov DWORD PTR [rcx+2],eax
 mov DWORD PTR [rcx+6],0
 mov DWORD PTR [rcx+10],54
 mov DWORD PTR [rcx+14],40
 mov DWORD PTR [rcx+18],edx
 mov DWORD PTR [rcx+22],r8d
 mov WORD PTR [rcx+26],1
 mov WORD PTR [rcx+28],32
 mov DWORD PTR [rcx+30],0
 mov DWORD PTR [rcx+34],r9d
 mov QWORD PTR [rcx+38],0
 mov QWORD PTR [rcx+46],0
 mov eax,1
 ret
 bad: xor eax,eax
 ret
Genesis_B6_BmpHeader ENDP
END

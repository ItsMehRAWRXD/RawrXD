OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B6_Edge2
Genesis_B6_Edge2 PROC
 movsxd rax,r8d
 movsxd r10,ecx
 sub rax,r10
 movsxd r11,DWORD PTR [rsp+48]
 movsxd r8,edx
 sub r11,r8
 imul rax,r11
 movsxd r11,r9d
 sub r11,r8
 movsxd r8,DWORD PTR [rsp+40]
 sub r8,r10
 imul r11,r8
 sub rax,r11
 ret
Genesis_B6_Edge2 ENDP
END

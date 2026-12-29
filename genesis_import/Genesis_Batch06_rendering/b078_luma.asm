OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B6_Luma
Genesis_B6_Luma PROC
 mov eax,ecx
 shr eax,16
 and eax,255
 imul eax,77
 mov edx,ecx
 shr edx,8
 and edx,255
 imul edx,150
 add eax,edx
 and ecx,255
 imul ecx,29
 add eax,ecx
 shr eax,8
 ret
Genesis_B6_Luma ENDP
END

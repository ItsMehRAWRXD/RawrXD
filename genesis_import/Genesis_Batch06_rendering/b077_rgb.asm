OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B6_PackRGB
Genesis_B6_PackRGB PROC
 mov eax,ecx
 shl eax,16
 shl edx,8
 or eax,edx
 or eax,r8d
 ret
Genesis_B6_PackRGB ENDP
END

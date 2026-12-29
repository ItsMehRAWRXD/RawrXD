OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B6_Lerp
Genesis_B6_Lerp PROC
 sub edx,ecx
 imul edx,r8d
 sar edx,8
 lea eax,[ecx+edx]
 ret
Genesis_B6_Lerp ENDP
END

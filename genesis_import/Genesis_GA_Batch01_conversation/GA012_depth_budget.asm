OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA012_depth_budget
Genesis_GA012_depth_budget PROC
mov eax,ecx
cmp eax,edx
cmova eax,edx
ret
Genesis_GA012_depth_budget ENDP
END

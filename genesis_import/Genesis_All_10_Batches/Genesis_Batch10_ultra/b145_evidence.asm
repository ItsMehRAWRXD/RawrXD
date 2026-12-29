OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B145_evidence
Genesis_B145_evidence PROC
cmp edx,1
ja bad
xor edx,1
cmp qword ptr [rcx+rdx*8],-1
je bad
inc qword ptr [rcx+rdx*8]
mov eax,1
ret
bad:
xor eax,eax
ret
Genesis_B145_evidence ENDP
END

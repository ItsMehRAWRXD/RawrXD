OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B146_abstain
Genesis_B146_abstain PROC
xor eax,eax
cmp ecx,r8d
jb done
sub ecx,edx
jb done
cmp ecx,r9d
setae al
done:
ret
Genesis_B146_abstain ENDP
END

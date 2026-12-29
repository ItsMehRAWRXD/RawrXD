OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA014_revision_select
Genesis_GA014_revision_select PROC
xor eax,eax
cmp edx,ecx
jbe done
sub edx,ecx
cmp edx,r8d
jb done
mov eax,1
done: ret
Genesis_GA014_revision_select ENDP
END

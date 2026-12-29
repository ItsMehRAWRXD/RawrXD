OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA038_revision_select
; RCX old error count, RDX new error count; EAX 1 if strictly improved
Genesis_GA038_revision_select PROC
xor eax,eax
cmp rdx,rcx
setb al
ret
Genesis_GA038_revision_select ENDP
END

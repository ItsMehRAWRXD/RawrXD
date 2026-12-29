OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA019_relation_match
Genesis_GA019_relation_match PROC
mov eax,[rcx+4]
cmp eax,[rdx+4]
sete al
movzx eax,al
ret
Genesis_GA019_relation_match ENDP
END

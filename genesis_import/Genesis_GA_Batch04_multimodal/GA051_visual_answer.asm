OPTION CASEMAP:NONE
; ECX measured count, EDX expected count; EAX boolean equality.
.code
PUBLIC Genesis_GA051_visual_answer
Genesis_GA051_visual_answer PROC
xor eax,eax
cmp ecx,edx
sete al
ret
Genesis_GA051_visual_answer ENDP
END

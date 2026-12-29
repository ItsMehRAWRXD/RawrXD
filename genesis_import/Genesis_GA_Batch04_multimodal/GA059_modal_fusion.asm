OPTION CASEMAP:NONE
; ECX text score, EDX visual score, R8D audio score (each 0..100); EAX mean.
.code
PUBLIC Genesis_GA059_modal_fusion
Genesis_GA059_modal_fusion PROC
lea eax,[rcx+rdx]
add eax,r8d
xor edx,edx
mov ecx,3
div ecx
ret
Genesis_GA059_modal_fusion ENDP
END

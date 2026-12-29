OPTION CASEMAP:NONE
; RCX pixels, RDX count; invert RGB while preserving alpha.
.code
PUBLIC Genesis_GA053_image_edit
Genesis_GA053_image_edit PROC
xor eax,eax
loop1: cmp rax,rdx
jae done
xor dword ptr [rcx+rax*4],00FFFFFFh
inc rax
jmp loop1
done: ret
Genesis_GA053_image_edit ENDP
END

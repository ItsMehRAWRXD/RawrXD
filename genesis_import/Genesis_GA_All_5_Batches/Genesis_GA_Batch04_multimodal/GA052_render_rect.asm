OPTION CASEMAP:NONE
; RCX contiguous pixel buffer, RDX pixel count, R8D color; fill all pixels; RAX=count.
.code
PUBLIC Genesis_GA052_render_rect
Genesis_GA052_render_rect PROC
xor eax,eax
loop1: cmp rax,rdx
jae done
mov [rcx+rax*4],r8d
inc rax
jmp loop1
done: ret
Genesis_GA052_render_rect ENDP
END

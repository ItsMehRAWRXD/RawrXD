OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA011_relevance_overlap
Genesis_GA011_relevance_overlap PROC
xor eax,eax
outer: test rdx,rdx
jz done
mov r10,[rcx]
xor r11d,r11d
inner: cmp r11,r9
jae next
cmp [r8+r11*8],r10
je found
inc r11
jmp inner
found: inc rax
next: add rcx,8
dec rdx
jmp outer
done: ret
Genesis_GA011_relevance_overlap ENDP
END

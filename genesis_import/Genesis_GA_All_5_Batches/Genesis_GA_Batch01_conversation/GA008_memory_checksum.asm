OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA008_memory_checksum
Genesis_GA008_memory_checksum PROC
mov rax,0CBF29CE484222325h
mov r9,100000001B3h
L1: test rdx,rdx
jz done
movzx r8d,byte ptr [rcx]
xor rax,r8
imul rax,r9
inc rcx
dec rdx
jmp L1
done: ret
Genesis_GA008_memory_checksum ENDP
END

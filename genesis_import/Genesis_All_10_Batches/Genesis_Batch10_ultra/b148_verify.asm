OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B148_verify
Genesis_B148_verify PROC
xor eax,eax
xor r8d,r8d
scan:
cmp r8,rdx
jae done
cmp dword ptr [rcx+r8*4],1
je skip
inc rax
skip:
inc r8
jmp scan
done:
ret
Genesis_B148_verify ENDP
END

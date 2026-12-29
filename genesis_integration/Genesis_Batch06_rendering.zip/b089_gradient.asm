OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B6_GradientRow
Genesis_B6_GradientRow PROC
 test edx,edx
 jz done
 mov r10d,edx
 dec r10d
 jnz setup
 mov eax,r8d
 imul eax,010101h
 mov DWORD PTR [rcx],eax
 ret
 setup: sub r9d,r8d
 xor r11d,r11d
 again: movsxd rax,r9d
 imul rax,r11
 cqo
 idiv r10
 add eax,r8d
 imul eax,010101h
 mov DWORD PTR [rcx+r11*4],eax
 inc r11d
 cmp r11d,r10d
 jbe again
 done: ret
Genesis_B6_GradientRow ENDP
END

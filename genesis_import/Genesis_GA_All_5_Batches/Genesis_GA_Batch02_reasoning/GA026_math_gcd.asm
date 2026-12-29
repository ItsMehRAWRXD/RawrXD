OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA026_math_gcd
Genesis_GA026_math_gcd PROC
mov rax,rcx
mov rcx,rdx
L1: test rcx,rcx
jz L2
xor edx,edx
div rcx
mov rax,rcx
mov rcx,rdx
jmp L1
L2: ret
Genesis_GA026_math_gcd ENDP
END

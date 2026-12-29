OPTION CASEMAP:NONE
EXTERN Genesis_GA026_math_gcd:PROC
EXTERN Genesis_GA021_deduction:PROC
EXTERN Genesis_GA030_acceptance:PROC
EXTERN ExitProcess:PROC
.code
PUBLIC main
main PROC
 sub rsp,28h
 mov ecx,48
 mov edx,18
 call Genesis_GA026_math_gcd
 cmp rax,6
 jne fail
 mov ecx,3
 mov edx,1
 mov r8d,4
 call Genesis_GA021_deduction
 cmp eax,7
 jne fail
 mov ecx,3
 mov edx,7
 call Genesis_GA030_acceptance
 cmp rax,4
 jne fail
 xor ecx,ecx
 jmp done
fail: mov ecx,1
done: call ExitProcess
main ENDP
END

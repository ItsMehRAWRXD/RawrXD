OPTION CASEMAP:NONE
EXTERN Genesis_GA001_token_span:PROC
EXTERN Genesis_GA010_clarification_gate:PROC
EXTERN Genesis_GA015_acceptance_mask:PROC
EXTERN ExitProcess:PROC
.data
sample db 'hello world'
.code
main PROC
 sub rsp,28h
 lea rcx,sample
 mov edx,11
 call Genesis_GA001_token_span
 cmp rax,5
 jne fail
 mov ecx,10
 mov edx,9
 mov r8d,2
 call Genesis_GA010_clarification_gate
 cmp eax,1
 jne fail
 mov ecx,7
 mov edx,5
 call Genesis_GA015_acceptance_mask
 cmp rax,2
 jne fail
 xor ecx,ecx
 jmp finish
fail: mov ecx,1
finish: call ExitProcess
main ENDP
END

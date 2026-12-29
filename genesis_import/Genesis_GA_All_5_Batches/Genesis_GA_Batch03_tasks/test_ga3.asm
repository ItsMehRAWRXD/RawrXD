OPTION CASEMAP:NONE
EXTERN Genesis_GA031_task_missing:PROC
EXTERN Genesis_GA044_retry_budget:PROC
EXTERN Genesis_GA045_acceptance:PROC
EXTERN ExitProcess:PROC
.code
PUBLIC main
main PROC FRAME
sub rsp,28h
.allocstack 28h
.endprolog
mov ecx,7
mov edx,3
call Genesis_GA031_task_missing
cmp rax,4
jne fail
mov ecx,1
mov edx,2
mov r8d,1
call Genesis_GA044_retry_budget
cmp eax,1
jne fail
mov ecx,7
mov edx,7
call Genesis_GA045_acceptance
test rax,rax
jnz fail
xor ecx,ecx
jmp finish
fail: mov ecx,1
finish: call ExitProcess
main ENDP
END

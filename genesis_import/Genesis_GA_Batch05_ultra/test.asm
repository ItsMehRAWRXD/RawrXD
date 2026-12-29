OPTION CASEMAP:NONE
EXTERN Genesis_GA065_retention:PROC
EXTERN Genesis_GA070_metacognition:PROC
EXTERN Genesis_GA072_permissions:PROC
EXTERN ExitProcess:PROC
.code
PUBLIC test_entry
test_entry PROC
 sub rsp,28h
 mov ecx,100
 mov edx,90
 mov r8d,11
 call Genesis_GA065_retention
 test eax,eax
 jnz failed
 mov ecx,3
 mov edx,4
 call Genesis_GA070_metacognition
 cmp eax,750
 jne failed
 mov ecx,7
 mov edx,2
 mov r8d,2
 call Genesis_GA072_permissions
 test eax,eax
 jnz failed
 xor ecx,ecx
 jmp finish
 failed: mov ecx,1
 finish: call ExitProcess
 test_entry ENDP
END

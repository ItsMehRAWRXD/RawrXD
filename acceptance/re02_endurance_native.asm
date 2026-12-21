OPTION CASEMAP:NONE
EXTERN X1111_Q4K_Split:PROC
EXTERN X1111_Q6K_Split:PROC
EXTERN ExitProcess:PROC
PUBLIC mainCRTStartup
.data
q4src BYTE 144 DUP(0A5h)
q4dst BYTE 144 DUP(0)
q6src BYTE 210 DUP(05Ah)
q6dst BYTE 210 DUP(0)
.code
mainCRTStartup PROC
 sub rsp,28h
 mov r12d,ENDURANCE_CALLS
q4_loop:
 lea rcx,q4src
 lea rdx,q4dst
 mov r8d,144
 call X1111_Q4K_Split
 test eax,eax
 jnz fail
 dec r12d
 jnz q4_loop
 mov r12d,ENDURANCE_CALLS
q6_loop:
 lea rcx,q6src
 lea rdx,q6dst
 mov r8d,210
 call X1111_Q6K_Split
 test eax,eax
 jnz fail
 dec r12d
 jnz q6_loop
 xor ecx,ecx
 add rsp,28h
 jmp ExitProcess
fail:
 mov ecx,1
 add rsp,28h
 jmp ExitProcess
mainCRTStartup ENDP
END

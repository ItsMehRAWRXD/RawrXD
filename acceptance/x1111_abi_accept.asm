OPTION CASEMAP:NONE
EXTERN X1111_Q4K_Split:PROC
EXTERN X1111_Q6K_Split:PROC
EXTERN ExitProcess:PROC
.data
q4 BYTE 144 DUP(0A5h)
q4d BYTE 144 DUP(0)
q6 BYTE 210 DUP(05Ah)
q6d BYTE 210 DUP(0)
.code
mainCRTStartup PROC
 sub rsp,28h
 mov rbx,1111h
 mov rbp,2222h
 mov rsi,3333h
 mov rdi,4444h
 mov r12,5555h
 mov r13,6666h
 mov r14,7777h
 mov r15,8888h
 lea rcx,q4
 lea rdx,q4d
 mov r8d,144
 call X1111_Q4K_Split
 test eax,eax
 jnz fail11
 cmp rbx,1111h
 jne fail21
 cmp rbp,2222h
 jne fail22
 cmp rsi,3333h
 jne fail23
 cmp rdi,4444h
 jne fail24
 cmp r12,5555h
 jne fail25
 cmp r13,6666h
 jne fail26
 cmp r14,7777h
 jne fail27
 cmp r15,8888h
 jne fail28
 lea rcx,q6
 lea rdx,q6d
 mov r8d,210
 call X1111_Q6K_Split
 test eax,eax
 jnz fail12
 cmp rbx,1111h
 jne fail31
 cmp rbp,2222h
 jne fail32
 cmp rsi,3333h
 jne fail33
 cmp rdi,4444h
 jne fail34
 cmp r12,5555h
 jne fail35
 cmp r13,6666h
 jne fail36
 cmp r14,7777h
 jne fail37
 cmp r15,8888h
 jne fail38
 xor ecx,ecx
 jmp done
fail11: mov ecx,11
 jmp done
fail12: mov ecx,12
 jmp done
fail21: mov ecx,21
 jmp done
fail22: mov ecx,22
 jmp done
fail23: mov ecx,23
 jmp done
fail24: mov ecx,24
 jmp done
fail25: mov ecx,25
 jmp done
fail26: mov ecx,26
 jmp done
fail27: mov ecx,27
 jmp done
fail28: mov ecx,28
 jmp done
fail31: mov ecx,31
 jmp done
fail32: mov ecx,32
 jmp done
fail33: mov ecx,33
 jmp done
fail34: mov ecx,34
 jmp done
fail35: mov ecx,35
 jmp done
fail36: mov ecx,36
 jmp done
fail37: mov ecx,37
 jmp done
fail38: mov ecx,38
done: add rsp,28h
 jmp ExitProcess
mainCRTStartup ENDP
END

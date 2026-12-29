OPTION CASEMAP:NONE
EXTERN X1111_Q4K_Split:PROC
EXTERN X1111_Q6K_Split:PROC
EXTERN ExitProcess:PROC
.data
q4 BYTE 144 DUP(0A5h)
q4d BYTE 144 DUP(0)
q6 BYTE 210 DUP(05Ah)
q6d BYTE 210 DUP(0)
before DWORD 0
after DWORD 0
saved DWORD 0
.code
mainCRTStartup PROC
 sub rsp,28h
 mov rax,rsp
 and eax,0Fh
 mov before,eax
 lea rcx,q4
 lea rdx,q4d
 mov r8d,144
 call X1111_Q4K_Split
 mov saved,eax
 mov rax,rsp
 and eax,0Fh
 mov after,eax
 cmp saved,0
 jne fail11
 cmp before,0
 jne fail12
 cmp after,0
 jne fail13
 mov rax,rsp
 and eax,0Fh
 mov before,eax
 lea rcx,q6
 lea rdx,q6d
 mov r8d,210
 call X1111_Q6K_Split
 mov saved,eax
 mov rax,rsp
 and eax,0Fh
 mov after,eax
 cmp saved,0
 jne fail21
 cmp before,0
 jne fail22
 cmp after,0
 jne fail23
 xor ecx,ecx
 jmp done
fail11: mov ecx,11
 jmp done
fail12: mov ecx,before
 add ecx,100
 jmp done
fail13: mov ecx,13
 jmp done
fail21: mov ecx,21
 jmp done
fail22: mov ecx,before
 add ecx,200
 jmp done
fail23: mov ecx,23
done: add rsp,28h
 jmp ExitProcess
mainCRTStartup ENDP
END

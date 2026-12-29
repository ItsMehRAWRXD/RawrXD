OPTION CASEMAP:NONE
EXTERN X1111_Q4K_Split:PROC
EXTERN X1111_Q4K_Join:PROC
EXTERN X1111_Q6K_Split:PROC
EXTERN X1111_Q6K_Join:PROC
EXTERN ExitProcess:PROC
.data
q4 BYTE 144 DUP(0A5h),0CCh
q4d BYTE 144 DUP(0),0CCh
q6 BYTE 210 DUP(05Ah),0CCh
q6d BYTE 210 DUP(0),0CCh
.code
mainCRTStartup PROC
 sub rsp,28h
 ; short extents must reject and preserve canaries
 lea rcx,q4
 lea rdx,q4d
 mov r8d,143
 call X1111_Q4K_Split
 cmp eax,2
 jne fail11
 cmp byte ptr [q4+144],0CCh
 jne fail12
 cmp byte ptr [q4d+144],0CCh
 jne fail13
 lea rcx,q6
 lea rdx,q6d
 mov r8d,209
 call X1111_Q6K_Split
 cmp eax,2
 jne fail21
 cmp byte ptr [q6+210],0CCh
 jne fail22
 cmp byte ptr [q6d+210],0CCh
 jne fail23
 ; null pointers must reject
 xor ecx,ecx
 lea rdx,q4d
 mov r8d,144
 call X1111_Q4K_Split
 cmp eax,1
 jne fail31
 xor ecx,ecx
 lea rdx,q6d
 mov r8d,210
 call X1111_Q6K_Split
 cmp eax,1
 jne fail32
 xor ecx,ecx
 jmp done
fail11: mov ecx,11
 jmp done
fail12: mov ecx,12
 jmp done
fail13: mov ecx,13
 jmp done
fail21: mov ecx,21
 jmp done
fail22: mov ecx,22
 jmp done
fail23: mov ecx,23
 jmp done
fail31: mov ecx,31
 jmp done
fail32: mov ecx,32
done: add rsp,28h
 jmp ExitProcess
mainCRTStartup ENDP
END

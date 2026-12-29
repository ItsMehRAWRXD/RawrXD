OPTION CASEMAP:NONE
EXTERN X1111_Q4K_Transpose:PROC
EXTERN ExitProcess:PROC
.data
src BYTE 8,7,6,5,4,3,2,1,18,17,16,15,14,13,12,11
dst BYTE 16 DUP(0)
.code
mainCRTStartup PROC
 sub rsp,28h
 lea rcx,src
 lea rdx,dst
 mov r8d,2
 mov r9d,8
 call X1111_Q4K_Transpose
 test eax,eax
 jnz fail11
 cmp byte ptr [dst],8
 jne fail12
 cmp byte ptr [dst+1],18
 jne fail13
 xor ecx,ecx
 jmp done
fail11: mov ecx,11
 jmp done
fail12: mov ecx,12
 jmp done
fail13: mov ecx,13
done: add rsp,28h
 jmp ExitProcess
mainCRTStartup ENDP
END

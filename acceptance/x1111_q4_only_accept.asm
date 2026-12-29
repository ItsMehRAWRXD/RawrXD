OPTION CASEMAP:NONE
EXTERN X1111_Q4K_Split:PROC
EXTERN X1111_Q4K_Join:PROC
EXTERN X1111_Q4K_NibbleSplit:PROC
EXTERN X1111_Q4K_NibbleJoin:PROC
EXTERN ExitProcess:PROC
.data
src BYTE 144 DUP(0A5h)
packed BYTE 144 DUP(0)
recon BYTE 144 DUP(0)
plane BYTE 144 DUP(0)
.code
mainCRTStartup PROC
 sub rsp,28h
 lea rcx,src
 lea rdx,packed
 mov r8d,144
 call X1111_Q4K_Split
 test eax,eax
 jnz fail11
 lea rcx,packed
 lea rdx,recon
 mov r8d,144
 call X1111_Q4K_Join
 test eax,eax
 jnz fail12
 lea rsi,src
 lea rdi,recon
 mov ecx,144
 repe cmpsb
 jne fail13
 lea rcx,src
 lea rdx,plane
 mov r8d,144
 call X1111_Q4K_NibbleSplit
 test eax,eax
 jnz fail14
 lea rcx,plane
 lea rdx,recon
 mov r8d,144
 call X1111_Q4K_NibbleJoin
 test eax,eax
 jnz fail15
 lea rsi,src
 lea rdi,recon
 mov ecx,144
 repe cmpsb
 jne fail16
 xor ecx,ecx
 jmp done
fail11: mov ecx,11
 jmp done
fail12: mov ecx,12
 jmp done
fail13: mov ecx,13
 jmp done
fail14: mov ecx,14
 jmp done
fail15: mov ecx,15
 jmp done
fail16: mov ecx,16
done: add rsp,28h
 jmp ExitProcess
mainCRTStartup ENDP
END

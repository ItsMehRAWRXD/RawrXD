OPTION CASEMAP:NONE
EXTERN X1111_Q4K_Split:PROC
EXTERN X1111_Q6K_Split:PROC
EXTERN ExitProcess:PROC
.data
ALIGN 16
pat BYTE 10h,20h,30h,40h,50h,60h,70h,80h,90h,0A0h,0B0h,0C0h,0D0h,0E0h,0F0h,01h
q4 BYTE 144 DUP(0A5h)
q4d BYTE 144 DUP(0)
q6 BYTE 210 DUP(05Ah)
q6d BYTE 210 DUP(0)
.code
mainCRTStartup PROC
 sub rsp,28h
 movdqa xmm6,xmmword ptr [pat]
 movdqa xmm7,xmmword ptr [pat]
 movdqa xmm8,xmmword ptr [pat]
 movdqa xmm9,xmmword ptr [pat]
 movdqa xmm10,xmmword ptr [pat]
 movdqa xmm11,xmmword ptr [pat]
 movdqa xmm12,xmmword ptr [pat]
 movdqa xmm13,xmmword ptr [pat]
 movdqa xmm14,xmmword ptr [pat]
 movdqa xmm15,xmmword ptr [pat]
 lea rcx,q4
 lea rdx,q4d
 mov r8d,144
 call X1111_Q4K_Split
 test eax,eax
 jnz fail11
 call check_xmm
 test eax,eax
 jz fail12
 lea rcx,q6
 lea rdx,q6d
 mov r8d,210
 call X1111_Q6K_Split
 test eax,eax
 jnz fail21
 call check_xmm
 test eax,eax
 jz fail22
 xor ecx,ecx
 jmp done
check_xmm PROC
 movdqa xmm0,xmm6
 pcmpeqb xmm0,xmmword ptr [pat]
 pmovmskb eax,xmm0
 cmp eax,0FFFFh
 jne short bad_xmm
 movdqa xmm0,xmm15
 pcmpeqb xmm0,xmmword ptr [pat]
 pmovmskb eax,xmm0
 cmp eax,0FFFFh
 jne short bad_xmm
 mov eax,1
 ret
bad_xmm: xor eax,eax
 ret
check_xmm ENDP
fail11: mov ecx,11
 jmp done
fail12: mov ecx,12
 jmp done
fail21: mov ecx,21
 jmp done
fail22: mov ecx,22
done: add rsp,28h
 jmp ExitProcess
mainCRTStartup ENDP
END

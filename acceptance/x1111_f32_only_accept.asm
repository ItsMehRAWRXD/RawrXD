OPTION CASEMAP:NONE
EXTERN X1111_F32_Split:PROC
EXTERN X1111_F32_Join:PROC
EXTERN X1111_F32_StreamSplit:PROC
EXTERN X1111_F32_StreamJoin:PROC
EXTERN ExitProcess:PROC
.data
src DWORD 00000000h,08000000h,03F800000h,0BF800000h,00000001h,07F800000h,07FC12345h,0FFFFFFFFh
sgn DWORD 8 DUP(0)
exp DWORD 8 DUP(0)
fracs DWORD 8 DUP(0)
recon DWORD 8 DUP(0)
.code
mainCRTStartup PROC
 sub rsp,28h
 mov ecx,0FF800001h
 lea rdx,sgn
 lea r8,exp
 lea r9,fracs
 call X1111_F32_Split
 test eax,eax
 jnz fail31
 cmp sgn,1
 jne fail32
 cmp exp,0FFh
 jne fail33
 cmp fracs,1
 jne fail34
 mov ecx,sgn
 mov edx,exp
 mov r8d,fracs
 call X1111_F32_Join
 cmp eax,0FF800001h
 jne fail35
 lea rcx,src
 mov edx,8
 lea r8,sgn
 lea r9,exp
 lea rax,fracs
 mov qword ptr [rsp+20h],rax
 call X1111_F32_StreamSplit
 test eax,eax
 jnz fail36
 lea rcx,sgn
 lea rdx,exp
 lea r8,fracs
 mov r9d,8
 lea rax,recon
 mov qword ptr [rsp+20h],rax
 call X1111_F32_StreamJoin
 test eax,eax
 jnz fail37
 lea rsi,src
 lea rdi,recon
 mov ecx,32
 xor eax,eax
 repe cmpsb
 jne fail38
 xor ecx,ecx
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

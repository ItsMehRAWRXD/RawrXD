OPTION CASEMAP:NONE
EXTERN X1111_Q4K_Split:PROC
EXTERN X1111_Q6K_Split:PROC
EXTERN ExitProcess:PROC
.data
q4 BYTE 144 DUP(0A5h)
q4d BYTE 144 DUP(0)
q6 BYTE 210 DUP(05Ah)
q6d BYTE 210 DUP(0)
entry_align DWORD 0
exit_align DWORD 0
.code
call_q4 PROC FRAME
 mov rax,rsp
 and eax,0Fh
 mov entry_align,eax
 sub rsp,28h
 .allocstack 28h
 .endprolog
 call X1111_Q4K_Split
 mov r11d,eax
 add rsp,28h
 mov rdx,rsp
 and edx,0Fh
 mov exit_align,edx
 mov eax,r11d
 ret
call_q4 ENDP
call_q6 PROC FRAME
 mov rax,rsp
 and eax,0Fh
 mov entry_align,eax
 sub rsp,28h
 .allocstack 28h
 .endprolog
 call X1111_Q6K_Split
 mov r11d,eax
 add rsp,28h
 mov rdx,rsp
 and edx,0Fh
 mov exit_align,edx
 mov eax,r11d
 ret
call_q6 ENDP
mainCRTStartup PROC
 sub rsp,28h
 lea rcx,q4
 lea rdx,q4d
 mov r8d,144
 call call_q4
 test eax,eax
 jnz fail11
 cmp entry_align,8
 jne fail12
 cmp exit_align,8
 jne fail13
 lea rcx,q6
 lea rdx,q6d
 mov r8d,210
 call call_q6
 test eax,eax
 jnz fail21
 cmp entry_align,8
 jne fail22
 cmp exit_align,8
 jne fail23
 xor ecx,ecx
 jmp done
fail11: mov ecx,11
 jmp done
fail12: mov ecx,entry_align
 add ecx,100
 jmp done
fail13: mov ecx,13
 jmp done
fail21: mov ecx,21
 jmp done
fail22: mov ecx,entry_align
 add ecx,200
 jmp done
fail23: mov ecx,23
done: add rsp,28h
 jmp ExitProcess
mainCRTStartup ENDP
END

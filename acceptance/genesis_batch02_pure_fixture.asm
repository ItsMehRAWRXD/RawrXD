OPTION CASEMAP:NONE
EXTERN GwsHashBytes:PROC
EXTERN GwsFirstDifference:PROC
EXTERN GwsLineCount:PROC
EXTERN GwsFindByte:PROC
EXTERN GwsApplyEqualEdit:PROC
EXTERN GwsMismatchQword:PROC
EXTERN GwsFindSkill:PROC
EXTERN GwsIntersectCount:PROC
EXTERN GwsAllPassed:PROC
EXTERN GwsCopyCheckpoint:PROC
EXTERN GwsCountFailures:PROC
EXTERN ExitProcess:PROC
.data
a db 'a','b','c',0
b db 'a','x','c',0
lines db 'a',10,'b',10,'c'
editDst db 'a','b','c','d'
editExp db 'a','b','c','d'
editRep db 'w','x','y','z'
qExpected dq 1,2,3
qActual dq 1,9,3
skills dq 10,20,30
idsA dq 1,3,5
idsB dq 2,3,5,7
statuses db 1,1,0,1
checkpoint db 0,0,0,0
.code
SeedNV MACRO
 mov rbx,0B16B16B16B16B16Bh
 mov rbp,0B17B17B17B17B17Bh
 mov rsi,0B18B18B18B18B18Bh
 mov rdi,0B19B19B19B19B19Bh
 mov r12,0B1A1A1A1A1A1A1Ah
 mov r13,0B1B1B1B1B1B1B1Bh
 mov r14,0B1C1C1C1C1C1C1Ch
 mov r15,0B1D1D1D1D1D1D1Dh
ENDM
CheckNV MACRO fail
 cmp rbx,0B16B16B16B16B16Bh
 jne fail
 cmp rbp,0B17B17B17B17B17Bh
 jne fail
 cmp rsi,0B18B18B18B18B18Bh
 jne fail
 cmp rdi,0B19B19B19B19B19Bh
 jne fail
 cmp r12,0B1A1A1A1A1A1A1Ah
 jne fail
 cmp r13,0B1B1B1B1B1B1B1Bh
 jne fail
 cmp r14,0B1C1C1C1C1C1C1Ch
 jne fail
 cmp r15,0B1D1D1D1D1D1D1Dh
 jne fail
ENDM
mainCRTStartup PROC
 sub rsp,28h
 SeedNV
 lea rcx,a
 mov edx,3
 call GwsHashBytes
 CheckNV fail1
 test rax,rax
 jz fail1
 lea rcx,a
 lea rdx,b
 mov r8d,3
 SeedNV
 call GwsFirstDifference
 CheckNV fail2
 cmp rax,1
 jne fail2
 lea rcx,lines
 mov edx,5
 call GwsLineCount
 cmp rax,2
 jne fail3
 lea rcx,lines
 mov edx,5
 mov r8b,10
 call GwsFindByte
 cmp rax,1
 jne fail4
 lea rcx,editDst
 lea rdx,editExp
 lea r8,editRep
 mov r9d,4
 call GwsApplyEqualEdit
 test eax,eax
 jz fail5
 cmp BYTE PTR [editDst], 'w'
 jne fail5
 cmp BYTE PTR [editDst+3], 'z'
 jne fail5
 lea rcx,qExpected
 lea rdx,qActual
 mov r8d,3
 call GwsMismatchQword
 cmp rax,1
 jne fail6
 lea rcx,skills
 mov edx,3
 mov r8,30
 call GwsFindSkill
 cmp rax,2
 jne fail7
 lea rcx,idsA
 mov edx,3
 lea r8,idsB
 mov r9d,4
 call GwsIntersectCount
 cmp rax,2
 jne fail8
 lea rcx,statuses
 mov edx,4
 call GwsAllPassed
 test eax,eax
 jnz fail9
 lea rcx,checkpoint
 lea rdx,a
 mov r8d,3
 mov r9d,4
 call GwsCopyCheckpoint
 test eax,eax
 jz fail10
 cmp BYTE PTR [checkpoint], 'a'
 jne fail10
 cmp BYTE PTR [checkpoint+2], 'c'
 jne fail10
 lea rcx,statuses
 mov edx,4
 call GwsCountFailures
 cmp rax,1
 jne fail11
 xor ecx,ecx
 call ExitProcess
fail1: mov ecx,101; jmp done
fail2: mov ecx,102; jmp done
fail3: mov ecx,103; jmp done
fail4: mov ecx,104; jmp done
fail5: mov ecx,105; jmp done
fail6: mov ecx,106; jmp done
fail7: mov ecx,107; jmp done
fail8: mov ecx,108; jmp done
fail9: mov ecx,109; jmp done
fail10: mov ecx,110; jmp done
fail11: mov ecx,111
done: call ExitProcess
mainCRTStartup ENDP
END

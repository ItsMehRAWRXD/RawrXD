OPTION CASEMAP:NONE
EXTERN GetTempPathW:PROC
EXTERN GetTempFileNameW:PROC
EXTERN CreateFileW:PROC
EXTERN WriteFile:PROC
EXTERN ReadFile:PROC
EXTERN CloseHandle:PROC
EXTERN DeleteFileW:PROC
EXTERN ExitProcess:PROC
EXTERN AddVectoredExceptionHandler:PROC
EXTERN GCF_StateInit:PROC
EXTERN GCF_StateDestroy:PROC
EXTERN GCF_StreamOpen:PROC
.data
state BYTE 128 DUP(0)
tempDir WORD 260 DUP(0)
tempFile WORD 260 DUP(0)
prefix WORD 'G','C','F',0
payload BYTE 'G','C','F','_','D','S','0','0','1','_','S','E','L','F','T','E','S','T'
readback BYTE 18 DUP(0)
bytes DWORD 0
handle QWORD 0
veh_handle QWORD 0
fault_code DWORD 0
fault_address QWORD 0
fault_rip QWORD 0
checkpoint DWORD 0
.code
DS001_ReadControl PROC FRAME
 sub rsp,38h
 .allocstack 38h
 .endprolog
 mov qword ptr [rsp+38h],0
 call ReadFile
 add rsp,38h
 ret
DS001_ReadControl ENDP

veh_handler PROC
 mov eax, dword ptr [rcx]
 mov fault_code,eax
 mov rax, qword ptr [rcx+10h]
 mov fault_address,rax
 mov eax, dword ptr [rdx+0F8h]
 mov fault_rip,rax
 xor eax,eax
 ret
veh_handler ENDP
mainCRTStartup PROC
 sub rsp,28h
 lea rcx,veh_handler
 xor edx,edx
 call AddVectoredExceptionHandler
 mov veh_handle,rax
 mov ecx,260
 lea rdx,tempDir
 call GetTempPathW
 test eax,eax
 jz fail1
 lea rcx,tempDir
 lea rdx,prefix
 xor r8d,r8d
 lea r9,tempFile
 call GetTempFileNameW
 test eax,eax
 jz fail2
 lea rcx,tempFile
 mov edx,40000000h
 xor r8d,r8d
 xor r9d,r9d
 mov qword ptr [rsp+20h],2
 mov qword ptr [rsp+28h],80h
 mov qword ptr [rsp+30h],0
 call CreateFileW
 cmp rax,-1
 je fail3
 mov handle,rax
 mov rcx,rax
 lea rdx,payload
 mov r8d,18
 lea r9,bytes
 mov qword ptr [rsp+20h],0
 call WriteFile
 test eax,eax
 jz fail3
 cmp bytes,18
 jne fail3
 mov rcx,handle
 call CloseHandle
 mov checkpoint,700
 lea rcx,tempFile
 mov edx,80000000h
 xor r8d,r8d
 xor r9d,r9d
 mov qword ptr [rsp+20h],3
 mov qword ptr [rsp+28h],80h
 mov qword ptr [rsp+30h],0
 call CreateFileW
 cmp rax,-1
 je fail4
 mov handle,rax
 mov rcx,rax
 lea rdx,readback
 mov r8d,18
 lea r9,bytes
 mov qword ptr [rsp+20h],0
 call DS001_ReadControl
 test eax,eax
 jz fail5
 cmp bytes,18
 jne fail5
 lea rsi,payload
 lea rdi,readback
 mov ecx,18
 repe cmpsb
 jne fail5
 mov rcx,handle
 call CloseHandle
 lea rcx,state
 call GCF_StateInit
 test eax,eax
 jnz fail6
 lea rcx,state
 lea rdx,tempFile
 mov checkpoint,701
 call GCF_StreamOpen
 mov checkpoint,709
 test eax,eax
 js fail7
 cmp dword ptr [state+40h],1
 jne fail8
 lea rcx,state
 call GCF_StateDestroy
 lea rcx,tempFile
 call DeleteFileW
 test eax,eax
 jz fail10
 xor ecx,ecx
 jmp done
fail1: mov ecx,1
 jmp done
fail2: mov ecx,2
 jmp done
fail3: mov ecx,3
 jmp done
fail4: mov ecx,4
 jmp done
fail5: mov ecx,5
 jmp done
fail6: mov ecx,6
 jmp done
fail7: mov ecx,7
 jmp done
fail8: mov ecx,8
 jmp done
fail10: mov ecx,10
done: add rsp,28h
 jmp ExitProcess
mainCRTStartup ENDP
END

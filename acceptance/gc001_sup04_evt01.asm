EXTERN CreateProcessW:PROC
EXTERN WaitForDebugEvent:PROC
EXTERN ContinueDebugEvent:PROC
EXTERN TerminateProcess:PROC
EXTERN CloseHandle:PROC
EXTERN ExitProcess:PROC

.DATA
child_path WORD 'g','c','0','0','1','_','c','h','i','l','d','.','e','x','e',0
cmdline BYTE 0
startup BYTE 68h DUP(0)
procinfo BYTE 18h DUP(0)
debug_event BYTE 1000h DUP(0)

.CODE
PUBLIC mainCRTStartup
mainCRTStartup PROC
    sub rsp,58h
    mov dword ptr [startup],68h
    lea rcx,child_path
    lea rdx,cmdline
    xor r8d,r8d
    xor r9d,r9d
    mov qword ptr [rsp+20h],0
    mov qword ptr [rsp+28h],08000002h
    mov qword ptr [rsp+30h],0
    mov qword ptr [rsp+38h],0
    lea rax,startup
    mov qword ptr [rsp+40h],rax
    lea rax,procinfo
    mov qword ptr [rsp+48h],rax
    call CreateProcessW
    test eax,eax
    jz fail
    mov r12,qword ptr [procinfo]
loop_events:
    lea rcx,debug_event
    mov edx,5000
    call WaitForDebugEvent
    test eax,eax
    jz fail_child
    cmp dword ptr [debug_event],1
    jne continue_event
    cmp dword ptr [debug_event+10h],0C0000005h
    jne continue_event
    mov rcx,r12
    mov edx,101
    call TerminateProcess
    mov rcx,r12
    call CloseHandle
    mov rcx,qword ptr [procinfo+8]
    call CloseHandle
    mov ecx,101
    call ExitProcess
continue_event:
    mov ecx,dword ptr [debug_event+4]
    mov edx,dword ptr [debug_event+8]
    mov r8d,10002h
    call ContinueDebugEvent
    cmp dword ptr [debug_event],5
    jne loop_events
    mov rcx,r12
    call CloseHandle
    mov rcx,qword ptr [procinfo+8]
    call CloseHandle
    xor ecx,ecx
    call ExitProcess
fail_child:
    mov rcx,r12
    mov edx,101
    call TerminateProcess
fail:
    mov ecx,2
    call ExitProcess
mainCRTStartup ENDP
END

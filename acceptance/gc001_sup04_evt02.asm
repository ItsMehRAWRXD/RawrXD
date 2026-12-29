EXTERN CreateProcessW:PROC
EXTERN WaitForDebugEvent:PROC
EXTERN ContinueDebugEvent:PROC
EXTERN TerminateProcess:PROC
EXTERN CloseHandle:PROC
EXTERN ExitProcess:PROC
EXTERN GetLastError:PROC
.DATA
child_path WORD 'g','c','0','0','1','_','c','h','i','l','d','.','e','x','e',0
cmdline BYTE 0
startup BYTE 68h DUP(0)
procinfo BYTE 18h DUP(0)
debug_event BYTE 1000h DUP(0)
recbuf QWORD 4 DUP(0)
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
    jnz wait_ok
    call GetLastError
    ; Diagnostic-only: 100 + exact second-wait Win32 error.
    add eax,100
    mov ecx,eax
    call ExitProcess
wait_ok:
    cmp dword ptr [debug_event],1
    jne continue_event
    cmp dword ptr [debug_event+10h],0C0000005h
    jne continue_event
    mov eax,dword ptr [debug_event+10h]
    mov qword ptr [recbuf],rax
    mov rax,qword ptr [debug_event+20h]
    mov qword ptr [recbuf+8],rax
    cmp dword ptr [debug_event+28h],2
    jb invalid_record
    mov rax,qword ptr [debug_event+30h]
    mov qword ptr [recbuf+10h],rax
    mov rax,qword ptr [debug_event+38h]
    mov qword ptr [recbuf+18h],rax
    mov ecx,dword ptr [debug_event+4]
    mov edx,dword ptr [debug_event+8]
    mov r8d,80010001h
    call ContinueDebugEvent
    test eax,eax
    jnz continuation_ok
    call GetLastError
    cmp eax,2
    je terminal_debuggee
    ; Preserve unexpected API errors as diagnostic process status.
    add eax,200
    mov ecx,eax
    call ExitProcess
terminal_debuggee:
    ; The debuggee has already terminated; release supervisor-owned handles.
    mov rcx,r12
    call CloseHandle
    mov rcx,qword ptr [procinfo+8]
    call CloseHandle
    xor ecx,ecx
    call ExitProcess
continuation_ok:
    ; EVT04: observe the second-chance event after first-chance continuation.
    ; First-chance flag is the final DWORD of EXCEPTION_DEBUG_INFO.
    cmp dword ptr [debug_event+0A8h],0
    je second_chance_seen
    jmp loop_events
second_chance_seen:
    mov ecx,dword ptr [debug_event+4]
    mov edx,dword ptr [debug_event+8]
    mov r8d,80010001h
    call ContinueDebugEvent
    test eax,eax
    jz invalid_record
    mov rcx,r12
    mov edx,111
    call TerminateProcess
    mov rcx,r12
    call CloseHandle
    mov rcx,qword ptr [procinfo+8]
    call CloseHandle
    mov ecx,111
    call ExitProcess
invalid_record:
    call GetLastError
    add eax,200
    mov ecx,eax
    call ExitProcess
    mov rcx,r12
    mov edx,105
    call TerminateProcess
fail_child:
    mov rcx,r12
    mov edx,101
    call TerminateProcess
    mov ecx,3
    call ExitProcess
fail:
    mov ecx,2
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
mainCRTStartup ENDP
END

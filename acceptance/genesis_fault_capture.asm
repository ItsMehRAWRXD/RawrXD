OPTION CASEMAP:NONE
INCLUDE genesis_fault_capture.inc

EXTERN CreateProcessW:PROC
EXTERN WaitForDebugEvent:PROC
EXTERN ContinueDebugEvent:PROC
EXTERN GetExitCodeProcess:PROC
EXTERN CreateFileW:PROC
EXTERN WriteFile:PROC
EXTERN CloseHandle:PROC
EXTERN ExitProcess:PROC

PUBLIC mainCRTStartup

.data
child_path WORD 'g','c','0','0','1','_','c','h','i','l','d','.','e','x','e',0
log_path WORD 'g','c','0','0','1','_','e','x','t','e','r','n','a','l','.','r','e','c','e','i','p','t','.','b','i','n',0
header BYTE 'CHILD_EXCEPTION=0x',0
newline BYTE 13,10,0
cmdline BYTE 0
startup BYTE 68h DUP(0)
procinfo BYTE 18h DUP(0)
debug_event BYTE 1000h DUP(0)
logbuf BYTE 256 DUP(0)
sup04_record QWORD 4 DUP(0)
hexchars BYTE '0123456789ABCDEF'
log_handle QWORD ?
child_exit DWORD ?
event_exit DWORD 0FFFFFFFFh
api_exit DWORD 0FFFFFFFFh
api_return DWORD 0FFFFFFFFh
supervisor_status DWORD 0FFFFFFFFh
receipt_written DWORD 0

.code
mainCRTStartup PROC
    sub rsp,28h
    mov dword ptr [startup],68h
    lea rcx,child_path
    lea rdx,cmdline
    xor r8d,r8d
    xor r9d,r9d
    mov qword ptr [rsp+20h],0
    mov qword ptr [rsp+28h],CREATE_NO_WINDOW or DEBUG_ONLY_THIS_PROCESS
    mov qword ptr [rsp+30h],0
    mov qword ptr [rsp+38h],0
    lea rax,startup
    mov qword ptr [rsp+40h],rax
    lea rax,procinfo
    mov qword ptr [rsp+48h],rax
    call CreateProcessW
    test eax,eax
    jz supervisor_fail_create
    lea rcx,procinfo
    ; PROCESS_INFORMATION.hProcess is offset 00h; hThread is 08h.
    mov rbx,qword ptr [rcx]
event_loop:
    lea rcx,debug_event
    mov edx,0FFFFFFFFh
    call WaitForDebugEvent
    test eax,eax
    jz supervisor_fail_wait
    cmp dword ptr [debug_event],EXCEPTION_DEBUG_EVENT
    jne continue_event
    mov eax,dword ptr [debug_event+EXCEPTION_CODE_OFF]
    cmp eax,0C0000005h
    jne continue_event
    ; SUP04 minimal record: code, exception address, access type, fault address.
    mov dword ptr [sup04_record],eax
    mov dword ptr [sup04_record+4],0
    mov rax,qword ptr [debug_event+EXCEPTION_ADDRESS_OFF]
    mov qword ptr [sup04_record+8],rax
    mov rax,qword ptr [debug_event+EXCEPTION_INFO0_OFF]
    mov qword ptr [sup04_record+10h],rax
    mov rax,qword ptr [debug_event+EXCEPTION_INFO1_OFF]
    mov qword ptr [sup04_record+18h],rax
    ; SUP04 isolation: field-copy path only; persistence is deferred.
    jmp continue_event
    lea rcx,log_path
    mov edx,GENERIC_WRITE
    mov r8d,FILE_SHARE_READ
    xor r9d,r9d
    mov qword ptr [rsp+20h],0
    mov qword ptr [rsp+28h],CREATE_ALWAYS
    mov qword ptr [rsp+30h],FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp+38h],0
    call CreateFileW
    mov log_handle,rax
    mov r10,rax
    mov rcx,r10
    lea rdx,sup04_record
    mov r8d,20h
    lea r9,receipt_written
    mov qword ptr [rsp+20h],0
    call WriteFile
    mov rcx,r10
    call CloseHandle
continue_event:
    mov ecx,dword ptr [debug_event+4]
    mov edx,dword ptr [debug_event+8]
    mov r8d,DBG_CONTINUE
    cmp dword ptr [debug_event],EXCEPTION_DEBUG_EVENT
    jne do_continue
    cmp dword ptr [debug_event+EXCEPTION_CODE_OFF],0C0000005h
    jne do_continue
    mov r8d,DBG_EXCEPTION_NOT_HANDLED
do_continue:
    call ContinueDebugEvent
    cmp dword ptr [debug_event],EXIT_PROCESS_DEBUG_EVENT
    jne event_loop
    ; EXIT_PROCESS_DEBUG_INFO.dwExitCode is the first DWORD of the union.
    mov eax,dword ptr [debug_event+10h]
    mov child_exit,eax
    mov event_exit,eax
    mov rcx,rbx
    lea rdx,child_exit
    call GetExitCodeProcess
    mov api_return,eax
    mov r10d,eax
    mov eax,child_exit
    mov api_exit,eax
    test r10d,r10d
    jz supervisor_fail_exitcode
    mov eax,event_exit
    mov dword ptr [logbuf],eax
    mov eax,api_return
    mov dword ptr [logbuf+4],eax
    mov eax,api_exit
    mov dword ptr [logbuf+8],eax
    lea rcx,log_path
    mov edx,40000000h
    mov r8d,1
    xor r9d,r9d
    mov qword ptr [rsp+20h],2
    mov qword ptr [rsp+28h],80h
    mov qword ptr [rsp+30h],0
    call CreateFileW
    mov r10,rax
    mov rcx,r10
    lea rdx,logbuf
    mov r8d,0Ch
    lea r9,receipt_written
    mov qword ptr [rsp+20h],0
    call WriteFile
    mov rcx,r10
    call CloseHandle
    mov ecx,child_exit
    mov supervisor_status,ecx
    mov rcx,rbx
    call CloseHandle
    mov ecx,supervisor_status
    add rsp,28h
    jmp ExitProcess
supervisor_fail:
    mov ecx,1
    add rsp,28h
    jmp ExitProcess
supervisor_fail_create:
    mov ecx,2
    add rsp,28h
    jmp ExitProcess
supervisor_fail_wait:
    mov ecx,4
    add rsp,28h
    jmp ExitProcess
supervisor_fail_exitcode:
    mov ecx,5
    add rsp,28h
    jmp ExitProcess
mainCRTStartup ENDP
END

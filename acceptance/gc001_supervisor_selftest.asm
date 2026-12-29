EXTERN CreateFileW:PROC
EXTERN WriteFile:PROC
EXTERN CloseHandle:PROC
EXTERN ExitProcess:PROC

.DATA
path WORD 'g','c','0','0','1','_','s','u','p','0','2','.','r','e','c','e','i','p','t',0
msg BYTE 'SUP02_ENTRY=1',13,10,'SUP02_RECEIPT_OPENED=1',13,10,'SUP02_CLEAN_EXIT=1',13,10,0
written DWORD 0

.CODE
PUBLIC mainCRTStartup
mainCRTStartup PROC
    sub rsp,38h
    lea rcx,path
    mov edx,40000000h
    xor r8d,r8d
    xor r9d,r9d
    mov qword ptr [rsp+20h],2
    mov qword ptr [rsp+28h],80h
    mov qword ptr [rsp+30h],0
    call CreateFileW
    cmp rax,-1
    je fail
    mov r10,rax
    mov rcx,r10
    lea rdx,msg
    mov r8d,SIZEOF msg
    lea r9,written
    mov qword ptr [rsp+20h],0
    call WriteFile
    test eax,eax
    jz close_fail
    mov rcx,r10
    call CloseHandle
    xor ecx,ecx
    call ExitProcess
close_fail:
    mov rcx,r10
    call CloseHandle
fail:
    mov ecx,1
    call ExitProcess
mainCRTStartup ENDP
END

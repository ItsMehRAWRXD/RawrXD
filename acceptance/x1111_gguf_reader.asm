OPTION CASEMAP:NONE
EXTERN CreateFileW:PROC
EXTERN GetFileSizeEx:PROC
EXTERN ReadFile:PROC
EXTERN CloseHandle:PROC
EXTERN ExitProcess:PROC
PUBLIC mainCRTStartup

.data
path WORD 'F',':',92,'r','a','w','r','x','d',92,'m','o','d','e','l','s',92,'t','i','n','y','l','l','a','m','a','.','g','g','u','f',0
hdr BYTE 24 DUP(0)
file_size QWORD 0
read QWORD 0

.code
mainCRTStartup PROC
    sub rsp,38h
    lea rcx,path
    mov edx,80000000h
    mov r8d,1
    xor r9d,r9d
    mov dword ptr [rsp+20h],3
    mov dword ptr [rsp+28h],80h
    mov qword ptr [rsp+30h],0
    call CreateFileW
    cmp rax,-1
    je fail_open
    mov rbx,rax
    mov rcx,rbx
    lea rdx,file_size
    call GetFileSizeEx
    test eax,eax
    jz fail_size
    mov rcx,rbx
    lea rdx,hdr
    mov r8d,24
    lea r9,read
    mov qword ptr [rsp+20h],0
    call ReadFile
    test eax,eax
    jz fail_read
    cmp dword ptr [hdr],46554747h
    jne fail_magic
    cmp dword ptr [hdr+4],3
    jne fail_version
    mov rcx,rbx
    call CloseHandle
    xor ecx,ecx
    add rsp,38h
    jmp ExitProcess
fail_open: mov ecx,101
    jmp done
fail_size: mov ecx,102
    jmp done
fail_read: mov ecx,103
    jmp done
fail_magic: mov ecx,104
    jmp done
fail_version: mov ecx,105
done:
    add rsp,38h
    jmp ExitProcess
mainCRTStartup ENDP
END

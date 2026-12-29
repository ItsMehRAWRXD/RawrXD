OPTION CASEMAP:NONE
EXTERN CreateFileW:PROC
EXTERN ReadFile:PROC
EXTERN GetFileSizeEx:PROC
EXTERN GetLastError:PROC
EXTERN CloseHandle:PROC
EXTERN ExitProcess:PROC
PUBLIC mainCRTStartup
.data
path WORD 'F',':','\','r','a','w','r','x','d'
     WORD '\','a','c','c','e','p','t','a','n','c','e'
     WORD '\','g','c','f','_','p','o','s','i','t','i','v','e'
     WORD '_','f','i','x','t','u','r','e','.','t','x','t',0
expected_data BYTE "Genesis GCF acceptance fixture.",10
buffer BYTE 128 DUP(0)
bytes DWORD 0
read_error DWORD 0
file_size QWORD 0
handle QWORD ?
.code
mainCRTStartup PROC
    sub rsp,28h
    lea rcx,path
    mov edx,80000000h
    mov r8d,1
    xor r9d,r9d
    mov qword ptr [rsp+20h],3
    mov qword ptr [rsp+28h],80h
    mov qword ptr [rsp+30h],0
    call CreateFileW
    cmp rax,-1
    je fail1
    mov handle,rax
    mov rcx,handle
    lea rdx,file_size
    call GetFileSizeEx
    test eax,eax
    jz fail2
    cmp file_size,32
    jne fail6
    mov rcx,handle
    lea rdx,buffer
    mov r8d,32
    lea r9,bytes
    mov qword ptr [rsp+20h],0
    call ReadFile
    test eax,eax
    jz read_failed
    cmp bytes,32
    jne fail3
    lea rsi,buffer
    lea rdi,expected_data
    mov ecx,32
    repe cmpsb
    jne fail4
    mov rcx,handle
    call CloseHandle
    test eax,eax
    jz fail5
    xor ecx,ecx
    add rsp,28h
    jmp ExitProcess
fail1: mov ecx,1
    jmp done
read_failed:
    call GetLastError
    mov read_error,eax
    mov ecx,2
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
done: add rsp,28h
    jmp ExitProcess
mainCRTStartup ENDP
END

EXTERN CreateFileW:PROC
EXTERN GetLastError:PROC
EXTERN CloseHandle:PROC
EXTERN ExitProcess:PROC
.DATA
ALIGN 2
probePath WORD 0046h,003Ah,005Ch,0072h,0061h,0077h,0072h,0078h,0064h,005Ch,0067h,0065h,0070h,0069h,005Fh,0070h,0072h,006Fh,0062h,0065h,002Eh,0074h,006Dh,0070h,0
.CODE
PUBLIC probeCRTStartup
probeCRTStartup PROC FRAME
    sub rsp,38h
    .ALLOCSTACK 38h
    .ENDPROLOG
    lea rcx,probePath
    mov edx,40000000h
    xor r8d,r8d
    xor r9d,r9d
    mov QWORD PTR [rsp+20h],2
    mov QWORD PTR [rsp+28h],80h
    mov QWORD PTR [rsp+30h],0
    call CreateFileW
    cmp rax,-1
    je failed
    mov rcx,rax
    call CloseHandle
    xor ecx,ecx
    call ExitProcess
failed:
    call GetLastError
    mov ecx,eax
    call ExitProcess
probeCRTStartup ENDP
END

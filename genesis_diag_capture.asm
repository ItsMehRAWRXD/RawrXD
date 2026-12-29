; Diagnostic-only exception recorder. Not part of canonical Genesis.
INCLUDE genesis_g19.inc

EXTERN CreateFileA:PROC
EXTERN CreateFileW:PROC
EXTERN WriteFile:PROC
EXTERN AddVectoredExceptionHandler:PROC
EXTERN mainCRTStartup:PROC
EXTERN GetLastError:PROC
EXTERN ExitProcess:PROC

.DATA
ALIGN 8
g_diag_handle DQ -1
g_diag_path DW 'g','e','n','e','s','i','s','_','p','r','o','b','e','.','b','i','n',0
g_diag_last_error DD 0
ALIGN 8
g_diag_record DB 48 DUP (0)

.CODE
PUBLIC GenesisDiagHandler
GenesisDiagHandler PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    sub rsp,30h
    .ALLOCSTACK 30h
    .ENDPROLOG
    mov rsi,[rcx]
    mov rdi,[rcx+8]
    mov rbx,[g_diag_handle]
    cmp rbx,-1
    je diag_handler_epilogue
    mov eax,[rsi]
    mov DWORD PTR [g_diag_record+0],eax
    mov rax,[rsi+10h]
    mov QWORD PTR [g_diag_record+8],rax
    mov rax,[rsi+20h]
    mov QWORD PTR [g_diag_record+10h],rax
    mov rax,[rsi+28h]
    mov QWORD PTR [g_diag_record+18h],rax
    mov rax,[rdi+0F8h]
    mov QWORD PTR [g_diag_record+20h],rax
    mov rax,[rdi+098h]
    mov QWORD PTR [g_diag_record+28h],rax
    mov rcx,rbx
    lea rdx,g_diag_record
    mov r8d,30h
    lea r9,[rsp+28h]
    mov QWORD PTR [rsp+20h],0
    call WriteFile
    mov rcx,rbx
    mov rdx,rsi
    mov r8d,0B0h
    lea r9,[rsp+28h]
    mov QWORD PTR [rsp+20h],0
    call WriteFile
    mov rcx,rbx
    mov rdx,rdi
    mov r8d,04D0h
    lea r9,[rsp+28h]
    mov QWORD PTR [rsp+20h],0
    call WriteFile
    ; Diagnostic-only stack snapshot: eight QWORDs from ContextRecord.Rsp.
    ; This is appended after the fixed 1456-byte record and is not part of
    ; the canonical recorder ABI.
    mov rdx,[rdi+098h]
    test rdx,rdx
    jz diag_handler_epilogue
    mov rcx,rbx
    mov r8d,40h
    lea r9,[rsp+28h]
    mov QWORD PTR [rsp+20h],0
    call WriteFile
diag_handler_epilogue:
    add rsp,30h
    pop rdi
    pop rsi
    pop rbx
diag_done:
    xor eax,eax
    ret
GenesisDiagHandler ENDP

PUBLIC GenesisDiagOpen
GenesisDiagOpen PROC FRAME
    sub rsp,38h
    .ALLOCSTACK 38h
    .ENDPROLOG
    lea rcx,g_diag_path
    mov edx,40000000h
    mov r8d,1
    xor r9d,r9d
    mov QWORD PTR [rsp+20h],2
    mov QWORD PTR [rsp+28h],80h
    mov QWORD PTR [rsp+30h],0
    call CreateFileW
    mov [g_diag_handle],rax
    cmp rax,-1
    jne diag_open_ok
    call GetLastError
    mov [g_diag_last_error],eax
    add rsp,38h
    ret
diag_open_ok:
    xor eax,eax
    add rsp,38h
    ret
GenesisDiagOpen ENDP

PUBLIC diagCRTStartup
diagCRTStartup PROC FRAME
    sub rsp,48h
    .ALLOCSTACK 48h
    .ENDPROLOG
    call GenesisDiagOpen
    test eax,eax
    jz diag_init_ok
    mov ecx,eax
    call ExitProcess
diag_init_ok:
    mov ecx,1
    lea rdx,GenesisDiagHandler
    call AddVectoredExceptionHandler
    call mainCRTStartup
    add rsp,48h
    ret
diagCRTStartup ENDP
END

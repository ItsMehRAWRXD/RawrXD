INCLUDE genesis_veh_diag.inc

PUBLIC GenesisVeh_SetBoundary
PUBLIC GenesisVeh_Install

.DATA
ALIGN 16
g_veh_handle      DQ -1
g_veh_cookie      DQ 0
g_veh_boundary    DQ 0
g_veh_reentry     DD 0
g_veh_written     DD 0
g_veh_receipt     DB VEH_RECORD_SIZE DUP(0)
g_veh_path        DB 'F:\rawrxd\bin\genesis\sha_vectors_20261211\veh_receipt.bin',0

.CODE
GenesisVeh_SetBoundary PROC
    mov g_veh_boundary,rcx
    ret
GenesisVeh_SetBoundary ENDP

GenesisVeh_Exception PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    sub rsp,30h
    .ALLOCSTACK 30h
    .ENDPROLOG
    cmp g_veh_reentry,0
    jne veh_continue
    mov g_veh_reentry,1
    mov r10,rcx
    mov r11,[r10+00h]             ; EXCEPTION_RECORD*
    mov rax,[r10+08h]             ; CONTEXT*
    mov edx,[r11+00h]
    mov DWORD PTR [g_veh_receipt+010h],edx
    mov rdx,[r11+10h]
    mov QWORD PTR [g_veh_receipt+018h],rdx
    mov rdx,[r11+18h]             ; exception information[0]
    mov QWORD PTR [g_veh_receipt+0E8h],rdx
    mov rdx,[r11+20h]             ; exception information[1], fault address
    mov QWORD PTR [g_veh_receipt+0F0h],rdx
    mov rdx,[r11+18h]
    mov QWORD PTR [g_veh_receipt+0D0h],rdx
    mov rdx,[r11+20h]
    mov QWORD PTR [g_veh_receipt+028h],rdx
    mov rdx,[r11+28h]
    mov QWORD PTR [g_veh_receipt+020h],rdx
    mov rdx,[rax+078h]
    mov QWORD PTR [g_veh_receipt+040h],rdx
    mov rdx,[rax+080h]
    mov QWORD PTR [g_veh_receipt+048h],rdx
    mov rdx,[rax+088h]
    mov QWORD PTR [g_veh_receipt+050h],rdx
    mov rdx,[rax+090h]
    mov QWORD PTR [g_veh_receipt+058h],rdx
    mov rdx,[rax+098h]
    mov QWORD PTR [g_veh_receipt+060h],rdx
    mov rdx,[rax+0A0h]
    mov QWORD PTR [g_veh_receipt+068h],rdx
    mov rdx,[rax+0A8h]
    mov QWORD PTR [g_veh_receipt+070h],rdx
    mov rdx,[rax+0B0h]
    mov QWORD PTR [g_veh_receipt+078h],rdx
    mov rdx,[rax+0B8h]
    mov QWORD PTR [g_veh_receipt+080h],rdx
    mov rdx,[rax+0C0h]
    mov QWORD PTR [g_veh_receipt+088h],rdx
    mov rdx,[rax+0C8h]
    mov QWORD PTR [g_veh_receipt+090h],rdx
    mov rdx,[rax+0F8h]             ; faulting RIP
    mov QWORD PTR [g_veh_receipt+0D8h],rdx
    mov rdx,[rax+098h]             ; faulting RSP
    mov QWORD PTR [g_veh_receipt+0E0h],rdx
    mov rdx,[rax+0D0h]
    mov QWORD PTR [g_veh_receipt+098h],rdx
    mov rdx,[rax+0D8h]
    mov QWORD PTR [g_veh_receipt+0A0h],rdx
    mov rdx,[rax+0E0h]
    mov QWORD PTR [g_veh_receipt+0A8h],rdx
    mov rdx,[rax+0E8h]
    mov QWORD PTR [g_veh_receipt+0B0h],rdx
    mov rdx,[rax+0F0h]
    mov QWORD PTR [g_veh_receipt+0B8h],rdx
    mov rdx,g_veh_boundary
    mov QWORD PTR [g_veh_receipt+0C0h],rdx
    mov rax,VEH_MAGIC
    mov QWORD PTR [g_veh_receipt+000h],rax
    mov DWORD PTR [g_veh_receipt+008h],VEH_VERSION
    mov DWORD PTR [g_veh_receipt+00Ch],VEH_RECORD_SIZE
    mov rcx,g_veh_handle
    lea rdx,g_veh_receipt
    mov r8d,VEH_RECORD_SIZE
    lea r9,g_veh_written
    mov QWORD PTR [rsp+20h],0
    call WriteFile
    mov rcx,g_veh_handle
    call FlushFileBuffers
veh_continue:
    xor eax,eax
    add rsp,30h
    pop rsi
    pop rbx
    ret
GenesisVeh_Exception ENDP

GenesisVeh_Install PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp,40h
    .ALLOCSTACK 40h
    .ENDPROLOG
    lea rcx,g_veh_path
    mov edx,40000000h
    mov r8d,1
    xor r9d,r9d
    mov QWORD PTR [rsp+20h],2
    mov QWORD PTR [rsp+28h],80h
    mov QWORD PTR [rsp+30h],0
    call CreateFileA
    mov g_veh_handle,rax
    cmp rax,-1
    je veh_install_fail
    mov ecx,1
    lea rdx,GenesisVeh_Exception
    call AddVectoredExceptionHandler
    mov g_veh_cookie,rax
    test rax,rax
    jz veh_install_fail
    xor eax,eax
    add rsp,40h
    pop rbx
    ret
veh_install_fail:
    mov eax,1
    add rsp,40h
    pop rbx
    ret
GenesisVeh_Install ENDP

GenesisVeh_Remove PROC
    sub rsp,28h
    mov rcx,g_veh_cookie
    test rcx,rcx
    jz @F
    call RemoveVectoredExceptionHandler
@@:
    mov rcx,g_veh_handle
    cmp rcx,-1
    je @F
    call CloseHandle
@@:
    add rsp,28h
    ret
GenesisVeh_Remove ENDP
END



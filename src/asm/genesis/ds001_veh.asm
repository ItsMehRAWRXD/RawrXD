OPTION CASEMAP:NONE

EXTERNDEF AddVectoredExceptionHandler:PROC
EXTERNDEF RemoveVectoredExceptionHandler:PROC

PUBLIC DS001_VehHandler
PUBLIC DS001_InstallVeh
PUBLIC DS001_RemoveVeh
PUBLIC DS001_Checkpoint
PUBLIC DS001_FaultRecord

.data
ALIGN 8
DS001_Checkpoint QWORD 0
DS001_VehHandle QWORD 0
DS001_FaultRecord LABEL BYTE
    DQ 20 DUP(0)

.code
DS001_VehHandler PROC
    mov r10,[rcx]
    mov r11,[rcx+8]
    cmp dword ptr [r10],0C0000005h
    jne short veh_continue
    cmp dword ptr [r10+18h],2
    jb short veh_continue
    cmp qword ptr [DS001_FaultRecord],0
    jne short veh_continue
    mov eax,[r10]
    mov QWORD PTR [DS001_FaultRecord+8],rax
    mov rax,[r10+20h]
    mov QWORD PTR [DS001_FaultRecord+32],rax
    mov rax,[r10+28h]
    mov QWORD PTR [DS001_FaultRecord+24],rax
    mov rax,[r11+0F8h]
    mov QWORD PTR [DS001_FaultRecord+16],rax
    mov rax,[r11+098h]
    mov QWORD PTR [DS001_FaultRecord+40],rax
    mov rax,[DS001_Checkpoint]
    mov QWORD PTR [DS001_FaultRecord+48],rax
    mov qword ptr [DS001_FaultRecord],1
veh_continue:
    xor eax,eax
    ret
DS001_VehHandler ENDP

DS001_InstallVeh PROC FRAME
    sub rsp,28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov ecx,1
    lea rdx,DS001_VehHandler
    call AddVectoredExceptionHandler
    mov [DS001_VehHandle],rax
    add rsp,28h
    ret
DS001_InstallVeh ENDP

DS001_RemoveVeh PROC FRAME
    sub rsp,28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov rcx,[DS001_VehHandle]
    test rcx,rcx
    jz short remove_done
    call RemoveVectoredExceptionHandler
    mov qword ptr [DS001_VehHandle],0
    add rsp,28h
    ret
remove_done:
    mov eax,1
    add rsp,28h
    ret
DS001_RemoveVeh ENDP
END

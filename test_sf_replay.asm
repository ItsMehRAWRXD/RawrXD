option casemap:none
EXTERN Genesis_TestReplayCaptured:PROC
EXTERN sf_debug_branch:DWORD
EXTERN CreateFileA:PROC
EXTERN ReadFile:PROC
EXTERN CloseHandle:PROC
EXTERN ExitProcess:PROC
PUBLIC sf_replay_entry

.data
snapshot_name db "F:\rawrxd\genesis_sf_capture.bin",0

.data?
ALIGN 16
snapshot db 164320 dup(?)
ALIGN 8
replay_descriptor db 392 dup(?)
read_count dd ?

.code
sf_replay_entry PROC
    sub rsp,48h
    lea rcx,snapshot_name
    xor edx,edx
    mov r8d,1
    xor r9d,r9d
    mov dword ptr [rsp+20h],3
    mov dword ptr [rsp+28h],80h
    mov qword ptr [rsp+30h],0
    call CreateFileA
    cmp rax,-1
    je replay_fail
    mov qword ptr [rsp+38h],rax

    mov rcx,rax
    lea rdx,snapshot
    mov r8d,164320
    lea r9,read_count
    mov qword ptr [rsp+20h],0
    call ReadFile
    test eax,eax
    jz replay_close_fail
    cmp dword ptr [read_count],164320
    jne replay_close_fail
    cmp dword ptr [snapshot+163928],4
    jne replay_close_fail
    cmp dword ptr [snapshot+163932],4
    jne replay_close_fail

    lea rsi,snapshot+163928
    lea rdi,replay_descriptor
    mov ecx,49
    rep movsq

    ; Snapshot layout: magic(8), nodes(163840), candidate(80), descriptor(392).
    lea rcx,replay_descriptor
    lea rdx,snapshot+8
    lea r8,snapshot+163848
    mov r9d,13
    call Genesis_TestReplayCaptured
    cmp eax,1
    jne replay_report_fail

    mov rcx,qword ptr [rsp+38h]
    call CloseHandle
    xor ecx,ecx
    call ExitProcess

replay_close_fail:
    mov rcx,qword ptr [rsp+38h]
    call CloseHandle
replay_report_fail:
    mov ecx,dword ptr [sf_debug_branch]
    add ecx,10
    mov dword ptr [rsp+20h],ecx
    mov rdx,qword ptr [rsp+38h]
    test rdx,rdx
    jz replay_fail
    mov rcx,rdx
    call CloseHandle
    mov ecx,dword ptr [rsp+20h]
replay_fail:
    call ExitProcess
sf_replay_entry ENDP
END

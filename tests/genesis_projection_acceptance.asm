OPTION CASEMAP:NONE
EXTERN Genesis_UnifiedSyncBytes:PROC
EXTERN Genesis_UnifiedProjectionInit:PROC
EXTERN Genesis_UnifiedProjectionValidate:PROC
EXTERN Genesis_UnifiedProjectionRollback:PROC
EXTERN Genesis_UnifiedProjectionAcquire:PROC
EXTERN Genesis_UnifiedProjectionRelease:PROC
EXTERN Genesis_UnifiedProjectionPublish:PROC
EXTERN ExitProcess:PROC

.data
ALIGN 8
desc db 104 dup(0)
desc2 db 104 dup(0)
arena db 67648 dup(0)
mapf dd 1024 dup(0FFFFFFFFh)
mapr dd 1024 dup(0FFFFFFFFh)
prov db 65536 dup(0)

.code
PUBLIC mainCRTStartup
mainCRTStartup PROC
    sub rsp, 48h
    call Genesis_UnifiedSyncBytes
    cmp eax, 141504
    jne bad1
    lea rcx, desc
    lea rdx, arena
    mov r8d, 67648
    lea r9, mapf
    lea rax, mapr
    mov [rsp+20h], rax
    lea rax, prov
    mov [rsp+28h], rax
    mov QWORD PTR [rsp+30h], 65536
    call Genesis_UnifiedProjectionInit
    test eax, eax
    jz bad2
    lea rcx, desc
    call Genesis_UnifiedProjectionValidate
    test eax, eax
    jz bad3
    lea rcx, desc
    call Genesis_UnifiedProjectionRollback
    test eax, eax
    jnz bad4
    lea rcx, desc
    call Genesis_UnifiedProjectionValidate
    test eax, eax
    jnz bad5

    lea rcx, desc
    lea rdx, arena
    mov r8d, 67648
    lea r9, mapf
    call Genesis_UnifiedProjectionInit
    test eax, eax
    jz bad6
    lea rcx, desc2
    lea rdx, arena
    mov r8d, 67648
    lea r9, mapf
    lea rax, mapr
    mov [rsp+20h], rax
    lea rax, prov
    mov [rsp+28h], rax
    mov QWORD PTR [rsp+30h], 65536
    call Genesis_UnifiedProjectionInit
    test eax, eax
    jz bad7
    lea rcx, desc
    call Genesis_UnifiedProjectionAcquire
    test eax, eax
    jz bad8
    lea rcx, desc
    lea rdx, desc2
    call Genesis_UnifiedProjectionPublish
    cmp eax, -2
    jne bad9
    lea rcx, desc
    call Genesis_UnifiedProjectionRelease
    cmp eax, 0
    jne bad10
    lea rcx, desc
    lea rdx, desc2
    call Genesis_UnifiedProjectionPublish
    cmp eax, 1
    jne bad11
    xor ecx, ecx
    call ExitProcess
bad1: mov ecx, 201
    jmp exit_bad
bad2: mov ecx, 202
    jmp exit_bad
bad3: mov ecx, 203
    jmp exit_bad
bad4: mov ecx, 204
    jmp exit_bad
bad5: mov ecx, 205
    jmp exit_bad
bad6: mov ecx, 206
    jmp exit_bad
bad7: mov ecx, 207
    jmp exit_bad
bad8: mov ecx, 208
    jmp exit_bad
bad9: mov ecx, 209
    jmp exit_bad
bad10: mov ecx, 210
    jmp exit_bad
bad11: mov ecx, 211
exit_bad:
    call ExitProcess
    add rsp, 48h
    ret
mainCRTStartup ENDP
END

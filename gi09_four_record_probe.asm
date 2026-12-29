option casemap:none
.const
GENERIC_WRITE equ 40000000h
CREATE_ALWAYS equ 2
FILE_ATTRIBUTE_NORMAL equ 80h
.data
align 8
records db 384 dup(0)
canary dq 1122334455667788h
registry db (256*128) dup(0)
name_min db 'm','i','n',0
name_max db 'm','a','x',0
program db 8 dup(0)
path db 'gi09_four_records.bin',0
.code
extern SkillRegistryInit:proc
extern SkillRegister:proc
extern CreateFileA:proc
extern WriteFile:proc
extern CloseHandle:proc
extern ExitProcess:proc
mainCRTStartup proc
    sub rsp, 428h
    lea rcx, registry
    call SkillRegistryInit
    lea rbx, registry
    lea r11, records
    mov dword ptr [r11+0], 50524531h
    mov dword ptr [r11+4], 1
    mov qword ptr [r11+8], rbx
    mov qword ptr [r11+10h], rsp
    mov rax, canary
    mov qword ptr [r11+20h], rax
    lea rcx, name_min
    mov edx, 3
    mov r8d, 2
    lea r9, program
    mov dword ptr [rsp+20h], 8
    mov qword ptr [rsp+28h], 0
    mov dword ptr [rsp+30h], 1
    mov r10, rbx
    call SkillRegister
    mov dword ptr [r11+28h], eax

    lea r11, records+96
    mov dword ptr [r11+0], 504F5331h
    mov dword ptr [r11+4], 2
    mov qword ptr [r11+8], rbx
    mov qword ptr [r11+10h], rsp
    mov rax, canary
    mov qword ptr [r11+20h], rax

    lea r11, records+192
    mov dword ptr [r11+0], 50524532h
    mov dword ptr [r11+4], 3
    mov qword ptr [r11+8], rbx
    mov qword ptr [r11+10h], rsp
    mov rax, canary
    mov qword ptr [r11+20h], rax

    lea rcx, name_max
    mov edx, 3
    mov r8d, 2
    lea r9, program
    mov dword ptr [rsp+20h], 8
    mov qword ptr [rsp+28h], 0
    mov dword ptr [rsp+30h], 1
    mov r10, rbx
    call SkillRegister
    lea r11, records+288
    mov dword ptr [r11+0], 504F5332h
    mov dword ptr [r11+4], 4
    mov qword ptr [r11+8], rbx
    mov qword ptr [r11+10h], rsp
    mov dword ptr [r11+28h], eax

    lea rcx, path
    mov edx, GENERIC_WRITE
    xor r8d, r8d
    xor r9d, r9d
    mov qword ptr [rsp+20h], CREATE_ALWAYS
    mov qword ptr [rsp+28h], FILE_ATTRIBUTE_NORMAL
    xor eax, eax
    mov qword ptr [rsp+30h], rax
    call CreateFileA
    mov r12, rax
    mov rcx, r12
    lea rdx, records
    mov r8d, 384
    lea r9, [rsp+38h]
    mov qword ptr [rsp+20h], 0
    call WriteFile
    mov rcx, r12
    call CloseHandle
    xor ecx, ecx
    call ExitProcess
mainCRTStartup endp
end

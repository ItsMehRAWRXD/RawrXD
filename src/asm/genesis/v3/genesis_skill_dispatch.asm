option casemap:none
include genesis_skill.inc
; genesis_skill_dispatch.asm - run a registered skill by name.
PUBLIC SkillDispatch
EXTERN SkillLookup:PROC, SkillHash:PROC, gs_eval:PROC

.code
; SkillDispatch: RCX = registry, RDX = name, R8 = QWORD arguments,
; R9D = argument count, [stack] = QWORD* result. RAX = 1 ok, 0 rejected.
SkillDispatch PROC
    push rbx
    push rsi
    push rdi
    sub rsp, 20h
    mov rsi, r8
    mov edi, r9d
    test rsi, rsi
    jz sd_bad
    call SkillLookup
    test rax, rax
    jz sd_bad
    mov rbx, rax
    cmp dword ptr [rbx+SK_VALID], 1
    jne sd_bad
    cmp dword ptr [rbx+SK_BYTES], 64
    jne sd_bad
    movzx eax, word ptr [rbx+SK_ARGC]
    cmp eax, edi
    jne sd_bad
    lea rcx, [rbx+SK_PROG]
    mov edx, 64
    call SkillHash
    cmp rax, [rbx+SK_SIG]
    jne sd_bad
    lea rcx, [rbx+SK_PROG]
    mov rdx, [rsi]
    xor r8d, r8d
    cmp edi, 2
    jne sd_run
    mov r8, [rsi+8]
sd_run:
    mov r9, [rsp+60h]
    call gs_eval
    jmp sd_done
sd_bad:
    xor eax, eax
sd_done:
    add rsp, 20h
    pop rdi
    pop rsi
    pop rbx
    ret
SkillDispatch ENDP
END

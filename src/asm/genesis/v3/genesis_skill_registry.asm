option casemap:none
include genesis_skill.inc
; genesis_skill_registry.asm - bounded skill table with standard x64 arguments.
PUBLIC SkillHash, SkillRegister, SkillLookup
EXTERN gs_eval:PROC

.code
; SkillHash: RCX = bytes, RDX = length. RAX = FNV-1a 64.
SkillHash PROC
    mov rax, 0CBF29CE484222325h
    mov r9, 100000001B3h
sh_loop:
    test rdx, rdx
    jz sh_done
    movzx r8d, byte ptr [rcx]
    xor rax, r8
    imul rax, r9
    inc rcx
    dec rdx
    jmp sh_loop
sh_done:
    ret
SkillHash ENDP

; SkillLookup: RCX = registry, RDX = name. RAX = entry or 0.
SkillLookup PROC
    xor eax, eax
    test rcx, rcx
    jz sl_done
    test rdx, rdx
    jz sl_done
    mov r8d, [rcx]
    cmp r8d, SKILL_MAX
    ja sl_done
    lea r9, [rcx+8]
sl_entry:
    test r8d, r8d
    jz sl_done
    xor r10d, r10d
sl_cmp:
    mov r11b, [rdx+r10]
    cmp r11b, [r9+r10]
    jne sl_next
    test r11b, r11b
    jz sl_found
    inc r10d
    cmp r10d, 32
    jb sl_cmp
sl_next:
    add r9, SKILL_SIZE
    dec r8d
    jmp sl_entry
sl_found:
    mov rax, r9
sl_done:
    ret
SkillLookup ENDP

; SkillRegister: RCX = registry, RDX = name (1..31 chars), R8 = program,
; R9D = arity (1..2). An existing name is replaced.
; RAX = 1 stored, 0 invalid, 2 full.
SkillRegister PROC
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp, 30h
    mov rbx, rcx
    mov rsi, rdx
    mov r12, r8
    mov r13d, r9d
    test rbx, rbx
    jz sr_bad
    test rsi, rsi
    jz sr_bad
    test r12, r12
    jz sr_bad
    lea eax, [r13-1]
    cmp eax, 1
    ja sr_bad
    cmp dword ptr [rbx], SKILL_MAX
    ja sr_bad
    xor edi, edi
sr_len:
    cmp byte ptr [rsi+rdi], 0
    je sr_len_done
    inc edi
    cmp edi, 32
    jb sr_len
    jmp sr_bad
sr_len_done:
    test edi, edi
    jz sr_bad
    mov rcx, r12
    xor edx, edx
    xor r8d, r8d
    lea r9, [rsp+28h]
    call gs_eval
    test eax, eax
    jz sr_bad
    mov rcx, rbx
    mov rdx, rsi
    call SkillLookup
    test rax, rax
    jnz sr_store
    mov eax, [rbx]
    cmp eax, SKILL_MAX
    jae sr_full
    inc dword ptr [rbx]
    shl eax, 7
    lea rax, [rbx+rax+8]
sr_store:
    mov rbx, rax
    mov r8d, edi
    mov rdi, rbx
    xor eax, eax
    mov ecx, SKILL_SIZE/8
    rep stosq
    mov [rbx+SK_LEN], r8w
    mov [rbx+SK_ARGC], r13w
    mov ecx, r8d
    mov rdi, rbx
    rep movsb
    mov rsi, r12
    lea rdi, [rbx+SK_PROG]
    mov ecx, 8
    rep movsq
    mov dword ptr [rbx+SK_BYTES], 64
    mov dword ptr [rbx+SK_VALID], 1
    mov rcx, r12
    mov edx, 64
    call SkillHash
    mov [rbx+SK_SIG], rax
    mov eax, 1
    jmp sr_done
sr_full:
    mov eax, 2
    jmp sr_done
sr_bad:
    xor eax, eax
sr_done:
    add rsp, 30h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
SkillRegister ENDP
END

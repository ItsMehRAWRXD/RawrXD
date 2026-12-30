option casemap:none
include genesis_skill.inc
; genesis_compose.asm - run a chain of skills; each result feeds the next
; skill's first argument and the second argument stays fixed.
PUBLIC ComposeRun
EXTERN SkillDispatch:PROC, SkillLookup:PROC

.code
; ComposeRun: RCX = registry, RDX = array of name pointers, R8D = count (1..16),
; R9 = QWORD state[2] (x, y); state[0] holds the result. RAX = 1 ok, 0 rejected.
ComposeRun PROC
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp, 40h
    mov rbx, rcx
    mov rsi, rdx
    mov edi, r8d
    mov r12, r9
    test rsi, rsi
    jz cr_bad
    test r12, r12
    jz cr_bad
    lea eax, [rdi-1]
    cmp eax, 15
    ja cr_bad
    mov rax, [r12]
    mov [rsp+28h], rax
    mov rax, [r12+8]
    mov [rsp+30h], rax
    xor r13d, r13d
cr_loop:
    mov rcx, rbx
    mov rdx, [rsi+r13*8]
    call SkillLookup
    test rax, rax
    jz cr_bad
    movzx r9d, word ptr [rax+SK_ARGC]
    mov rcx, rbx
    mov rdx, [rsi+r13*8]
    lea r8, [rsp+28h]
    lea rax, [rsp+38h]
    mov [rsp+20h], rax
    call SkillDispatch
    test eax, eax
    jz cr_bad
    mov rax, [rsp+38h]
    mov [rsp+28h], rax
    inc r13d
    cmp r13d, edi
    jb cr_loop
    mov [r12], rax
    mov eax, 1
    jmp cr_done
cr_bad:
    xor eax, eax
cr_done:
    add rsp, 40h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
ComposeRun ENDP
END

; ==============================================================================
; registry.asm — Genesis skill registry (IC019)
; Architecture: Windows x64 MASM64, Zero-CRT
; ==============================================================================

INCLUDE genesis_g19.inc

OPTION CASEMAP:NONE

SKILL_CAPACITY      EQU 64
SKILL_FLAG_INVOKE   EQU 2

SKILL_REC STRUCT 8
    pName       DQ ?
    pProc       DQ ?
    arg_sig     DD ?
    ret_type    DD ?
    ctx_type    DD ?
    batch_id    DD ?
    module_id   DD ?
    flags       DD ?
SKILL_REC ENDS

.CONST
szSkillPrefix   DB "  - ", 0
szSkillNewline  DB 13, 10, 0

.DATA?
ALIGN 8
g_Skills        SKILL_REC SKILL_CAPACITY DUP(<>)
PUBLIC g_SkillCount
g_SkillCount    DWORD ?

.CODE

; RegistryWrite: RCX = handle, RDX = string -> EAX = 1 on full write
RegistryWrite PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 30h
    .allocstack 30h
    .endprolog
    xor     eax, eax
    test    rcx, rcx
    jz      rw_done
    cmp     rcx, INVALID_HANDLE_VALUE
    je      rw_done
    xor     ebx, ebx
rw_len:
    cmp     BYTE PTR [rdx + rbx], 0
    je      rw_go
    inc     ebx
    jmp     rw_len
rw_go:
    mov     r8d, ebx
    lea     r9, [rsp + 28h]
    mov     DWORD PTR [rsp + 28h], 0
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile
    test    eax, eax
    jz      rw_done
    xor     eax, eax
    cmp     DWORD PTR [rsp + 28h], ebx
    sete    al
rw_done:
    add     rsp, 30h
    pop     rbx
    ret
RegistryWrite ENDP

; Genesis_SkillInit: RCX = pCtx -> EAX = GEN_OK or GEN_ERR_ARGS
PUBLIC Genesis_SkillInit
Genesis_SkillInit PROC
    test    rcx, rcx
    jz      si_bad
    mov     DWORD PTR [g_SkillCount], 0
    xor     eax, eax
    ret
si_bad:
    mov     eax, GEN_ERR_ARGS
    ret
Genesis_SkillInit ENDP

; Genesis_SkillRegister: RCX = pCtx, RDX = pName, R8 = pProc, R9D = arg_sig
; Stack: ret_type, ctx_type, batch_id, module_id, flags
; -> EAX = 1 on success, 0 on failure
PUBLIC Genesis_SkillRegister
Genesis_SkillRegister PROC
    xor     eax, eax
    test    rcx, rcx
    jz      sr_ret
    test    rdx, rdx
    jz      sr_ret
    test    r8, r8
    jz      sr_ret
    mov     r10d, DWORD PTR [g_SkillCount]
    cmp     r10d, SKILL_CAPACITY
    jae     sr_ret
    imul    r11, r10, SIZEOF SKILL_REC
    lea     rax, g_Skills
    add     r11, rax
    mov     [r11].SKILL_REC.pName, rdx
    mov     [r11].SKILL_REC.pProc, r8
    mov     [r11].SKILL_REC.arg_sig, r9d
    mov     eax, DWORD PTR [rsp + 28h]
    mov     [r11].SKILL_REC.ret_type, eax
    mov     eax, DWORD PTR [rsp + 30h]
    mov     [r11].SKILL_REC.ctx_type, eax
    mov     eax, DWORD PTR [rsp + 38h]
    mov     [r11].SKILL_REC.batch_id, eax
    mov     eax, DWORD PTR [rsp + 40h]
    mov     [r11].SKILL_REC.module_id, eax
    mov     eax, DWORD PTR [rsp + 48h]
    mov     [r11].SKILL_REC.flags, eax
    inc     DWORD PTR [g_SkillCount]
    mov     eax, 1
sr_ret:
    ret
Genesis_SkillRegister ENDP

; Genesis_SkillInvoke: RCX = pCtx, EDX = index, R8 = arg1, R9 = arg2
; Calls a context-style skill as skill(pCtx, arg1, arg2).
; -> EAX = skill status, or GEN_ERR_ARGS when the skill cannot be invoked
PUBLIC Genesis_SkillInvoke
Genesis_SkillInvoke PROC
    test    rcx, rcx
    jz      sv_bad
    cmp     edx, DWORD PTR [g_SkillCount]
    jae     sv_bad
    mov     edx, edx
    imul    r10, rdx, SIZEOF SKILL_REC
    lea     rax, g_Skills
    add     r10, rax
    test    DWORD PTR [r10].SKILL_REC.flags, SKILL_FLAG_INVOKE
    jz      sv_bad
    mov     rdx, r8
    mov     r8, r9
    jmp     QWORD PTR [r10].SKILL_REC.pProc
sv_bad:
    mov     eax, GEN_ERR_ARGS
    ret
Genesis_SkillInvoke ENDP

; Genesis_SkillEnumerate: RCX = pCtx -> EAX = GEN_OK or error
PUBLIC Genesis_SkillEnumerate
Genesis_SkillEnumerate PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 20h
    .allocstack 20h
    .endprolog
    mov     eax, GEN_ERR_ARGS
    test    rcx, rcx
    jz      se_done
    mov     rbx, [rcx].GENESIS_CTX.hStdOut
    lea     rsi, g_Skills
    xor     edi, edi
se_loop:
    xor     eax, eax
    cmp     edi, DWORD PTR [g_SkillCount]
    jae     se_done
    mov     rcx, rbx
    lea     rdx, szSkillPrefix
    call    RegistryWrite
    test    eax, eax
    jz      se_fail
    mov     rcx, rbx
    mov     rdx, [rsi].SKILL_REC.pName
    call    RegistryWrite
    test    eax, eax
    jz      se_fail
    mov     rcx, rbx
    lea     rdx, szSkillNewline
    call    RegistryWrite
    test    eax, eax
    jz      se_fail
    add     rsi, SIZEOF SKILL_REC
    inc     edi
    jmp     se_loop
se_fail:
    mov     eax, GEN_ERR_VERIFY_FAIL
se_done:
    add     rsp, 20h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_SkillEnumerate ENDP

END

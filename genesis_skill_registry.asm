; ==============================================================================
; genesis_skill_registry.asm — Persistent executable skill registry
; Pure x64 MASM | Zero-CRT | No imports | Windows x64 ABI
;
; Stores independently learned programs as durable skills. Each skill entry:
;   name[32]      NUL-terminated semantic identifier (e.g. "min", "max")
;   name_len      WORD length of name excluding NUL
;   arg_count     WORD number of u64 arguments the program expects
;   program[64]   gs_eval bytecode (postfix: count, reserved, op/imm pairs)
;   program_bytes DWORD valid byte count in program[]
;   signature     QWORD FNV-1a digest over program bytes (change detection)
;   validated     DWORD 1 = passed independent gs_fit validation
;   reserved       DWORD padding
;
; Entry size: 128 bytes (aligned). Fixed capacity: MAX_SKILLS entries.
; All state lives in a caller-provided buffer (no .data? globals), so multiple
; registries can coexist and be persisted via genesis_skill_ramf.asm.
;
; Convention: all Skill* functions expect R10 = pRegistry on entry.
; ==============================================================================

OPTION CASEMAP:NONE

PUBLIC SkillRegistryInit
PUBLIC SkillRegister
PUBLIC SkillLookup
PUBLIC SkillGetEntry
PUBLIC SkillValidated
PUBLIC SkillSetValidated
PUBLIC SkillSignatureOf

MAX_SKILLS      EQU 256
SKILL_ENTRY_SIZE EQU 128
SKILL_NAME_OFF  EQU 0
SKILL_NAME_LEN_OFF EQU 32
SKILL_ARG_COUNT_OFF EQU 34
SKILL_PROGRAM_OFF EQU 36
SKILL_PROGRAM_BYTES_OFF EQU 100
SKILL_SIGNATURE_OFF EQU 104
SKILL_VALIDATED_OFF EQU 112
SKILL_RESERVED_OFF EQU 116

EXTERN Fnv1a64Hash:PROC

.code

; ------------------------------------------------------------------------------
; SkillRegistryInit
; RCX = pBuffer (caller-owned, MAX_SKILLS*SKILL_ENTRY_SIZE bytes)
; RAX = 1 initialized, 0 invalid args
; ------------------------------------------------------------------------------

SkillRegistryInit PROC FRAME
    push    rdi
    .pushreg rdi
    .endprolog

    test    rcx, rcx
    jz      sr_fail

    mov     rdi, rcx
    mov     rcx, MAX_SKILLS * SKILL_ENTRY_SIZE / 8
    xor     eax, eax
    cld
    rep     stosq

    mov     eax, 1
    jmp     sr_done

sr_fail:
    xor     eax, eax

sr_done:
    pop     rdi
    ret
SkillRegistryInit ENDP

; ------------------------------------------------------------------------------
; SkillRegister
; RCX = pName (ASCII, NUL-terminated)
; RDX = nameLen (bytes, excluding NUL)
; R8D = argCount
; R9  = pProgram (gs_eval bytecode)
; [RSP+40] = programBytes (DWORD)
; [RSP+48] = signature (QWORD) — caller may pass 0 to auto-compute
; [RSP+56] = validated (DWORD)
; R10 = pRegistry
; RAX = skill index (0..MAX_SKILLS-1) or -1 on failure / duplicate name
; ------------------------------------------------------------------------------

SkillRegister PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    sub     rsp, 40h
    .allocstack 40h
    .endprolog

    mov     rbx, rcx                 ; rbx = pName
    mov     rsi, rdx                 ; rsi = nameLen
    mov     rdi, r8                  ; rdi = argCount
    mov     r12, r9                  ; r12 = pProgram
    mov     eax, DWORD PTR [rsp + 090h] ; programBytes from Win64 caller
    mov     DWORD PTR [rsp + 20h], eax
    mov     rax, QWORD PTR [rsp + 098h] ; signature (may be 0)
    mov     QWORD PTR [rsp + 28h], rax
    mov     eax, DWORD PTR [rsp + 0A0h] ; validated
    mov     DWORD PTR [rsp + 30h], eax

    test    rbx, rbx
    jz      srr_fail
    test    rsi, rsi
    jz      srr_fail
    test    r12, r12
    jz      srr_fail
    test    r10, r10
    jz      srr_fail

    ; Save nameLen and argCount (rep movsb will clobber RSI/RDI).
    mov     WORD PTR [rsp + 38h], si   ; nameLen
    mov     WORD PTR [rsp + 3Ah], di   ; argCount

    ; ------------------------------------------------------------------
    ; Phase 1: check for duplicate name (linear scan)
    ; ------------------------------------------------------------------
    xor     r9d, r9d                 ; r9d = index

srr_scan:
    cmp     r9d, MAX_SKILLS
    jae     srr_full

    mov     rax, r9
    imul    rax, SKILL_ENTRY_SIZE
    add     rax, r10                 ; rax = entry ptr

    cmp     BYTE PTR [rax], 0
    je      srr_do_register          ; empty slot -> register here

    ; Compare names: name_len must match, then byte-by-byte
    movzx   ecx, WORD PTR [rax + SKILL_NAME_LEN_OFF]
    cmp     ecx, esi
    jne     srr_next

    ; Lengths match; compare bytes
    mov     r8, rbx                  ; source: query name
    mov     r13, rax                 ; entry ptr
    add     r13, SKILL_NAME_OFF
    xor     rcx, rcx                 ; byte index

srr_name_cmp:
    cmp     rcx, rsi
    je      srr_duplicate            ; all bytes matched
    movzx   edx, BYTE PTR [r8 + rcx]
    cmp     dl, BYTE PTR [r13 + rcx]
    jne     srr_next
    inc     rcx
    jmp     srr_name_cmp

srr_duplicate:
    mov     eax, -1
    jmp     srr_done

srr_next:
    inc     r9d
    jmp     srr_scan

srr_full:
    ; No empty slot found (registry full)
    mov     eax, -1
    jmp     srr_done

srr_do_register:
    ; rax already = entry ptr (r9 index * ENTRY_SIZE + r10)
    ; Restore saved nameLen and argCount.
    movzx   esi, WORD PTR [rsp + 38h] ; nameLen
    movzx   edi, WORD PTR [rsp + 3Ah] ; argCount

    ; Copy name (nameLen bytes + NUL terminator)
    mov     rdx, rax
    add     rdx, SKILL_NAME_OFF
    mov     rdi, rdx                 ; dest
    mov     rsi, rbx                 ; source
    movzx   ecx, WORD PTR [rsp + 38h] ; byte count
    rep     movsb
    mov     BYTE PTR [rdi], 0        ; NUL-terminate (rdi = dest + nameLen)

    ; Store name_len
    movzx   ecx, WORD PTR [rsp + 38h]
    mov     WORD PTR [rax + SKILL_NAME_LEN_OFF], cx

    ; Store arg_count
    movzx   ecx, WORD PTR [rsp + 3Ah]
    mov     WORD PTR [rax + SKILL_ARG_COUNT_OFF], cx

    ; Copy program bytes
    mov     rdx, rax
    add     rdx, SKILL_PROGRAM_OFF
    mov     rsi, r12                 ; source program
    mov     rdi, rdx                 ; dest
    mov     ecx, DWORD PTR [rsp + 20h] ; programBytes
    rep     movsb

    ; Store program_bytes
    mov     ecx, DWORD PTR [rsp + 20h]
    mov     DWORD PTR [rax + SKILL_PROGRAM_BYTES_OFF], ecx

    ; Store signature (auto-compute if 0)
    mov     rax, QWORD PTR [rsp + 28h]
    test    rax, rax
    jnz     srr_sig_stored
    ; Auto-compute FNV-1a over program bytes
    mov     rcx, r10
    mov     r8, r9
    imul    r8, SKILL_ENTRY_SIZE
    add     rcx, r8
    add     rcx, SKILL_PROGRAM_OFF
    mov     edx, DWORD PTR [rsp + 20h] ; programBytes
    mov     DWORD PTR [rsp + 3Ch], r9d  ; preserve index across hash helper
    mov     QWORD PTR [rsp + 40h], r10  ; preserve registry across hash helper
    call    Fnv1a64Hash
    mov     QWORD PTR [rsp + 28h], rax
srr_sig_stored:
    mov     r9d, DWORD PTR [rsp + 3Ch]
    mov     r10, QWORD PTR [rsp + 40h]
    mov     rax, QWORD PTR [rsp + 28h]
    mov     rcx, r10
    mov     r8, r9
    imul    r8, SKILL_ENTRY_SIZE
    add     rcx, r8
    add     rcx, SKILL_SIGNATURE_OFF
    mov     QWORD PTR [rcx], rax

    ; Store validated flag
    mov     eax, DWORD PTR [rsp + 30h]
    mov     rcx, r10
    mov     r8, r9
    imul    r8, SKILL_ENTRY_SIZE
    add     rcx, r8
    add     rcx, SKILL_VALIDATED_OFF
    mov     DWORD PTR [rcx], eax

    ; Return skill index
    mov     eax, r9d
    jmp     srr_done

srr_fail:
    xor     eax, eax
    dec     eax                      ; -1

srr_done:
    add     rsp, 40h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
SkillRegister ENDP

; ------------------------------------------------------------------------------
; SkillLookup
; RCX = pName (ASCII, NUL-terminated)
; RDX = nameLen (bytes)
; R10 = pRegistry
; RAX = skill index or -1
; ------------------------------------------------------------------------------

SkillLookup PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    mov     rbx, rcx                 ; pName
    mov     rsi, rdx                 ; nameLen
    test    rbx, rbx
    jz      srl_fail
    test    rsi, rsi
    jz      srl_fail
    test    r10, r10
    jz      srl_fail

    xor     r9d, r9d                 ; index

srl_scan:
    cmp     r9d, MAX_SKILLS
    jae     srl_fail

    mov     rax, r9
    imul    rax, SKILL_ENTRY_SIZE
    add     rax, r10                 ; entry ptr

    cmp     BYTE PTR [rax], 0
    je      srl_next                 ; empty slot

    movzx   ecx, WORD PTR [rax + SKILL_NAME_LEN_OFF]
    cmp     ecx, esi
    jne     srl_next

    mov     r8, rbx
    lea     r11, [rax + SKILL_NAME_OFF]
    xor     rcx, rcx

srl_name_cmp:
    cmp     rcx, rsi
    je      srl_found
    movzx   edx, BYTE PTR [r8 + rcx]
    cmp     dl, BYTE PTR [r11 + rcx]
    jne     srl_next
    inc     rcx
    jmp     srl_name_cmp

srl_next:
    inc     r9d
    jmp     srl_scan

srl_found:
    mov     eax, r9d
    jmp     srl_done

srl_fail:
    mov     eax, -1

srl_done:
    add     rsp, 20h
    pop     rsi
    pop     rbx
    ret
SkillLookup ENDP

; ------------------------------------------------------------------------------
; SkillGetEntry
; RAX = skill index
; RDX = pOutEntry (caller-owned, >= SKILL_ENTRY_SIZE bytes)
; R10 = pRegistry
; Returns 1 OK, 0 invalid index
; ------------------------------------------------------------------------------

SkillGetEntry PROC FRAME
    push    rdi
    .pushreg rdi
    push    rsi
    .pushreg rsi
    .endprolog

    test    r10, r10
    jz      sge_fail
    cmp     eax, MAX_SKILLS
    jae     sge_fail
    test    edx, edx
    jz      sge_fail

    mov     esi, eax
    imul    rsi, SKILL_ENTRY_SIZE
    add     rsi, r10                 ; source entry
    mov     rdi, rdx                 ; dest
    mov     ecx, SKILL_ENTRY_SIZE / 8
    cld
    rep     movsq

    mov     eax, 1
    jmp     sge_done

sge_fail:
    xor     eax, eax

sge_done:
    pop     rsi
    pop     rdi
    ret
SkillGetEntry ENDP

; ------------------------------------------------------------------------------
; SkillValidated
; RAX = skill index
; R10 = pRegistry
; Returns validated flag (0 or 1)
; ------------------------------------------------------------------------------

SkillValidated PROC FRAME
    .endprolog

    test    r10, r10
    jz      sv_fail
    cmp     eax, MAX_SKILLS
    jae     sv_fail

    mov     rcx, rax
    imul    rcx, SKILL_ENTRY_SIZE
    add     rcx, r10
    add     rcx, SKILL_VALIDATED_OFF
    mov     eax, DWORD PTR [rcx]
    ret

sv_fail:
    xor     eax, eax
    ret
SkillValidated ENDP

; ------------------------------------------------------------------------------
; SkillSetValidated
; RAX = skill index, EDX = validated flag (0 or 1)
; R10 = pRegistry
; Returns 1 OK, 0 invalid
; ------------------------------------------------------------------------------

SkillSetValidated PROC FRAME
    .endprolog

    test    r10, r10
    jz      ssv_fail
    cmp     eax, MAX_SKILLS
    jae     ssv_fail

    mov     rcx, rax
    imul    rcx, SKILL_ENTRY_SIZE
    add     rcx, r10
    add     rcx, SKILL_VALIDATED_OFF
    mov     DWORD PTR [rcx], edx
    mov     eax, 1
    ret

ssv_fail:
    xor     eax, eax
    ret
SkillSetValidated ENDP

; ------------------------------------------------------------------------------
; SkillSignatureOf
; RAX = skill index
; RDX = pOutSignature (QWORD*)
; R10 = pRegistry
; Returns 1 OK, 0 invalid
; ------------------------------------------------------------------------------

SkillSignatureOf PROC FRAME
    .endprolog

    test    r10, r10
    jz      sso_fail
    cmp     eax, MAX_SKILLS
    jae     sso_fail
    test    rdx, rdx
    jz      sso_fail

    mov     rcx, rax
    imul    rcx, SKILL_ENTRY_SIZE
    add     rcx, r10
    add     rcx, SKILL_SIGNATURE_OFF
    mov     rax, QWORD PTR [rcx]
    mov     QWORD PTR [rdx], rax
    mov     eax, 1
    ret

sso_fail:
    xor     eax, eax
    ret
SkillSignatureOf ENDP

END

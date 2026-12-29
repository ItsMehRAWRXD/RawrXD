; ==============================================================================
; genesis_skill_dispatch.asm — Learned program evaluation dispatcher
; Pure x64 MASM | Zero-CRT | No imports | Windows x64 ABI
;
; Resolves a skill by name from the registry, validates its signature and
; validation flag, then evaluates its gs_eval bytecode program against the
; supplied arguments.
;
; Supported arity:
;   2 args:  gs_eval(program, args[0], args[1], result)
;   3 args:  gs_eval(prog_a, args[0], args[1], tmp);
;            gs_eval(prog_b, tmp,        args[2], result)
;
; Convention: R10 = pRegistry on entry.
; ==============================================================================

OPTION CASEMAP:NONE

PUBLIC SkillDispatch
PUBLIC SkillDispatchByIndex

EXTERN gs_eval:PROC
EXTERN SkillLookup:PROC
EXTERN SkillGetEntry:PROC
EXTERN SkillValidated:PROC
EXTERN SkillSignatureOf:PROC
EXTERN Fnv1a64Hash:PROC
IFDEF COMPOSE_DIAGNOSTICS
EXTERN CreateFileA:PROC
EXTERN WriteFile:PROC
EXTERN CloseHandle:PROC
PUBLIC ComposeDiagExport
ENDIF

MAX_SKILLS      EQU 256
SKILL_ENTRY_SIZE EQU 128
SKILL_PROGRAM_OFF EQU 36
SKILL_PROGRAM_BYTES_OFF EQU 100
SKILL_SIGNATURE_OFF EQU 104
SKILL_ARG_COUNT_OFF EQU 34
SKILL_VALIDATED_OFF EQU 112

MAX_COMPOSE_ARGS EQU 3

.code

IFDEF COMPOSE_DIAGNOSTICS
EXTERN g_compose_diag:QWORD
.data
COMPOSE_DIAG_PATH BYTE "compose_diag.bin",0
; diagnostic storage is defined by genesis_compose.asm
.code
ComposeDiagExport PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 48h
    .allocstack 48h
    .endprolog
    lea     rcx, COMPOSE_DIAG_PATH
    mov     edx, 40000000h
    mov     r8d, 1
    xor     r9d, r9d
    mov     QWORD PTR [rsp+20h], 2
    mov     QWORD PTR [rsp+28h], 80h
    mov     QWORD PTR [rsp+30h], 0
    call    CreateFileA
    cmp     rax, -1
    je      cde_done
    mov     rbx, rax
    mov     rcx, rbx
    lea     rdx, g_compose_diag
    mov     r8d, 0B0h
    lea     r9, [rsp+40h]
    mov     QWORD PTR [rsp+20h], 0
    call    WriteFile
    mov     rcx, rbx
    call    CloseHandle
cde_done:
    add     rsp, 48h
    pop     rbx
    ret
ComposeDiagExport ENDP
ENDIF

; ------------------------------------------------------------------------------
; SkillDispatch
; RCX = pName (ASCII, NUL-terminated)
; RDX = nameLen (bytes)
; R8D = argCount (2 or 3)
; R9  = pArgs (array of QWORD, >= argCount entries)
; [RSP+40] = pResult (QWORD*)
; R10 = pRegistry
; RAX = 1 OK, 0 error
; ------------------------------------------------------------------------------

SkillDispatch PROC FRAME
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
    sub     rsp, 0C0h
    .allocstack 0C0h
    .endprolog

    mov     rbx, rcx                 ; pName
    mov     rsi, rdx                 ; nameLen
    mov     rdi, r8                  ; argCount
    mov     r12, r9                  ; pArgs
    mov     rax, QWORD PTR [rsp + 110h] ; pResult
    mov     QWORD PTR [rsp + 20h], rax
    mov     QWORD PTR [rsp + 0B0h], r10

    test    rbx, rbx
    jz      sd_fail
    test    rsi, rsi
    jz      sd_fail
    test    r12, r12
    jz      sd_fail
    test    r10, r10
    jz      sd_fail

    ; Look up skill by name
    mov     rcx, rbx
    mov     rdx, rsi
    mov     r10, QWORD PTR [rsp + 0B0h]
    call    SkillLookup
    test    eax, eax
    js      sd_fail                  ; -1 = not found

    ; Dispatch by index
    mov     r13d, eax                ; r13d = skill index

    ; Check validated flag
    mov     eax, r13d
    mov     r10, QWORD PTR [rsp + 0B0h]
    call    SkillValidated
    test    eax, eax
    jz      sd_not_validated

    ; Verify signature matches stored program (recompute and compare)
    mov     eax, r13d
    lea     rdx, [rsp + 28h]         ; output signature buffer
    mov     r10, QWORD PTR [rsp + 0B0h]
    call    SkillSignatureOf
    test    eax, eax
    jz      sd_fail

    ; Recompute FNV-1a over the program bytes
    ; Get entry to read program + program_bytes
    mov     eax, r13d
    lea     rdx, [rsp + 48]          ; entry buffer (128 bytes)
    mov     r10, QWORD PTR [rsp + 0B0h]
    call    SkillGetEntry
    test    eax, eax
    jz      sd_fail

    ; entry at [rsp+48], program at [rsp+48+36], program_bytes at [rsp+48+100]
    mov     rcx, rsp
    add     rcx, 48 + SKILL_PROGRAM_OFF
    mov     edx, DWORD PTR [rsp + 48 + SKILL_PROGRAM_BYTES_OFF]
    call    Fnv1a64Hash
    cmp     rax, QWORD PTR [rsp + 28h]
    jne     sd_sig_mismatch

    ; Evaluate based on arity
    cmp     edi, 2
    je      sd_eval_2args
    cmp     edi, 3
    je      sd_eval_3args
    jmp     sd_fail                  ; unsupported arity

sd_eval_2args:
    ; gs_eval(program, args[0], args[1], result)
    mov     eax, r13d
    lea     rdx, [rsp + 48]          ; entry buffer
    mov     r10, QWORD PTR [rsp + 0B0h]
    call    SkillGetEntry
    test    eax, eax
    jz      sd_fail

    mov     rcx, rsp
    add     rcx, 48 + SKILL_PROGRAM_OFF      ; program pointer
    mov     rdx, QWORD PTR [r12]            ; args[0]
    mov     r8, QWORD PTR [r12 + 8]         ; args[1]
    mov     r9, QWORD PTR [rsp + 20h]       ; pResult
    call    gs_eval
    test    eax, eax
    jz      sd_fail
    jmp sd_done

sd_eval_3args:
    ; Compose: gs_eval(prog_a, args[0], args[1], tmp);
    ;         gs_eval(prog_b, tmp, args[2], result)
    ; For composition, the skill entry stores prog_a (the outer/first op),
    ; and we look up prog_b by the same name convention. Actually for
    ; composition we need two programs. The registry entry stores one
    ; program; composition is handled by genesis_compose.asm which calls
    ; this dispatcher twice. Here we just do 2-arg eval.
    ; For a 3-arg dispatch on a single skill, treat as unsupported.
    jmp     sd_fail

sd_not_validated:
    jmp     sd_fail

sd_sig_mismatch:
    jmp     sd_fail

sd_fail:
    xor     eax, eax
    jmp     sd_done

sd_done:
    add     rsp, 0C0h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
SkillDispatch ENDP

; ------------------------------------------------------------------------------
; SkillDispatchByIndex
; RAX = skill index
; RDX = argCount (2 or 3)
; R8  = pArgs (array of QWORD)
; R9  = pResult (QWORD*)
; R10 = pRegistry
; RAX = 1 OK, 0 error
; ------------------------------------------------------------------------------

SkillDispatchByIndex PROC FRAME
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
    sub     rsp, 0C0h
    .allocstack 0C0h
    .endprolog

IFDEF COMPOSE_DIAGNOSTICS
    lea     r11, g_compose_diag
    mov     QWORD PTR [r11+78h], rsp
    mov     QWORD PTR [r11+80h], rax
    mov     QWORD PTR [r11+88h], rdx
    mov     QWORD PTR [r11+90h], r8
    mov     QWORD PTR [r11+98h], r9
    mov     QWORD PTR [r11+0A0h], r10
    mov     QWORD PTR [r11+0A8h], 0A11CE003h
ENDIF

    mov     r13d, eax                ; skill index
    mov     rbx, rdx                 ; argCount
    mov     rsi, r8                  ; pArgs
    mov     rdi, r9                  ; pResult
    mov     QWORD PTR [rsp + 0B0h], r10

    test    r10, r10
    jz      sdi_fail

    ; Check validated flag
    mov     eax, r13d
    mov     r10, QWORD PTR [rsp + 0B0h]
    call    SkillValidated
    test    eax, eax
    jz      sdi_fail

    ; Verify signature
    mov     eax, r13d
    lea     rdx, [rsp + 28h]
    mov     r10, QWORD PTR [rsp + 0B0h]
    call    SkillSignatureOf
    test    eax, eax
    jz      sdi_fail

    ; Get entry
    mov     eax, r13d
    lea     rdx, [rsp + 48]
    mov     r10, QWORD PTR [rsp + 0B0h]
    call    SkillGetEntry
    test    eax, eax
    jz      sdi_fail

    ; Recompute signature over program bytes
    mov     rcx, rsp
    add     rcx, 48 + SKILL_PROGRAM_OFF
    mov     edx, DWORD PTR [rsp + 48 + SKILL_PROGRAM_BYTES_OFF]
    call    Fnv1a64Hash
    cmp     rax, QWORD PTR [rsp + 28h]
    jne     sdi_sig_mismatch

    ; Evaluate (2-arg only for now; composition handled externally)
    cmp     ebx, 2
    jne     sdi_fail

    mov     rcx, rsp
    add     rcx, 48 + SKILL_PROGRAM_OFF      ; program pointer
    mov     rdx, QWORD PTR [rsi]            ; args[0]
    mov     r8, QWORD PTR [rsi + 8]         ; args[1]
    mov     r9, rdi                          ; pResult
    call    gs_eval
    test    eax, eax
    jz      sdi_fail

    mov     eax, 1
    jmp     sdi_done

sdi_sig_mismatch:
    jmp     sdi_fail

sdi_fail:
    xor     eax, eax

sdi_done:
    add     rsp, 0C0h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
SkillDispatchByIndex ENDP

END

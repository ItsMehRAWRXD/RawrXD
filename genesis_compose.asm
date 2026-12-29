; ==============================================================================
; genesis_compose.asm — Bounded skill composition
; Pure x64 MASM | Zero-CRT | No imports | Windows x64 ABI
;
; Composes two independently learned binary skills into a new three-input
; solution by chaining their gs_eval evaluations:
;
;     compose(a, b, x, y, z):
;         tmp  = eval(a, x, y)
;         result = eval(b, tmp, z)
;
; Example: clamp(x, lo, hi) = min(max(x, lo), hi)
;     compose("max", "min", x, lo, hi)
;         tmp  = max(x, lo)
;         result = min(tmp, hi)
;
; Both skills must be registered and validated in the same registry.
;
; Interface (Windows x64 ABI):
;   RCX = pNameA (ASCII, NUL-terminated)
;   RDX = nameLenA (bytes)
;   R8  = pNameB (ASCII, NUL-terminated)
;   R9  = nameLenB (bytes)
;   Stack arg 5 = pArgs (QWORD[3]: args[0], args[1], args[2])
;   Stack arg 6 = pResult (QWORD*)
;   R10 = pRegistry
;   RAX = 1 OK, 0 error
;
; Stack layout (after prologue):
;   [rsp+00..1F]  shadow space (32 bytes)
;   [rsp+20..27]  pArgs saved (from stack arg 5)
;   [rsp+28..2F]  pResult saved (from stack arg 6)
;   [rsp+30..37]  tmp result from skill A (QWORD)
;   [rsp+38..3F]  composed arg[0] = tmp (QWORD)
;   [rsp+40..47]  composed arg[1] = args[2] (QWORD)
; ------------------------------------------------------------------------------

OPTION CASEMAP:NONE

PUBLIC ComposeEval

MAX_SKILLS      EQU 256

EXTERN SkillLookup:PROC
EXTERN SkillDispatchByIndex:PROC
IFDEF COMPOSE_DIAGNOSTICS
EXTERN ComposeDiagExport:PROC
ENDIF

.code

IFDEF COMPOSE_DIAGNOSTICS
.data
PUBLIC g_compose_diag
g_compose_diag LABEL BYTE
    dq 24 dup (0)
.code
ENDIF

; ------------------------------------------------------------------------------
; ComposeEval
; Prologue: 5 pushes (40 bytes) + sub rsp, 60h (96 bytes) = 0x88 adjustment.
; Stack args 5,6 arrive at [entry_rsp+40], [entry_rsp+48] (standard ABI).
; After prologue: [rsp+0xB0], [rsp+0xB8].
; ------------------------------------------------------------------------------

ComposeEval PROC FRAME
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
    sub     rsp, 60h
    .allocstack 60h
    .endprolog

IFDEF COMPOSE_DIAGNOSTICS
    lea     r11, g_compose_diag
    mov     QWORD PTR [r11+0C0h], 0A11CE200h
    mov     QWORD PTR [r11+0C8h], rsp
ENDIF

    mov     rbx, rcx                 ; rbx = pNameA
    mov     rsi, rdx                 ; rsi = nameLenA
    mov     rdi, r8                  ; rdi = pNameB
    mov     r12, r9                  ; r12 = nameLenB
    mov     QWORD PTR [rsp + 48h], r10 ; preserve registry for diagnostic export/reloads

    ; Read stack-passed args (standard ABI: arg5 at [entry_rsp+40],
    ; arg6 at [entry_rsp+48]; after 0x88 prologue adjustment: [rsp+0xB0], [rsp+0xB8])
    mov     rax, QWORD PTR [rsp + 0B0h] ; pArgs from standard Win64 stack arg 5
    mov     QWORD PTR [rsp + 20h], rax  ; save pArgs
    mov     rax, QWORD PTR [rsp + 0B8h] ; pResult from standard Win64 stack arg 6
    mov     QWORD PTR [rsp + 28h], rax  ; save pResult

    test    rbx, rbx
    jz      ce_fail
    test    rsi, rsi
    jz      ce_fail
    test    rdi, rdi
    jz      ce_fail
    test    r12, r12
    jz      ce_fail
    test    r10, r10
    jz      ce_fail

    ; ------------------------------------------------------------------
    ; Step 1: Look up skill A
    ; ------------------------------------------------------------------
    mov     rcx, rbx                 ; pNameA
    mov     rdx, rsi                 ; nameLenA
    call    SkillLookup
    test    eax, eax
    js      ce_fail                  ; not found

    mov     r13d, eax                ; r13d = indexA

    ; ------------------------------------------------------------------
    ; Step 2: Evaluate skill A on args[0], args[1] → tmp
    ; ------------------------------------------------------------------
    mov     eax, r13d                ; skill index
    mov     edx, 2                   ; argCount = 2
    mov     r8, QWORD PTR [rsp + 20h] ; pArgs -> args[0] at [r8], args[1] at [r8+8]
    lea     r9, [rsp + 30h]          ; tmp on stack
    mov     r10, QWORD PTR [rsp + 48h]
IFDEF COMPOSE_DIAGNOSTICS
    lea     r11, g_compose_diag
    mov     QWORD PTR [r11+00h], rsp
    mov     QWORD PTR [r11+08h], r13
    mov     QWORD PTR [r11+10h], r10
    mov     QWORD PTR [r11+18h], r8
    mov     QWORD PTR [r11+20h], r9
    mov     QWORD PTR [r11+28h], 0A11CE001h
    mov     eax, r13d
    mov     edx, 2
    mov     r8, QWORD PTR [rsp + 20h]
    lea     r9, [rsp + 30h]
    mov     r10, QWORD PTR [rsp + 48h]
ENDIF
    call    SkillDispatchByIndex
    test    eax, eax
    jz      ce_fail

    ; ------------------------------------------------------------------
    ; Step 3: Look up skill B
    ; ------------------------------------------------------------------
    mov     rcx, rdi                 ; pNameB
    mov     rdx, r12                 ; nameLenB
    call    SkillLookup
    test    eax, eax
    js      ce_fail                  ; not found

    mov     r13d, eax                ; r13d = indexB

    ; ------------------------------------------------------------------
    ; Step 4: Evaluate skill B on tmp, args[2] → pResult
    ; ------------------------------------------------------------------
    mov     eax, r13d                ; skill index
    mov     edx, 2                   ; argCount = 2
    mov     rax, QWORD PTR [rsp + 30h] ; tmp
    mov     QWORD PTR [rsp + 38h], rax      ; composed[0] = tmp
    mov     rax, QWORD PTR [rsp + 20h]      ; pArgs
    mov     rax, QWORD PTR [rax + 16]       ; args[2] (pArgs + 16 bytes)
    mov     QWORD PTR [rsp + 40h], rax      ; composed[1] = args[2]
    lea     r8, [rsp + 38h]                 ; r8 = pointer to {tmp, args[2]}
    mov     r9, QWORD PTR [rsp + 28h]       ; pResult
    mov     eax, r13d
    mov     r10, QWORD PTR [rsp + 48h]
IFDEF COMPOSE_DIAGNOSTICS
    lea     r11, g_compose_diag
    mov     QWORD PTR [r11+40h], rsp
    mov     QWORD PTR [r11+48h], r13
    mov     QWORD PTR [r11+50h], r10
    mov     QWORD PTR [r11+58h], r8
    mov     QWORD PTR [r11+60h], r9
    mov     QWORD PTR [r11+68h], rax
    mov     QWORD PTR [r11+70h], 0A11CE002h
ENDIF
    call    SkillDispatchByIndex
    test    eax, eax
    jz      ce_fail

    mov     eax, 1
    jmp     ce_done

ce_fail:
    xor     eax, eax

ce_done:
    add     rsp, 60h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
ComposeEval ENDP

END

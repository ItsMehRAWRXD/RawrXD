; ==============================================================================
; genesis_skill_host.asm — Unified Genesis skill runtime (batch mode)
; Pure x64 MASM | Zero-CRT | Windows x64 ABI
;
;   --train <name> "<examples>"   Train & register a skill
;   --save <path>                 Persist registry to disk
;   --load <path>                 Restore registry from disk
;   --eval "<expr>"               Evaluate expression (e.g. min(20,9))
;   --compose <a> <b> <v1> <v2> <v3>  Compose two skills
;   (no args)                     Interactive REPL (stub)
;
; Example format: "x1,y1,z1;x2,y2,z2;...|v1,v2,w1;..."
; ==============================================================================

INCLUDE genesis_g19.inc

OPTION CASEMAP:NONE

PUBLIC mainCRTStartup
PUBLIC PrintA

EXTERN ExprParse:PROC
EXTERN SkillRegistryInit:PROC
EXTERN SkillRegister:PROC
EXTERN SkillLookup:PROC
EXTERN SkillDispatchByIndex:PROC
EXTERN SkillSave:PROC
EXTERN SkillLoad:PROC
EXTERN ComposeEval:PROC
EXTERN SkillValidated:PROC
EXTERN gs_fit:PROC

STD_INPUT_HANDLE  EQU -10
STD_OUTPUT_HANDLE EQU -11
STD_ERROR_HANDLE  EQU -12

SKILL_BUFFER_SIZE EQU (256 * 128)
GS_DESCBYTES      EQU 392

.DATA
ALIGN 8

szBanner      BYTE "Genesis Native Skill Runtime", 13, 10, 0
szBannerL     EQU $ - szBanner
szPrompt      BYTE "genesis> ", 0
szPromptL     EQU $ - szPrompt
szUsage       BYTE "--train <name> <examples> | --save <path> | --load <path> | --eval <expr> | --compose <a> <b> <v1> <v2> <v3>", 13, 10, 0
szUsageL      EQU $ - szUsage
szOkTrain     BYTE "Skill trained and registered.", 13, 10, 0
szOkTrainL    EQU $ - szOkTrain
szOkSave      BYTE "Skills persisted.", 13, 10, 0
szOkSaveL     EQU $ - szOkSave
szDbgT1       BYTE "T1", 13, 10, 0
szDbgT1b      BYTE "T1b", 13, 10, 0
szDbgT2       BYTE "T2", 13, 10, 0
szDbgT3       BYTE "T3", 13, 10, 0
szDbgT4       BYTE "T4", 13, 10, 0
szDbgT5       BYTE "T5", 13, 10, 0
szDbgPE0      BYTE "PE0", 13, 10, 0
szDbgPE1      BYTE "PE1", 13, 10, 0
szDbgPE2      BYTE "PE2", 13, 10, 0
szDbgPE3      BYTE "PE3", 13, 10, 0
szDbgPE4      BYTE "PE4", 13, 10, 0
szDbgPEX      BYTE "PEX", 0
szDbgGF0      BYTE "GF0", 13, 10, 0
szDbgGF1      BYTE "GF1", 13, 10, 0
szDbgS0       BYTE "S0", 13, 10, 0
szDbgS1       BYTE "S1", 13, 10, 0
szDbgS2       BYTE "S2", 13, 10, 0
szDbgS3       BYTE "S3", 13, 10, 0
szDbgS4       BYTE "S4", 13, 10, 0
szDbgSCP      BYTE "SCP", 13, 10, 0
szDbgSCF      BYTE "SCF", 13, 10, 0
szOkLoad      BYTE "Skills restored.", 13, 10, 0
szOkLoadL     EQU $ - szOkLoad
szErrTrain    BYTE "Training failed.", 13, 10, 0
szErrTrainL   EQU $ - szErrTrain
szErrEval     BYTE "Evaluation failed.", 13, 10, 0
szErrEvalL    EQU $ - szErrEval
szErrArgs     BYTE "Invalid arguments.", 13, 10, 0
szErrArgsL    EQU $ - szErrArgs
szUnknown     BYTE "Unknown command.", 13, 10, 0
szUnknownL    EQU $ - szUnknown
szNotValid    BYTE "Skill not validated.", 13, 10, 0
szNotValidL   EQU $ - szNotValid
szResult      BYTE "Result: ", 0
szResultL     EQU $ - szResult
szNewline     BYTE 13, 10, 0
szNewlineL    EQU $ - szNewline

wOptTrain     DW '-', '-', 't', 'r', 'a', 'i', 'n', 0
wOptSave      DW '-', '-', 's', 'a', 'v', 'e', 0
wOptLoad      DW '-', '-', 'l', 'o', 'a', 'd', 0
wOptEval      DW '-', '-', 'e', 'v', 'a', 'l', 0
wOptCompose   DW '-', '-', 'c', 'o', 'm', 'p', 'o', 's', 'e', 0
wOptHelp      DW '-', '-', 'h', 'e', 'l', 'p', 0

.CODE

; ------------------------------------------------------------------------------
; StrCmpW: RCX = pW1, RDX = pW2 -> EAX = 0 if equal
; ------------------------------------------------------------------------------
StrCmpW PROC FRAME
    .ENDPROLOG
@@loop:
    movzx   eax, WORD PTR [rcx]
    movzx   r8d, WORD PTR [rdx]
    sub     eax, r8d
    jnz     @@done
    test    r8d, r8d
    jz      @@done
    add     rcx, 2
    add     rdx, 2
    jmp     @@loop
@@done:
    ret
StrCmpW ENDP

; ------------------------------------------------------------------------------
; WStrLenW: RCX = pWStr -> RAX = char count
; ------------------------------------------------------------------------------
WStrLenW PROC FRAME
    .ENDPROLOG
    xor     rax, rax
@@loop:
    cmp     WORD PTR [rcx + rax*2], 0
    je      @@done
    inc     rax
    jmp     @@loop
@@done:
    ret
WStrLenW ENDP

; ------------------------------------------------------------------------------
; PrintW: RCX = hHandle, RDX = pWStr
; ------------------------------------------------------------------------------
PrintW PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 38h
    .ALLOCSTACK 38h
    .endprolog
    mov     QWORD PTR [rsp + 30h], rax
    mov     rbx, rcx
    mov     rsi, rdx
    cmp     rbx, INVALID_HANDLE_VALUE
    je      pw_exit
    test    rbx, rbx
    jz      pw_exit
    test    rsi, rsi
    jz      pw_exit
    xor     r8d, r8d
pw_len:
    cmp     WORD PTR [rsi + r8*2], 0
    je      pw_write
    inc     r8d
    jmp     pw_len
pw_write:
    test    r8d, r8d
    jz      pw_exit
    shl     r8d, 1
    mov     DWORD PTR [rsp + 28h], 0
    mov     QWORD PTR [rsp + 20h], 0
    lea     r9, [rsp + 28h]
    mov     rcx, rbx
    mov     rdx, rsi
    call    WriteFile
pw_exit:
    mov     rax, QWORD PTR [rsp + 30h]
    add     rsp, 38h
    pop     rsi
    pop     rbx
    ret
PrintW ENDP

; ------------------------------------------------------------------------------
; PrintA: RCX = hHandle, RDX = pStrA -> preserves RAX
; ------------------------------------------------------------------------------
PrintA PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 38h
    .ALLOCSTACK 38h
    .ENDPROLOG
    mov     QWORD PTR [rsp + 30h], rax
    mov     rbx, rcx
    mov     rsi, rdx
    cmp     rbx, INVALID_HANDLE_VALUE
    je      pa_exit
    test    rbx, rbx
    jz      pa_exit
    test    rsi, rsi
    jz      pa_exit
    xor     r8d, r8d
pa_length:
    cmp     BYTE PTR [rsi + r8], 0
    je      pa_write
    inc     r8d
    jmp     pa_length
pa_write:
    test    r8d, r8d
    jz      pa_exit
    mov     DWORD PTR [rsp + 28h], 0
    mov     QWORD PTR [rsp + 20h], 0
    lea     r9, [rsp + 28h]
    mov     rcx, rbx
    mov     rdx, rsi
    call    WriteFile
pa_exit:
    mov     rax, QWORD PTR [rsp + 30h]
    add     rsp, 38h
    pop     rsi
    pop     rbx
    ret
PrintA ENDP

; ------------------------------------------------------------------------------
; PrintU64: RCX = hHandle, RDX = u64 value
; ------------------------------------------------------------------------------
PrintU64 PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 58h
    .ALLOCSTACK 58h
    .endprolog
    mov     QWORD PTR [rsp + 50h], rdx
    mov     rbx, rcx
    lea     r10, [rsp + 50h]
    xor     rcx, rcx
    mov     r8d, 10
pu64_loop:
    xor     edx, edx
    mov     rax, QWORD PTR [rsp + 50h]
    div     r8d
    mov     QWORD PTR [rsp + 50h], rax
    add     dl, '0'
    dec     r10
    mov     BYTE PTR [r10], dl
    inc     rcx
    mov     rax, QWORD PTR [rsp + 50h]
    test    rax, rax
    jnz     pu64_loop
    mov     QWORD PTR [rsp + 30h], r10
    mov     DWORD PTR [rsp + 2Ch], ecx
    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    test    rax, rax
    jz      pu64_exit
    cmp     rax, INVALID_HANDLE_VALUE
    je      pu64_exit
    mov     rcx, rax
    mov     rdx, QWORD PTR [rsp + 30h]
    mov     r8d, DWORD PTR [rsp + 2Ch]
    lea     r9, [rsp + 28h]
    mov     DWORD PTR [rsp + 28h], 0
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile
pu64_exit:
    add     rsp, 58h
    pop     rbx
    ret
PrintU64 ENDP

; ------------------------------------------------------------------------------
; ParseU64FromWStr: RCX = pWStr (cursor, updated) -> RAX = u64, RDX = 1 ok / 0 fail
; Advances RCX past the number.
; ------------------------------------------------------------------------------
ParseU64FromWStr PROC FRAME
    .ENDPROLOG
    mov     r8, rcx                  ; r8 = cursor (volatile)
    xor     rax, rax                 ; rax = accumulated value
    xor     r9d, r9d                 ; r9d = digit count
w2u_loop:
    movzx   r10, WORD PTR [r8]       ; r10 = current char
    cmp     r10b, '0'
    jb      w2u_done
    cmp     r10b, '9'
    ja      w2u_done
    mov     r11, rax
    imul    rax, 10
    sub     r10b, '0'
    add     rax, r10
    add     r8, 2
    inc     r9d
    jmp     w2u_loop
w2u_done:
    cmp     r9d, 0
    je      w2u_fail
    mov     rcx, r8                  ; update cursor
    mov     rdx, 1
    ret
w2u_fail:
    xor     rax, rax
    xor     rdx, rdx
    ret
ParseU64FromWStr ENDP

; ==============================================================================
; mainCRTStartup
; Stack layout (0x120 bytes allocated):
;   [rsp+00..1F]  shadow
;   [rsp+20]      hStdOut
;   [rsp+28]      hStdErr
;   [rsp+30]      hStdIn
;   [rsp+38]      pRegistry
;   [rsp+40]      pName (train/compose A)
;   [rsp+48]      nameLen (train/compose A)
;   [rsp+50]      pExamples / pNameB (compose B)
;   [rsp+58]      pDescriptor / nameLenB (compose B)
;   [rsp+60]      pProgram (gs_fit output, 64 bytes: 60..9F)
;   [rsp+A0]      expr output buffer (104 bytes: A0..107)
;   [rsp+108]     result value (8 bytes)
;   [rsp+110]     skill index (4 bytes)
; ==============================================================================

mainCRTStartup PROC FRAME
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
    sub     rsp, 0120h
    .ALLOCSTACK 0120h
    .endprolog

    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    mov     [rsp + 20h], rax
    mov     ecx, STD_ERROR_HANDLE
    call    GetStdHandle
    mov     [rsp + 28h], rax
    mov     ecx, STD_INPUT_HANDLE
    call    GetStdHandle
    mov     [rsp + 30h], rax

    mov     r13, [rsp + 20h]             ; hStdOut

    mov     rcx, r13
    lea     rdx, szBanner
    call    PrintA

    call    GetCommandLineW
    mov     rcx, rax
    lea     rdx, [rsp + 32]
    call    CommandLineToArgvW
    test    rax, rax
    jz      @@repl_only
    mov     rsi, rax                     ; argvW
    mov     edi, DWORD PTR [rsp + 32]    ; argc

    ; Allocate skill registry buffer
    xor     ecx, ecx
    mov     rdx, SKILL_BUFFER_SIZE
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    test    rax, rax
    jz      @@fail_oom
    mov     [rsp + 38h], rax
    mov     r10, rax

    mov     rcx, QWORD PTR [rsp + 38h]   ; pRegistry for SkillRegistryInit
    call    SkillRegistryInit
    test    eax, eax
    jz      @@fail_oom

    mov     r12d, 1                      ; argv index

@@arg_loop:
    cmp     r12d, edi
    jge     @@repl_only

    mov     rcx, QWORD PTR [rsi + r12 * 8]
    lea     rdx, wOptTrain
    call    StrCmpW
    test    eax, eax
    je      @@do_train

    mov     rcx, QWORD PTR [rsi + r12 * 8]
    lea     rdx, wOptSave
    call    StrCmpW
    test    eax, eax
    je      @@do_save

    mov     rcx, QWORD PTR [rsi + r12 * 8]
    lea     rdx, wOptLoad
    call    StrCmpW
    test    eax, eax
    je      @@do_load

    mov     rcx, QWORD PTR [rsi + r12 * 8]
    lea     rdx, wOptEval
    call    StrCmpW
    test    eax, eax
    je      @@do_eval

    mov     rcx, QWORD PTR [rsi + r12 * 8]
    lea     rdx, wOptCompose
    call    StrCmpW
    test    eax, eax
    je      @@do_compose

    mov     rcx, QWORD PTR [rsi + r12 * 8]
    lea     rdx, wOptHelp
    call    StrCmpW
    test    eax, eax
    je      @@do_help

    jmp @@unknown_arg

; ----- --train -----
@@do_train:
    inc     r12d
    cmp     r12d, edi
    jge     @@bad_args
    mov     rcx, QWORD PTR [rsi + r12 * 8]
    mov     [rsp + 40h], rcx
    call    WStrLenW
    mov     [rsp + 48h], rax
    inc     r12d
    cmp     r12d, edi
    jge     @@bad_args
    mov     rcx, QWORD PTR [rsi + r12 * 8]
    mov     [rsp + 50h], rcx

    xor     ecx, ecx
    mov     rdx, GS_DESCBYTES
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    test    rax, rax
    jz      @@fail_oom
    mov     [rsp + 58h], rax
    mov     rdi, rax
    mov     rcx, GS_DESCBYTES / 8
    xor     rax, rax
    cld
    rep     stosq

    mov     rcx, r13
    lea     rdx, szDbgT1
    call    PrintA

    mov     rcx, QWORD PTR [rsp + 50h]
    mov     rdx, QWORD PTR [rsp + 58h]

    mov     QWORD PTR [rsp + 0C8h], rsp   ; save RSP before ParseExamples

    call    ParseExamples

    mov     QWORD PTR [rsp + 0D0h], rsp   ; save RSP after ParseExamples
    test    eax, eax
    mov     DWORD PTR [rsp + 0C0h], eax   ; save ParseExamples result
    mov     rcx, r13
    lea     rdx, szDbgS0
    call    PrintA
    mov     rcx, QWORD PTR [rsp + 0C8h]
    mov     rdx, QWORD PTR [rsp + 0D0h]
    call    PrintU64
    mov     rcx, r13
    lea     rdx, szDbgS1
    call    PrintA
    mov     rax, QWORD PTR [rsp + 0C8h]
    cmp     rax, QWORD PTR [rsp + 0D0h]
    jne     @@stack_corrupt_parse

    mov     rdx, QWORD PTR [rsp + 0C0h]
    call    PrintU64
    mov     rcx, r13
    lea     rdx, szNewline
    call    PrintA
    jz      @@train_fail

    mov     rcx, r13
    lea     rdx, szDbgT1b
    call    PrintA

    mov     rcx, QWORD PTR [rsp + 58h]
    mov     edx, GS_DESCBYTES
    lea     r8, [rsp + 60h]
    mov     rcx, r13
    lea     rdx, szDbgGF0
    call    PrintA
    mov     rcx, QWORD PTR [rsp + 58h]
    mov     edx, GS_DESCBYTES
    lea     r8, [rsp + 60h]
    call    gs_fit
    mov     rcx, r13
    lea     rdx, szDbgGF1
    call    PrintA
    mov     QWORD PTR [rsp + 0B0h], rax   ; save gs_fit return value
    mov     rcx, r13
    mov     rdx, QWORD PTR [rsp + 0B0h]
    call    PrintU64
    mov     rcx, r13
    lea     rdx, szNewline
    call    PrintA
    mov     eax, DWORD PTR [rsp + 0B0h]   ; reload gs_fit return value
    test    eax, eax
    jz      @@train_fail
    cmp     eax, 2
    je      @@train_fail

    mov     rcx, r13
    lea     rdx, szDbgT2
    call    PrintA

    mov     rcx, r13
    lea     rdx, szDbgT3
    call    PrintA

    mov     rcx, QWORD PTR [rsp + 40h]
    mov     rdx, QWORD PTR [rsp + 48h]
    mov     r8d, 2
    mov     r9, QWORD PTR [rsp + 60h]
    mov     r10, QWORD PTR [rsp + 38h]   ; pRegistry
    mov     QWORD PTR [rsp + 0A8h], 64     ; programBytes
    mov     QWORD PTR [rsp + 0B0h], 0      ; signature (auto)
    mov     QWORD PTR [rsp + 0B8h], 1      ; validated
    call    SkillRegister
    test    eax, eax
    js      @@train_fail

    mov     rcx, r13
    lea     rdx, szDbgT3
    call    PrintA

    mov     rcx, r13
    lea     rdx, szOkTrain
    call    PrintA

    mov     rcx, r13
    lea     rdx, szDbgT4
    call    PrintA

    mov     rcx, QWORD PTR [rsp + 58h]
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree

    mov     rcx, r13
    lea     rdx, szDbgT5
    call    PrintA

    inc     r12d
    jmp @@arg_loop

@@stack_corrupt_parse:
    mov     rcx, r13
    lea     rdx, szDbgSCP
    call    PrintA
    jmp @@train_fail

@@train_fail:
    mov     rcx, QWORD PTR [rsp + 58h]
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    mov     rcx, r13
    lea     rdx, szErrTrain
    call    PrintA
    mov     r12d, 1
    jmp @@cleanup

; ----- --save -----
@@do_save:
    inc     r12d
    cmp     r12d, edi
    jge     @@bad_args
    mov     rcx, QWORD PTR [rsp + 38h]
    mov     rdx, QWORD PTR [rsi + r12 * 8]
    call    SkillSave
    test    eax, eax
    jz      @@fail_io
    mov     rcx, r13
    lea     rdx, szOkSave
    call    PrintA
    inc     r12d
    jmp @@arg_loop

; ----- --load -----
@@do_load:
    inc     r12d
    cmp     r12d, edi
    jge     @@bad_args
    mov     rcx, QWORD PTR [rsp + 38h]
    mov     rdx, QWORD PTR [rsi + r12 * 8]
    call    SkillLoad
    test    eax, eax
    jz      @@fail_io
    mov     rcx, r13
    lea     rdx, szOkLoad
    call    PrintA
    inc     r12d
    jmp @@arg_loop

; ----- --eval -----
@@do_eval:
    inc     r12d
    cmp     r12d, edi
    jge     @@bad_args
    mov     rcx, QWORD PTR [rsi + r12 * 8]
    lea     rdx, [rsp + 0A0h]
    mov     r8d, 104
    call    ExprParse
    test    eax, eax
    jz      @@eval_fail

    movzx   ecx, WORD PTR [rsp + 0A0h + 32]  ; op_len
    test    ecx, ecx
    jz      @@eval_fail

    mov     rcx, rsp
    add     rcx, 0A0h
    movzx   rdx, WORD PTR [rsp + 0A0h + 32] ; nameLen
    mov     r10, QWORD PTR [rsp + 38h]      ; pRegistry
    call    SkillLookup
    test    eax, eax
    js      @@eval_fail

    mov     [rsp + 110h], eax             ; save skill index

    mov     r10, QWORD PTR [rsp + 38h]    ; pRegistry
    mov     eax, [rsp + 110h]             ; skill index
    call    SkillValidated
    test    eax, eax
    jz      @@not_valid

    movzx   ecx, WORD PTR [rsp + 0A0h + 34] ; arg_count
    cmp     ecx, 2
    jne     @@eval_fail

    mov     rdx, QWORD PTR [rsp + 0A0h + 36] ; args[0]
    mov     r8, QWORD PTR [rsp + 0A0h + 44]  ; args[1]
    lea     r9, [rsp + 108h]                 ; result
    mov     eax, [rsp + 110h]                ; skill index
    mov     r10, QWORD PTR [rsp + 38h]       ; pRegistry
    call    SkillDispatchByIndex
    test    eax, eax
    jz      @@eval_fail

    mov     rcx, r13
    lea     rdx, szResult
    call    PrintA
    mov     rdx, QWORD PTR [rsp + 108h]
    mov     rcx, r13
    call    PrintU64
    mov     rcx, r13
    lea     rdx, szNewline
    call    PrintA

    inc     r12d
    jmp @@arg_loop

@@eval_fail:
    mov     rcx, r13
    lea     rdx, szErrEval
    call    PrintA
    mov     r12d, 1
    jmp @@cleanup

@@not_valid:
    mov     rcx, r13
    lea     rdx, szNotValid
    call    PrintA
    mov     r12d, 1
    jmp @@cleanup

; ----- --compose -----
@@do_compose:
    inc     r12d
    cmp     r12d, edi
    jge     @@bad_args
    mov     rcx, QWORD PTR [rsi + r12 * 8]   ; pNameA
    mov     [rsp + 40h], rcx
    call    WStrLenW
    mov     [rsp + 48h], rax                 ; nameLenA
    inc     r12d
    cmp     r12d, edi
    jge     @@bad_args
    mov     rcx, QWORD PTR [rsi + r12 * 8]   ; pNameB
    mov     [rsp + 50h], rcx
    call    WStrLenW
    mov     [rsp + 58h], rax                 ; nameLenB
    inc     r12d
    mov     eax, r12d
    add     eax, 2
    cmp     eax, edi
    jl      @@bad_args

    ; Parse v1, v2, v3
    mov     rcx, QWORD PTR [rsi + r12 * 8]
    call    ParseU64FromWStr
    test    eax, eax
    jz      @@bad_args
    mov     QWORD PTR [rsp + 60h], rax       ; v1
    inc     r12d

    mov     rcx, QWORD PTR [rsi + r12 * 8]
    call    ParseU64FromWStr
    test    eax, eax
    jz      @@bad_args
    mov     QWORD PTR [rsp + 68h], rax       ; v2
    inc     r12d

    mov     rcx, QWORD PTR [rsi + r12 * 8]
    call    ParseU64FromWStr
    test    eax, eax
    jz      @@bad_args
    mov     QWORD PTR [rsp + 70h], rax       ; v3

    ; ComposeEval(nameA, nameLenA, nameB, nameLenB, pArgs[3], &result)
    mov     rcx, QWORD PTR [rsp + 40h]
    mov     rdx, QWORD PTR [rsp + 48h]
    mov     r8, QWORD PTR [rsp + 50h]
    mov     r9, QWORD PTR [rsp + 58h]
    mov     r10, QWORD PTR [rsp + 38h]       ; pRegistry

    lea     rax, [rsp + 60h]                 ; pArgs -> v1,v2,v3
    mov     QWORD PTR [rsp + 00h], rax       ; arg5 storage at [old_rsp+0]
    lea     rax, [rsp + 108h]                ; pResult
    mov     QWORD PTR [rsp + 08h], rax       ; arg6 storage at [old_rsp+8]

    sub     rsp, 20h                         ; create shadow space
    call    ComposeEval
    add     rsp, 20h

    test    eax, eax
    jz      @@eval_fail

    mov     rcx, r13
    lea     rdx, szResult
    call    PrintA
    mov     rdx, QWORD PTR [rsp + 108h]
    mov     rcx, r13
    call    PrintU64
    mov     rcx, r13
    lea     rdx, szNewline
    call    PrintA

    inc     r12d
    jmp @@arg_loop

; ----- --help -----
@@do_help:
    mov     rcx, r13
    lea     rdx, szUsage
    call    PrintA
    jmp @@cleanup

@@unknown_arg:
    mov     rcx, r13
    lea     rdx, szUnknown
    call    PrintA
    mov     r12d, GEN_ERR_ARGS
    jmp @@cleanup

@@bad_args:
    mov     rcx, r13
    lea     rdx, szUnknown
    call    PrintA
    mov     r12d, GEN_ERR_ARGS
    jmp @@cleanup

@@fail_io:
    mov     rcx, r13
    lea     rdx, szErrArgs
    call    PrintA
    mov     r12d, 1
    jmp @@cleanup

@@fail_oom:
    mov     rcx, r13
    lea     rdx, szErrArgs
    call    PrintA
    mov     r12d, GEN_ERR_OOM
    jmp @@cleanup

@@repl_only:
    mov     rcx, r13
    lea     rdx, szPrompt
    call    PrintA
    jmp @@cleanup

@@done:
    mov     rcx, r13
    lea     rdx, szOkTrain
    call    PrintA

@@cleanup:
    mov     rcx, QWORD PTR [rsp + 38h]
    test    rcx, rcx
    jz      @@exit
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree

@@exit:
    mov     ecx, r12d
    call    ExitProcess
mainCRTStartup ENDP

; ==============================================================================
; ParseExamples: RCX = pExamples (WCHAR*), RDX = pDescriptor
;   Format: "x1,y1,z1;x2,y2,z2;...|v1,v2,w1;..."
;   RAX = 1 ok, 0 fail
; ==============================================================================

ParseExamples PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r14
    .pushreg r14
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .endprolog

    mov     rbx, rcx                 ; rbx = cursor (pExamples)
    mov     rsi, rdx                 ; rsi = pDescriptor
    mov     QWORD PTR [rsp + 20h], r13   ; save hStdOut (nonvolatile r13)

    mov     DWORD PTR [rsi], 0       ; training_count
    mov     DWORD PTR [rsi + 4], 0   ; validation_count

    xor     r10d, r10d               ; training_count
    xor     r11d, r11d               ; validation_count
    mov     r12d, 8                  ; write offset (starts at GS_TRAIN=8)
    xor     r14d, r14d               ; r14d = mode: 0=training, 1=validation

    mov     rcx, QWORD PTR [rsp + 20h]   ; hStdOut
    lea     rdx, szDbgPE0
    call    PrintA

    mov     rcx, QWORD PTR [rsp + 20h]   ; hStdOut
    lea     rdx, szDbgPE1
    call    PrintA

@@next_example:
    ; Parse x
    mov     rcx, rbx
    mov     QWORD PTR [rsp + 20h], r10   ; save training_count (valid stack slot)
    call    ParseU64FromWStr
    mov     r10, QWORD PTR [rsp + 20h]   ; restore training_count
    test    eax, eax
    jz      @@parse_done
    mov     QWORD PTR [rsi + r12], rax
    add     r12, 8
    mov     rbx, rcx                 ; sync cursor past parsed value

    mov     rcx, r13
    lea     rdx, szDbgPE2
    call    PrintA

    ; Expect ','
    movzx   eax, WORD PTR [rbx]
    cmp     ax, ','
    je      @@skip_comma
    cmp     ax, ';'
    je      @@example_sep
    cmp     ax, '|'
    je      @@switch_mode
    cmp     ax, 0
    je      @@parse_done
    jmp @@parse_done

@@skip_comma:
    add     rbx, 2
    ; Parse y
    mov     rcx, rbx
    mov     QWORD PTR [rsp + 20h], r10   ; save training_count
    call    ParseU64FromWStr
    mov     r10, QWORD PTR [rsp + 20h]   ; restore training_count
    test    eax, eax
    jz      @@parse_done
    mov     QWORD PTR [rsi + r12], rax
    add     r12, 8
    mov     rbx, rcx                 ; sync cursor past parsed value

    mov     rcx, r13
    lea     rdx, szDbgPE3
    call    PrintA

    ; Expect ','
    movzx   eax, WORD PTR [rbx]
    cmp     ax, ','
    je      @@skip_comma2
    jmp @@parse_done

@@skip_comma2:
    add     rbx, 2
    ; Parse z
    mov     rcx, rbx
    mov     QWORD PTR [rsp + 20h], r10   ; save training_count
    call    ParseU64FromWStr
    mov     r10, QWORD PTR [rsp + 20h]   ; restore training_count
    test    eax, eax
    jz      @@parse_done
    mov     QWORD PTR [rsi + r12], rax
    add     r12, 8
    mov     rbx, rcx                 ; sync cursor past parsed value

    mov     rcx, r13
    lea     rdx, szDbgPE4
    call    PrintA

    cmp     r14d, 0
    je      @@inc_train
    inc     r11d
    jmp @@example_sep

@@inc_train:
    inc     r10d

@@example_sep:
    movzx   eax, WORD PTR [rbx]
    cmp     ax, ';'
    je      @@next_ex_sep
    cmp     ax, '|'
    je      @@switch_mode
    cmp     ax, 0
    je      @@parse_done
    jmp @@parse_done

@@next_ex_sep:
    add     rbx, 2
    jmp     @@next_example

@@switch_mode:
    cmp     r14d, 0
    jne     @@parse_done
    mov     r14d, 1
    mov     DWORD PTR [rsi], r10d
    mov     r12d, 200
    add     rbx, 2
    jmp     @@next_example

@@parse_done:
    mov     rcx, QWORD PTR [rsp + 20h]   ; hStdOut
    lea     rdx, szDbgPE4
    call    PrintA

    cmp     r14d, 0
    je      @@no_validation
    mov     DWORD PTR [rsi + 4], r11d
    jmp @@success

@@no_validation:
    mov     DWORD PTR [rsi], r10d

@@success:
    cmp     r10d, 2
    jb      @@fail
    mov     eax, 1
    jmp @@done2

@@fail:
    xor     eax, eax

@@done2:
    add     rsp, 20h
    pop     r14
    pop     rdi
    pop     rsi
    pop     rbx
    ret
ParseExamples ENDP

END

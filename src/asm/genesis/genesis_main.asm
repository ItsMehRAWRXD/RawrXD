; ==============================================================================
; genesis_main.asm — File 2/6: Native Windows x64 CLI Entry Point & Dispatcher
; Architecture: Pure MASM64, Zero-CRT, Win32 UTF-16 CommandLineToArgvW
; ABI: Windows x64, strict 16-byte stack alignment before every CALL
; ==============================================================================

INCLUDE genesis_g19.inc

.DATA
ALIGN 8
g_Ctx               GENESIS_CTX <>
ALIGN 8
g_Proof             BYTE 64 DUP(0)
ALIGN 8
GHB_ModuleBase      QWORD 0

szBanner            BYTE "Genesis B19 Native Engine (x64 MASM64 Zero-CRT)", 13, 10, 0
szBannerL           EQU $ - szBanner

szUsage             BYTE "Usage: genesis.exe [--learn <txt>] [--learn-source <path>] [--save <ramf>] [--load <ramf>] [--ask <q>] [--prove <q>] [--creative <prompt> --output <html>] [--verify] [--inspect] [--certify]", 13, 10, 0
EXTERNDEF GHB_MatcherStage:DWORD
EXTERNDEF GHB_MatcherMask:DWORD
EXTERNDEF GHB_Intermediate:DWORD
EXTERNDEF GHB_Target:DWORD
EXTERNDEF GHB_Prov2:DWORD
EXTERNDEF DS001_InstallVeh:PROC
EXTERNDEF DS001_RemoveVeh:PROC
EXTERNDEF Genesis_CreativeGenerate:PROC
EXTERNDEF Genesis_QueryProof:PROC
EXTERNDEF Gv3_Parse:PROC
EXTERNDEF Gv3_Run:PROC
EXTERNDEF Gv3_RunEarly:PROC
EXTERNDEF Gv3_Usage:PROC
EXTERNDEF Gv3_QtyLearnW:PROC
EXTERNDEF Gv3_QtyLearnSourceW:PROC
EXTERNDEF Gv3_QtySaveW:PROC
EXTERNDEF Gv3_QtyLoadW:PROC
EXTERNDEF Gv3_QtyAskW:PROC
EXTERNDEF Gv3_GurreAskW:PROC
EXTERNDEF Gv3_KnowLearnW:PROC
EXTERNDEF Gv3_KnowLearnSourceW:PROC
EXTERNDEF Gv3_KnowSaveW:PROC
EXTERNDEF Gv3_KnowLoadW:PROC
EXTERNDEF Gv3_KnowAskW:PROC
EXTERNDEF Gv3_PlanLearnW:PROC
EXTERNDEF Gv3_PlanLearnSourceW:PROC
EXTERNDEF Gv3_PlanSaveW:PROC
EXTERNDEF Gv3_PlanLoadW:PROC
EXTERNDEF Gv3_PlanAskW:PROC
EXTERNDEF Gv3_LogicLearnW:PROC
EXTERNDEF Gv3_LogicLearnSourceW:PROC
EXTERNDEF Gv3_LogicSaveW:PROC
EXTERNDEF Gv3_LogicLoadW:PROC
EXTERNDEF Gv3_LogicAskW:PROC
EXTERNDEF Gv3_DigestLearnSourceW:PROC
EXTERNDEF Gv3_DigestLoadW:PROC
EXTERNDEF Gv3_ProgAskW:PROC
EXTERNDEF Gv3_SemAskW:PROC
EXTERNDEF Gv3_CtrlTryW:PROC
EXTERNDEF Gv3_CtrlPrint:PROC
EXTERNDEF Genesis_PlanStamp:PROC
EXTERNDEF Genesis_PlanHydrate:PROC
MODE_V3             EQU 00002000h
szGhbStage          BYTE "GHB_MatcherStage=",0
szGhbMask           BYTE "GHB_MatcherMask=",0
szGhbIntermediate   BYTE "MATCH_INTERMEDIATE_ID=",0
szGhbTarget         BYTE "MATCH_TARGET_ID=",0
szGhbProv2          BYTE "MATCH_PROV2=",0
szProofClass        BYTE "RESULT_CLASS=",0
szProofSource       BYTE "SOURCE_ID=",0
szProofIntermediate BYTE "INTERMEDIATE_ID=",0
szProofTarget       BYTE "TARGET_ID=",0
szProofDepth        BYTE "PROOF_DEPTH=",0
szProofMask         BYTE "EVIDENCE_MASK=",0
szProofTriple1      BYTE "TRIPLE_INDEX1=",0
szProofTriple2      BYTE "TRIPLE_INDEX2=",0
szProofProv1        BYTE "PROVENANCE1=",0
szProofProv2        BYTE "PROVENANCE2=",0
szProofGeneration   BYTE "GENERATION_LO=",0
szModuleBaseHi      BYTE "MODULE_BASE_HI=",0
szModuleBaseLo      BYTE "MODULE_BASE_LO=",0
szUsageL            EQU $ - szUsage

szErrInit           BYTE "[FAIL] Context arena initialization failed.", 13, 10, 0
szErrInitL          EQU $ - szErrInit

szErrArgs           BYTE "[FAIL] Invalid or missing CLI arguments.", 13, 10, 0
szErrArgsL          EQU $ - szErrArgs

szErrStep           BYTE "[FAIL] Pipeline step returned non-zero status.", 13, 10, 0
szErrStepL          EQU $ - szErrStep

szOkDone            BYTE "[OK] Genesis pipeline completed cleanly.", 13, 10, 0
szOkDoneL           EQU $ - szOkDone

; ------------------------------------------------------------------------------
; Instrumentation markers (flushed via synchronous WriteFile in PrintA)
; ------------------------------------------------------------------------------
szMkEntry           DB "GENESIS_ENTRY", 13, 10, 0
szMkNumericCanary   DB "PRINTU32_V2=", 0
szMkLoadSuccess     DB "LOAD_SUCCESS", 13, 10, 0
szDbgPostConcepts   DB "POST_LOAD_CONCEPTS=",0
szDbgPostEdges      DB "POST_LOAD_EDGES=",0
szDbgPostProv       DB "POST_LOAD_PROVENANCE=",0
szDbgPostTriples    DB "POST_LOAD_TRIPLES=",0
szDbgPostLexicon    DB "POST_LOAD_LEXICON_BYTES=",0
szMkArgvAlloc       DB "ARGV_ALLOCATED", 13, 10, 0
szMkArgvParsed      DB "ARGV_PARSED", 13, 10, 0
szMkCtxCreateB      DB "CONTEXT_CREATE_BEGIN", 13, 10, 0
szMkCtxCreateE      DB "CONTEXT_CREATE_END", 13, 10, 0
szMkModeDispatch    DB "MODE_DISPATCH_BEGIN", 13, 10, 0
szMkCompactBegin     DB "COMPACT_BEGIN", 13, 10, 0
szMkCompactEnd       DB "COMPACT_END", 13, 10, 0
szMkSaveBegin         DB "SAVE_BEGIN", 13, 10, 0
szMkSaveEnd           DB "SAVE_END", 13, 10, 0
szDbgSaveStatus       DB "SAVE_STATUS=", 0
szMkLoadV4Begin       DB "LOAD_V4_BEGIN", 13, 10, 0
szMkLoadV4End         DB "LOAD_V4_END", 13, 10, 0
szMkSaveV4Begin       DB "SAVE_V4_BEGIN", 13, 10, 0
szMkSaveV4End         DB "SAVE_V4_END", 13, 10, 0
szDbgV4LoadStatus     DB "V4_LOAD_STATUS=", 0
szDbgV4SaveStatus     DB "V4_SAVE_STATUS=", 0
szMkLoadBegin         DB "LOAD_BEGIN", 13, 10, 0
szMkLoadEnd           DB "LOAD_END", 13, 10, 0
szDbgLoadStatus       DB "LOAD_STATUS=", 0
szMkAskBegin          DB "ASK_BEGIN", 13, 10, 0
szMkAskEnd            DB "ASK_END", 13, 10, 0
szMkCreativeEnd      DB "CREATIVE_END", 13, 10, 0
szMkVerifyB         DB "VERIFY_BEGIN", 13, 10, 0
szMkVerifyE         DB "VERIFY_END", 13, 10, 0
szMkInspectB        DB "INSPECT_BEGIN", 13, 10, 0
szMkInspectE        DB "INSPECT_END", 13, 10, 0
szMkCertifyB        DB "CERTIFY_BEGIN", 13, 10, 0
szMkCertifyE        DB "CERTIFY_END", 13, 10, 0
szMkCtxDestroyB     DB "CONTEXT_DESTROY_BEGIN", 13, 10, 0
szMkCtxDestroyE     DB "CONTEXT_DESTROY_END", 13, 10, 0
szMkArgvReleased    DB "ARGV_RELEASED", 13, 10, 0
szMkExit            DB "PROCESS_EXIT", 13, 10, 0

; ------------------------------------------------------------------------------
; Temporary diagnostics for CLI parser debugging
; ------------------------------------------------------------------------------
szDbgArgc           DB "ARGC=", 0
szDbgParseStatus    DB "PARSE=", 0
szDbgNewline        DB 13, 10, 0
szMkParseOk         DB "PARSE_OK", 13, 10, 0
szMkParseBad        DB "PARSE_BAD", 13, 10, 0
szMkParseEnter      DB "PARSE_ENTER", 13, 10, 0
szMkParseVerify     DB "PARSE_VERIFY", 13, 10, 0

szDbgCreate         BYTE "[DBG] after Genesis_Create", 13, 10, 0
szDbgCreateLen      EQU $ - szDbgCreate

szDbgCertify        BYTE "[DBG] before Genesis_Certify", 13, 10, 0
szDbgCertifyLen     EQU $ - szDbgCertify

wOptLearn           DW '-', '-', 'l', 'e', 'a', 'r', 'n', 0
wOptLearnSrc        DW '-', '-', 'l', 'e', 'a', 'r', 'n', '-', 's', 'o', 'u', 'r', 'c', 'e', 0
wOptSave            DW '-', '-', 's', 'a', 'v', 'e', 0
wOptLoad            DW '-', '-', 'l', 'o', 'a', 'd', 0
wOptAsk             DW '-', '-', 'a', 's', 'k', 0
wOptProve           DW '-', '-', 'p', 'r', 'o', 'v', 'e', 0
wOptCreative        DW '-', '-', 'c', 'r', 'e', 'a', 't', 'i', 'v', 'e', 0
wOptOutput          DW '-', '-', 'o', 'u', 't', 'p', 'u', 't', 0
wOptSaveV4          DW '-', '-', 's', 'a', 'v', 'e', '-', 'v', '4', 0
wOptLoadV4          DW '-', '-', 'l', 'o', 'a', 'd', '-', 'v', '4', 0
wOptVerify          DW '-', '-', 'v', 'e', 'r', 'i', 'f', 'y', 0
wOptInspect         DW '-', '-', 'i', 'n', 's', 'p', 'e', 'c', 't', 0
wOptCertify         DW '-', '-', 'c', 'e', 'r', 't', 'i', 'f', 'y', 0
wOptHelp            DW '-', '-', 'h', 'e', 'l', 'p', 0

.CODE

; ------------------------------------------------------------------------------
; StrCmpW: RCX = pW1, RDX = pW2 -> EAX = 0 if equal, non-zero otherwise
; Leaf: no calls, preserves all non-volatile registers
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
; PrintA: RCX = hHandle, RDX = pStrA -> preserves RAX
; Stack: entry RSP ≡ 8 (mod 16), 2 pushes (rbx, rsi), sub rsp, 38h
;        RSP after prologue ≡ 0 (mod 16) -> safe for CALL WriteFile
; ------------------------------------------------------------------------------
PrintA PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 38h
    .ALLOCSTACK 38h
    .ENDPROLOG

    mov     QWORD PTR [rsp + 30h], rax   ; preserve incoming RAX
    mov     rbx, rcx                      ; hHandle
    mov     rsi, rdx                      ; pStrA

    cmp     rbx, INVALID_HANDLE_VALUE
    je      pa_exit
    test    rbx, rbx
    jz      pa_exit
    test    rsi, rsi
    jz      pa_exit

    ; Compute string length
    xor     r8d, r8d
pa_length:
    cmp     BYTE PTR [rsi + r8], 0
    je      pa_write
    inc     r8d
    jmp     pa_length

pa_write:
    test    r8d, r8d
    jz      pa_exit

    ; WriteFile(hHandle, pStr, len, &written, NULL)
    ; 5th arg (lpOverlapped) = 0 at [rsp + 20h]
    ; output count at [rsp + 28h] (separate from 5th arg)
    mov     DWORD PTR [rsp + 28h], 0      ; lpNumberOfBytesWritten storage
    mov     QWORD PTR [rsp + 20h], 0      ; lpOverlapped = NULL
    lea     r9, [rsp + 28h]               ; lpNumberOfBytesWritten
    mov     rcx, rbx                      ; hFile
    mov     rdx, rsi                      ; lpBuffer
    call    WriteFile

pa_exit:
    mov     rax, QWORD PTR [rsp + 30h]   ; restore RAX
    add     rsp, 38h
    pop     rsi
    pop     rbx
    ret
PrintA ENDP

; ------------------------------------------------------------------------------
; ParseCliArgs: RCX = pCtx, RDX = argc, R8 = argvW -> EAX = GEN_OK / GEN_ERR_ARGS
; Stack: entry RSP ≡ 8 (mod 16), 4 pushes (rbx, rsi, rdi, r12), sub rsp, 28h
;        RSP after prologue ≡ 0 (mod 16) -> safe for CALL StrCmpW
; ------------------------------------------------------------------------------
ParseCliArgs PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    push    r12
    .PUSHREG r12
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx                      ; pCtx
    mov     esi, edx                      ; argc
    mov     rdi, r8                       ; argvW
    mov     r12d, 1                       ; index = 1 (skip program name)

    cmp     esi, 2
    jl      @@bad_args

@@arg_loop:
    cmp     r12d, esi
    jge     @@validate

    ; Check --learn
    mov     rcx, QWORD PTR [rdi + r12 * 8]
    lea     rdx, wOptLearn
    call    StrCmpW
    test    eax, eax
    jnz     @@chk_learn_src
    inc     r12d
    cmp     r12d, esi
    jge     @@bad_args
    mov     rax, QWORD PTR [rdi + r12 * 8]
    mov     [rbx].GENESIS_CTX.pLearnPathW, rax
    or      [rbx].GENESIS_CTX.mode_flags, MODE_LEARN
    inc     r12d
    jmp     @@arg_loop

@@chk_learn_src:
    ; Check --learn-source
    mov     rcx, QWORD PTR [rdi + r12 * 8]
    lea     rdx, wOptLearnSrc
    call    StrCmpW
    test    eax, eax
    jnz     @@chk_save
    inc     r12d
    cmp     r12d, esi
    jge     @@bad_args
    mov     rax, QWORD PTR [rdi + r12 * 8]
    mov     [rbx].GENESIS_CTX.pLearnSourcePathW, rax
    or      [rbx].GENESIS_CTX.mode_flags, MODE_LEARN_SOURCE
    inc     r12d
    jmp     @@arg_loop

@@chk_save:
    ; Check --save
    mov     rcx, QWORD PTR [rdi + r12 * 8]
    lea     rdx, wOptSave
    call    StrCmpW
    test    eax, eax
    jnz     @@chk_load
    inc     r12d
    cmp     r12d, esi
    jge     @@bad_args
    mov     rax, QWORD PTR [rdi + r12 * 8]
    mov     [rbx].GENESIS_CTX.pSavePathW, rax
    or      [rbx].GENESIS_CTX.mode_flags, MODE_SAVE
    inc     r12d
    jmp     @@arg_loop

@@chk_load:
    ; Check --load
    mov     rcx, QWORD PTR [rdi + r12 * 8]
    lea     rdx, wOptLoad
    call    StrCmpW
    test    eax, eax
    jnz     @@chk_ask
    inc     r12d
    cmp     r12d, esi
    jge     @@bad_args
    mov     rax, QWORD PTR [rdi + r12 * 8]
    mov     [rbx].GENESIS_CTX.pLoadPathW, rax
    or      [rbx].GENESIS_CTX.mode_flags, MODE_LOAD
    inc     r12d
    jmp     @@arg_loop

@@chk_ask:
    ; Check --ask
    mov     rcx, QWORD PTR [rdi + r12 * 8]
    lea     rdx, wOptAsk
    call    StrCmpW
    test    eax, eax
    jnz     @@chk_prove
    inc     r12d
    cmp     r12d, esi
    jge     @@bad_args
    mov     rax, QWORD PTR [rdi + r12 * 8]
    mov     [rbx].GENESIS_CTX.pAskQueryW, rax
    or      [rbx].GENESIS_CTX.mode_flags, MODE_ASK
    inc     r12d
    jmp     @@arg_loop

@@chk_prove:
    mov     rcx, QWORD PTR [rdi + r12 * 8]
    lea     rdx, wOptProve
    call    StrCmpW
    test    eax, eax
    jnz     @@chk_creative
    inc     r12d
    cmp     r12d, esi
    jge     @@bad_args
    mov     rax, QWORD PTR [rdi + r12 * 8]
    mov     [rbx].GENESIS_CTX.pAskQueryW, rax
    or      [rbx].GENESIS_CTX.mode_flags, MODE_PROVE
    inc     r12d
    jmp     @@arg_loop

@@chk_creative:
    mov     rcx, QWORD PTR [rdi + r12 * 8]
    lea     rdx, wOptCreative
    call    StrCmpW
    test    eax, eax
    jnz     @@chk_save_v4
    inc     r12d
    cmp     r12d, esi
    jge     @@bad_args
    mov     rax, QWORD PTR [rdi + r12 * 8]
    mov     [rbx].GENESIS_CTX.pAskQueryW, rax
    or      [rbx].GENESIS_CTX.mode_flags, MODE_CREATIVE
    inc     r12d
    jmp     @@arg_loop

@@chk_save_v4:
    mov     rcx, QWORD PTR [rdi + r12 * 8]
    lea     rdx, wOptSaveV4
    call    StrCmpW
    test    eax, eax
    jnz     @@chk_load_v4
    inc     r12d
    cmp     r12d, esi
    jge     @@bad_args
    mov     rax, QWORD PTR [rdi + r12 * 8]
    mov     [rbx].GENESIS_CTX.pSavePathW, rax
    or      [rbx].GENESIS_CTX.mode_flags, MODE_SAVE_V4
    inc     r12d
    jmp     @@arg_loop

@@chk_load_v4:
    mov     rcx, QWORD PTR [rdi + r12 * 8]
    lea     rdx, wOptLoadV4
    call    StrCmpW
    test    eax, eax
    jnz     @@chk_output
    inc     r12d
    cmp     r12d, esi
    jge     @@bad_args
    mov     rax, QWORD PTR [rdi + r12 * 8]
    mov     [rbx].GENESIS_CTX.pLoadPathW, rax
    or      [rbx].GENESIS_CTX.mode_flags, MODE_LOAD_V4
    inc     r12d
    jmp     @@arg_loop

@@chk_output:
    mov     rcx, QWORD PTR [rdi + r12 * 8]
    lea     rdx, wOptOutput
    call    StrCmpW
    test    eax, eax
    jnz     @@chk_verify
    inc     r12d
    cmp     r12d, esi
    jge     @@bad_args
    mov     rax, QWORD PTR [rdi + r12 * 8]
    mov     [rbx].GENESIS_CTX.pSavePathW, rax
    inc     r12d
    jmp     @@arg_loop

@@chk_verify:
    ; Check --verify
    mov     rcx, QWORD PTR [rdi + r12 * 8]
    lea     rdx, wOptVerify
    call    StrCmpW
    test    eax, eax
    jnz     @@chk_inspect
    or      [rbx].GENESIS_CTX.mode_flags, MODE_VERIFY
    inc     r12d
    jmp     @@arg_loop

@@chk_inspect:
    ; Check --inspect
    mov     rcx, QWORD PTR [rdi + r12 * 8]
    lea     rdx, wOptInspect
    call    StrCmpW
    test    eax, eax
    jnz     @@chk_certify
    or      [rbx].GENESIS_CTX.mode_flags, MODE_INSPECT
    inc     r12d
    jmp     @@arg_loop

@@chk_certify:
    ; Check --certify
    mov     rcx, QWORD PTR [rdi + r12 * 8]
    lea     rdx, wOptCertify
    call    StrCmpW
    test    eax, eax
    jnz     @@chk_help
    or      [rbx].GENESIS_CTX.mode_flags, MODE_CERTIFY
    inc     r12d
    jmp     @@arg_loop

@@chk_help:
    ; Check --help
    mov     rcx, QWORD PTR [rdi + r12 * 8]
    lea     rdx, wOptHelp
    call    StrCmpW
    test    eax, eax
    jnz     @@chk_ctrl
    or      [rbx].GENESIS_CTX.mode_flags, MODE_HELP
    inc     r12d
    jmp     @@arg_loop

@@chk_ctrl:
    mov     rcx, QWORD PTR [rdi + r12 * 8]
    xor     edx, edx
    xor     r8d, r8d
    lea     eax, [r12 + 1]
    cmp     eax, esi
    jge     @@ctrl_try
    mov     rdx, QWORD PTR [rdi + rax * 8]
    mov     r8d, 1
@@ctrl_try:
    call    Gv3_CtrlTryW
    test    eax, eax
    jz      @@chk_v3
    js      @@bad_args
    add     r12d, eax
    jmp     @@arg_loop

@@chk_v3:
    mov     ecx, esi
    mov     rdx, rdi
    mov     r8d, r12d
    call    Gv3_Parse
    test    eax, eax
    jz      @@bad_args
    or      [rbx].GENESIS_CTX.mode_flags, MODE_V3
    add     r12d, eax
    jmp     @@arg_loop

@@validate:
    mov     eax, [rbx].GENESIS_CTX.mode_flags
    test    eax, eax
    jz      @@bad_args

    ; PARSE_OK marker (mode_flags non-zero, returning GEN_OK)
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkParseOk
    call    PrintA

    xor     eax, eax                      ; GEN_OK
    jmp     @@ret

@@bad_args:
    ; PARSE_BAD marker (returning GEN_ERR_ARGS)
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkParseBad
    call    PrintA

    mov     eax, GEN_ERR_ARGS
@@ret:
    add     rsp, 28h
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
ParseCliArgs ENDP

; ------------------------------------------------------------------------------
; mainCRTStartup: Zero-CRT Entry Point
; OS entry: RSP ≡ 8 (mod 16)
; Stack: 5 pushes (rbx, rsi, rdi, r12, r13), sub rsp, 20h
;        RSP after prologue ≡ 0 (mod 16) -> safe for CALL
;
; Argument lifetime fix (GR03/GR04):
;   The CommandLineToArgvW allocation is RETAINED until all selected operations
;   complete (ParseCliArgs stores the argv pointers directly into the context).
;   It is released exactly once, through the common @@common_cleanup path used
;   by both success and failure exits.
;
; Register usage:
;   RBX = pCtx (nonvolatile)
;   RSI = argvW (nonvolatile)
;   RDI = scratch / exit code temp
;   R12 = exit code (nonvolatile)
;   R13 = hStdOut (nonvolatile, preserved across Genesis_Destroy)
; ------------------------------------------------------------------------------
PUBLIC mainCRTStartup
mainCRTStartup PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    push    r12
    .PUSHREG r12
    push    r13
    .PUSHREG r13
    sub     rsp, 30h
    .ALLOCSTACK 30h
    .ENDPROLOG

    lea     rbx, g_Ctx                    ; RBX = pCtx (context in .DATA)

    ; Get stdout handle -> preserve in R13 (nonvolatile, survives Genesis_Destroy)
    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    mov     [rbx].GENESIS_CTX.hStdOut, rax
    mov     r13, rax                      ; R13 = hStdOut

    ; GENESIS_ENTRY
    mov     rcx, r13
    lea     rdx, szMkEntry
    call    PrintA

    ; Get stderr handle
    mov     ecx, STD_ERROR_HANDLE
    call    GetStdHandle
    mov     [rbx].GENESIS_CTX.hStdErr, rax

    xor     ecx, ecx
    call    GetModuleHandleW
    mov     QWORD PTR [GHB_ModuleBase], rax
    mov     rcx, r13
    lea     rdx, szModuleBaseHi
    call    PrintA
    mov     ecx, DWORD PTR [GHB_ModuleBase + 4]
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szModuleBaseLo
    call    PrintA
    mov     ecx, DWORD PTR [GHB_ModuleBase]
    call    PrintU32

    ; Print banner
    mov     rcx, r13
    lea     rdx, szBanner
    call    PrintA

    ; GetCommandLineW -> CommandLineToArgvW
    ; Retain argvW until cleanup (do NOT LocalFree here).
    xor     rsi, rsi                      ; argvW = NULL (LocalFree(NULL) is safe)
    call    GetCommandLineW
    mov     rcx, rax                      ; lpCmdLine
    lea     rdx, [rsp + 32]               ; &argc at [rsp+32]
    call    Genesis_SplitCommandLine
    test    rax, rax
    jz      @@fail_args                   ; rsi == 0 -> LocalFree safe in cleanup
    mov     rsi, rax                      ; argvW (retained, owned by this proc)
    mov     edi, DWORD PTR [rsp + 32]     ; argc

    ; ARGV_ALLOCATED
    mov     rcx, r13
    lea     rdx, szMkArgvAlloc
    call    PrintA

    ; Parse CLI arguments (stores argv pointers into ctx; argvW still valid)
    mov     rcx, rbx                      ; pCtx
    mov     edx, edi                      ; argc
    mov     r8, rsi                       ; argvW
    call    ParseCliArgs                  ; EAX = GEN_OK / GEN_ERR_ARGS

    ; Check parse status immediately (RAX is volatile across CALL)
    test    eax, eax
    jnz     @@fail_args

    ; ARGV_PARSED
    mov     rcx, r13
    lea     rdx, szMkArgvParsed
    call    PrintA

    ; PARSE_OK marker
    mov     rcx, r13
    lea     rdx, szMkParseOk
    call    PrintA

    ; Genesis_Create: allocate all arenas
    mov     rcx, r13
    lea     rdx, szMkCtxCreateB
    call    PrintA
    mov     rcx, rbx                      ; pCtx
    call    Genesis_Create
    mov     r12d, eax                     ; save return value
    mov     rcx, r13
    lea     rdx, szMkCtxCreateE
    call    PrintA
    test    r12d, r12d
    jnz     @@fail_init

    ; DEBUG: report after create
    mov     rcx, r13
    lea     rdx, [szDbgCreate]
    mov     r8d, szDbgCreateLen
    call    PrintA

    ; MODE_DISPATCH_BEGIN
    mov     rcx, r13
    lea     rdx, szMkModeDispatch
    call    PrintA

    ; Step 0: --help
    test    [rbx].GENESIS_CTX.mode_flags, MODE_HELP
    jz      @@step_load
    mov     rcx, r13
    lea     rdx, szUsage
    call    PrintA
    call    Gv3_Usage
    jmp     @@cleanup_ok

    ; Step 1: --load <state.ramf> (hydrate from existing RAMF)
@@step_load:
    test    [rbx].GENESIS_CTX.mode_flags, MODE_LOAD
    jz      @@step_load_v4
    mov     rcx, r13
    lea     rdx, szMkLoadBegin
    call    PrintA
    mov     rcx, rbx
    mov     rdx, [rbx].GENESIS_CTX.pLoadPathW
    call    Genesis_Load
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, [rbx].GENESIS_CTX.pLoadPathW
    call    Gv3_QtyLoadW
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, [rbx].GENESIS_CTX.pLoadPathW
    call    Gv3_KnowLoadW
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, [rbx].GENESIS_CTX.pLoadPathW
    call    Gv3_PlanLoadW
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, [rbx].GENESIS_CTX.pLoadPathW
    call    Gv3_LogicLoadW
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, [rbx].GENESIS_CTX.pLoadPathW
    call    Gv3_DigestLoadW
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, rbx
    call    Genesis_PlanHydrate
    mov     rcx, rbx
    call    Genesis_PlanStamp
    mov     rcx, r13
    lea     rdx, szMkLoadEnd
    call    PrintA
    mov     rcx, r13
    lea     rdx, szDbgLoadStatus
    call    PrintA
    mov     eax, r12d
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, r13
    lea     rdx, szMkLoadSuccess
    call    PrintA
    mov     rcx, r13
    lea     rdx, szDbgPostConcepts
    call    PrintA
    mov     ecx, [rbx].GENESIS_CTX.concept_count
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA
    mov     rcx, r13
    lea     rdx, szDbgPostEdges
    call    PrintA
    mov     ecx, [rbx].GENESIS_CTX.edge_count
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA
    mov     rcx, r13
    lea     rdx, szDbgPostProv
    call    PrintA
    mov     ecx, [rbx].GENESIS_CTX.prov_count
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA
    mov     rcx, r13
    lea     rdx, szDbgPostTriples
    call    PrintA
    mov     ecx, [rbx].GENESIS_CTX.triple_count
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA
    mov     rcx, r13
    lea     rdx, szDbgPostLexicon
    call    PrintA
    mov     ecx, [rbx].GENESIS_CTX.lexicon_used
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA

    ; Step 1b: --load-v4 <state.ramf> (hydrate from RAMF v4)
@@step_load_v4:
    test    [rbx].GENESIS_CTX.mode_flags, MODE_LOAD_V4
    jz      @@step_learn
    mov     rcx, r13
    lea     rdx, szMkLoadV4Begin
    call    PrintA
    mov     rcx, rbx
    mov     rdx, [rbx].GENESIS_CTX.pLoadPathW
    call    Genesis_RamfV4Load
    mov     r12d, eax
    mov     rcx, r13
    lea     rdx, szMkLoadV4End
    call    PrintA
    mov     rcx, r13
    lea     rdx, szDbgV4LoadStatus
    call    PrintA
    mov     ecx, r12d
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA
    test    r12d, r12d
    jnz     @@fail_step

@@step_learn:
    ; Step 2: --learn <corpus.txt> (text ingestion)
    test    [rbx].GENESIS_CTX.mode_flags, MODE_LEARN
    jz      @@step_learn_src
    mov     rcx, rbx
    mov     rdx, [rbx].GENESIS_CTX.pLearnPathW
    call    Genesis_LearnText
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, [rbx].GENESIS_CTX.pLearnPathW
    call    Gv3_QtyLearnW
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, [rbx].GENESIS_CTX.pLearnPathW
    call    Gv3_KnowLearnW
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, [rbx].GENESIS_CTX.pLearnPathW
    call    Gv3_PlanLearnW
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, [rbx].GENESIS_CTX.pLearnPathW
    call    Gv3_LogicLearnW
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step

@@step_learn_src:
    ; Step 3: --learn-source <file_or_dir> (recursive source digestion)
    test    [rbx].GENESIS_CTX.mode_flags, MODE_LEARN_SOURCE
    jz      @@step_v3_early
    mov     rcx, rbx
    mov     rdx, [rbx].GENESIS_CTX.pLearnSourcePathW
    call    Genesis_LearnSource
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, [rbx].GENESIS_CTX.pLearnSourcePathW
    call    Gv3_QtyLearnSourceW
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, [rbx].GENESIS_CTX.pLearnSourcePathW
    call    Gv3_KnowLearnSourceW
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, [rbx].GENESIS_CTX.pLearnSourcePathW
    call    Gv3_PlanLearnSourceW
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, [rbx].GENESIS_CTX.pLearnSourcePathW
    call    Gv3_LogicLearnSourceW
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, [rbx].GENESIS_CTX.pLearnSourcePathW
    mov     rdx, [rbx].GENESIS_CTX.pSavePathW
    call    Gv3_DigestLearnSourceW
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step

@@step_v3_early:
    ; Restore a graph from the versioned RAMF store before later steps read it.
    test    [rbx].GENESIS_CTX.mode_flags, MODE_V3
    jz      @@step_save_v4
    mov     rcx, rbx
    call    Gv3_RunEarly
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step

@@step_save_v4:
    ; Step 4b: --save-v4 <state.ramf> (serialize RAMF v4)
    test    [rbx].GENESIS_CTX.mode_flags, MODE_SAVE_V4
    jz      @@step_save
    mov     rcx, r13
    lea     rdx, szMkSaveV4Begin
    call    PrintA
    mov     rcx, rbx
    mov     rdx, [rbx].GENESIS_CTX.pSavePathW
    call    Genesis_RamfV4Save
    mov     r12d, eax
    mov     rcx, r13
    lea     rdx, szMkSaveV4End
    call    PrintA
    mov     rcx, r13
    lea     rdx, szDbgV4SaveStatus
    call    PrintA
    mov     ecx, r12d
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA
    test    r12d, r12d
    jnz     @@fail_step

@@step_save:
    ; Step 4: Compact CSR + --save <state.ramf>
    test    [rbx].GENESIS_CTX.mode_flags, MODE_SAVE
    jz      @@step_verify
    mov     rcx, r13
    lea     rdx, szMkCompactBegin
    call    PrintA
    mov     rcx, rbx
    call    Genesis_CompactCsr
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, rbx
    call    Genesis_PlanStamp
    mov     r12d, eax
    mov     rcx, r13
    lea     rdx, szMkCompactEnd
    call    PrintA
    mov     eax, r12d
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, r13
    lea     rdx, szMkSaveBegin
    call    PrintA
    mov     rcx, rbx
    mov     rdx, [rbx].GENESIS_CTX.pSavePathW
    call    Genesis_Save
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, [rbx].GENESIS_CTX.pSavePathW
    call    Gv3_QtySaveW
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, [rbx].GENESIS_CTX.pSavePathW
    call    Gv3_KnowSaveW
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, [rbx].GENESIS_CTX.pSavePathW
    call    Gv3_PlanSaveW
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, [rbx].GENESIS_CTX.pSavePathW
    call    Gv3_LogicSaveW
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, r13
    lea     rdx, szMkSaveEnd
    call    PrintA
    mov     rcx, r13
    lea     rdx, szDbgSaveStatus
    call    PrintA
    mov     ecx, r12d
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA
    test    r12d, r12d
    jnz     @@fail_step

@@step_verify:
    ; Every later step reads the CSR index, so build it once here.
    cmp     [rbx].GENESIS_CTX.csr_dirty, 0
    je      @@verify_ready
    mov     rcx, rbx
    call    Genesis_CompactCsr
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, rbx
    call    Genesis_PlanStamp
@@verify_ready:
    ; Step 5: --verify (validate in-memory state)
    test    [rbx].GENESIS_CTX.mode_flags, MODE_VERIFY
    jz      @@step_inspect
    mov     rcx, r13
    lea     rdx, szMkVerifyB
    call    PrintA
    mov     rcx, rbx
    call    Genesis_Verify
    mov     r12d, eax
    mov     rcx, r13
    lea     rdx, szMkVerifyE
    call    PrintA
    test    r12d, r12d
    jnz     @@fail_step

@@step_inspect:
    ; Step 6: --inspect (dump state statistics)
    test    [rbx].GENESIS_CTX.mode_flags, MODE_INSPECT
    jz      @@step_ask
    mov     rcx, r13
    lea     rdx, szMkInspectB
    call    PrintA
    mov     rcx, rbx
    call    Genesis_Inspect
    mov     r12d, eax
    mov     rcx, r13
    lea     rdx, szMkInspectE
    call    PrintA
    test    r12d, r12d
    jnz     @@fail_step

@@step_ask:
    test    [rbx].GENESIS_CTX.mode_flags, MODE_PROVE
    jz      @@step_ask_legacy
    cmp     [rbx].GENESIS_CTX.csr_dirty, 0
    je      @@do_prove
    mov     rcx, rbx
    call    Genesis_CompactCsr
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, rbx
    call    Genesis_PlanStamp
@@do_prove:
    mov     DWORD PTR [g_Proof + 0], 1
    mov     DWORD PTR [g_Proof + 4], 64
    xor     eax, eax
    mov     DWORD PTR [g_Proof + 8], eax
    mov     DWORD PTR [g_Proof + 0Ch], eax
    mov     DWORD PTR [g_Proof + 10h], eax
    mov     DWORD PTR [g_Proof + 14h], eax
    mov     DWORD PTR [g_Proof + 18h], eax
    mov     DWORD PTR [g_Proof + 1Ch], eax
    mov     DWORD PTR [g_Proof + 20h], eax
    mov     DWORD PTR [g_Proof + 24h], eax
    mov     DWORD PTR [g_Proof + 28h], eax
    mov     DWORD PTR [g_Proof + 2Ch], eax
    mov     DWORD PTR [g_Proof + 30h], eax
    mov     DWORD PTR [g_Proof + 34h], eax
    mov     QWORD PTR [g_Proof + 38h], rax
    xor     r8d, r8d
    mov     rdx, [rbx].GENESIS_CTX.pAskQueryW
@@prove_len:
    cmp     WORD PTR [rdx + r8*2], 0
    je      @@prove_call
    inc     r8d
    cmp     r8d, 4096
    mov     r12d, GEN_ERR_ARGS
    jae     @@fail_step
    jmp     @@prove_len
@@prove_call:
    mov     rcx, rbx
    mov     rdx, [rbx].GENESIS_CTX.pAskQueryW
    lea     r9, g_Proof
    call    Genesis_QueryProof
    mov     r12d, eax
    mov     rcx, r13
    lea     rdx, szProofClass
    call    PrintA
    mov     ecx, DWORD PTR [g_Proof + 8]
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA
    mov     rcx, r13
    lea     rdx, szProofSource
    call    PrintA
    mov     ecx, DWORD PTR [g_Proof + 10h]
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA
    mov     rcx, r13
    lea     rdx, szProofIntermediate
    call    PrintA
    mov     ecx, DWORD PTR [g_Proof + 14h]
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA
    mov     rcx, r13
    lea     rdx, szProofTarget
    call    PrintA
    mov     ecx, DWORD PTR [g_Proof + 18h]
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA
    mov     rcx, r13
    lea     rdx, szProofDepth
    call    PrintA
    mov     ecx, DWORD PTR [g_Proof + 1Ch]
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA
    mov     rcx, r13
    lea     rdx, szProofMask
    call    PrintA
    mov     ecx, DWORD PTR [g_Proof + 20h]
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA
    mov     rcx, r13
    lea     rdx, szProofTriple1
    call    PrintA
    mov     ecx, DWORD PTR [g_Proof + 24h]
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA
    mov     rcx, r13
    lea     rdx, szProofTriple2
    call    PrintA
    mov     ecx, DWORD PTR [g_Proof + 28h]
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA
    mov     rcx, r13
    lea     rdx, szProofProv1
    call    PrintA
    mov     ecx, DWORD PTR [g_Proof + 2Ch]
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA
    mov     rcx, r13
    lea     rdx, szProofProv2
    call    PrintA
    mov     ecx, DWORD PTR [g_Proof + 30h]
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA
    mov     rcx, r13
    lea     rdx, szProofGeneration
    call    PrintA
    mov     ecx, DWORD PTR [g_Proof + 38h]
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA
    test    r12d, r12d
    jnz     @@fail_step
    jmp     @@step_creative

@@step_ask_legacy:
    ; Step 7: --ask <query> (multi-hop reasoning + synthesis)
    test    [rbx].GENESIS_CTX.mode_flags, MODE_ASK
    jz      @@step_creative
    cmp     [rbx].GENESIS_CTX.csr_dirty, 0
    je      @@do_ask
    mov     rcx, rbx
    call    Genesis_CompactCsr
    mov     r12d, eax
    test    eax, eax
    jnz     @@fail_step
    mov     rcx, rbx
    call    Genesis_PlanStamp
@@do_ask:
    call    DS001_InstallVeh
    mov     rcx, rbx
    mov     rdx, [rbx].GENESIS_CTX.pAskQueryW
    mov     r12d, 0
    call    Gv3_CtrlPrint
    mov     rcx, r13
    lea     rdx, szMkAskBegin
    call    PrintA
    mov     rcx, [rbx].GENESIS_CTX.pAskQueryW
    call    Gv3_GurreAskW
    test    eax, eax
    jz      @@ask_qty
    cmp     eax, 1
    je      @@ask_qty_done
    mov     r12d, 1
    jmp     @@ask_qty_done
@@ask_qty:
    mov     rcx, [rbx].GENESIS_CTX.pAskQueryW
    call    Gv3_QtyAskW
    test    eax, eax
    jz      @@ask_know
    cmp     eax, 1
    je      @@ask_qty_done
    mov     r12d, 1
    jmp     @@ask_qty_done
@@ask_know:
    mov     rcx, [rbx].GENESIS_CTX.pAskQueryW
    call    Gv3_KnowAskW
    test    eax, eax
    jz      @@ask_plan
    cmp     eax, 1
    je      @@ask_qty_done
    mov     r12d, 1
    jmp     @@ask_qty_done
@@ask_plan:
    mov     rcx, [rbx].GENESIS_CTX.pAskQueryW
    call    Gv3_PlanAskW
    test    eax, eax
    jz      @@ask_logic
    cmp     eax, 1
    je      @@ask_qty_done
    mov     r12d, 1
    jmp     @@ask_qty_done
@@ask_logic:
    mov     rcx, [rbx].GENESIS_CTX.pAskQueryW
    call    Gv3_LogicAskW
    test    eax, eax
    jz      @@ask_prog
    cmp     eax, 1
    je      @@ask_qty_done
    mov     r12d, 1
    jmp     @@ask_qty_done
@@ask_prog:
    mov     rcx, [rbx].GENESIS_CTX.pAskQueryW
    call    Gv3_ProgAskW
    test    eax, eax
    jz      @@ask_sem
    cmp     eax, 1
    je      @@ask_qty_done
    mov     r12d, 1
    jmp     @@ask_qty_done
@@ask_sem:
    mov     rcx, [rbx].GENESIS_CTX.pAskQueryW
    call    Gv3_SemAskW
    test    eax, eax
    jz      @@ask_graph
    cmp     eax, 1
    je      @@ask_qty_done
    mov     r12d, 1
    jmp     @@ask_qty_done
@@ask_graph:
    mov     rcx, rbx
    mov     rdx, [rbx].GENESIS_CTX.pAskQueryW
    call    Genesis_Query
    mov     r12d, eax
@@ask_qty_done:
    mov     rcx, r13
    lea     rdx, szMkAskEnd
    call    PrintA
    call    DS001_RemoveVeh
    mov     eax, r12d
    test    eax, eax
    jnz     @@fail_step

@@step_creative:
    test    [rbx].GENESIS_CTX.mode_flags, MODE_CREATIVE
    jz      @@step_v3
    mov     rcx, rbx
    mov     rdx, [rbx].GENESIS_CTX.pAskQueryW
    mov     r8,  [rbx].GENESIS_CTX.pSavePathW
    call    Genesis_CreativeGenerate
    mov     r12d, eax
    mov     rcx, r13
    lea     rdx, szMkCreativeEnd
    call    PrintA
    test    r12d, r12d
    jnz     @@fail_step

@@step_v3:
    test    [rbx].GENESIS_CTX.mode_flags, MODE_V3
    jz      @@step_certify
    mov     rcx, rbx
    call    Gv3_Run
    mov     r12d, eax
    test    r12d, r12d
    jnz     @@fail_step

@@step_certify:
    ; Step 8: --certify (run certification gates)
    ; Step 8: --certify (run certification gates)
    test    [rbx].GENESIS_CTX.mode_flags, MODE_CERTIFY
    jz      @@cleanup_ok

    ; DEBUG: before certify
    mov     rcx, r13
    lea     rdx, [szDbgCertify]
    mov     r8d, szDbgCertifyLen
    call    PrintA

    mov     rcx, r13
    lea     rdx, szMkCertifyB
    call    PrintA
    mov     rcx, rbx
    call    Genesis_Certify
    mov     r12d, eax
    mov     rcx, r13
    lea     rdx, szMkCertifyE
    call    PrintA
    test    r12d, r12d
    jnz     @@fail_step

@@cleanup_ok:
    ; Destroy context and exit success
    mov     rcx, rbx
    call    Genesis_Destroy
    mov     rcx, r13
    lea     rdx, szOkDone
    call    PrintA
    mov     r12d, 0                       ; exit_code = GEN_OK
    jmp     @@common_cleanup

@@fail_args:
    mov     rcx, [rbx].GENESIS_CTX.hStdErr
    lea     rdx, szErrArgs
    call    PrintA
    mov     rcx, [rbx].GENESIS_CTX.hStdErr
    lea     rdx, szUsage
    call    PrintA
    call    Gv3_Usage
    mov     r12d, GEN_ERR_ARGS            ; exit_code = GEN_ERR_ARGS
    jmp     @@common_cleanup

@@fail_init:
    mov     rcx, [rbx].GENESIS_CTX.hStdErr
    lea     rdx, szErrInit
    call    PrintA
    mov     r12d, GEN_ERR_OOM             ; exit_code = GEN_ERR_OOM
    jmp     @@common_cleanup

@@fail_step:
    ; r12d already contains the preserved operation result from the caller.
    mov     r13, [rbx].GENESIS_CTX.hStdOut ; save stdout handle before Destroy zeroes it
    mov     rcx, rbx
    call    Genesis_Destroy
    mov     rcx, r13                       ; restored stdout handle
    lea     rdx, szErrStep
    call    PrintA
    mov     ecx, r12d                      ; preserved exit code
    jmp     @@common_cleanup

; ------------------------------------------------------------------------------
; @@common_cleanup: single cleanup path for success and failure.
;   Releases the retained CommandLineToArgvW allocation exactly once, then exits.
; ------------------------------------------------------------------------------
@@common_cleanup:
    ; ARGV_RELEASED
    mov     rcx, r13
    lea     rdx, szMkArgvReleased
    call    PrintA
    mov     rcx, rsi                      ; argvW (NULL-safe)
    call    LocalFree

    ; PROCESS_EXIT
    mov     rcx, r13
    lea     rdx, szMkExit
    call    PrintA
    mov     ecx, r12d                      ; exit code already in R12 (nonvolatile)
    call    ExitProcess
mainCRTStartup ENDP


; Genesis_SplitCommandLine: RCX = pCmdLineW, RDX = pArgc -> RAX = argvW or NULL.
; Kernel32-only replacement for CommandLineToArgvW. The returned block is
; released by the caller with LocalFree.
EXTERNDEF LocalAlloc:PROC
Genesis_SplitCommandLine PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    push    r12
    .PUSHREG r12
    push    r13
    .PUSHREG r13
    push    r14
    .PUSHREG r14
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG
    mov     rsi, rcx
    mov     r12, rdx
    xor     r13d, r13d
sc_len:
    cmp     WORD PTR [rsi + r13*2], 0
    je      sc_alloc
    inc     r13
    jmp     sc_len
sc_alloc:
    ; Worst case one argument per two characters.
    mov     rdi, r13
    shr     rdi, 1
    add     rdi, 2
    shl     rdi, 3
    lea     rdx, [rdi + r13*2 + 4]
    mov     ecx, 40h
    call    LocalAlloc
    test    rax, rax
    jz      sc_done
    mov     rbx, rax
    add     rdi, rbx
    xor     ecx, ecx
sc_next:
    movzx   eax, WORD PTR [rsi]
    test    eax, eax
    jz      sc_end
    cmp     eax, ' '
    je      sc_skip
    cmp     eax, 9
    jne     sc_arg
sc_skip:
    add     rsi, 2
    jmp     sc_next
sc_arg:
    mov     QWORD PTR [rbx + rcx*8], rdi
    inc     ecx
    xor     r8d, r8d
    xor     r14d, r14d
sc_char:
    movzx   eax, WORD PTR [rsi]
    test    eax, eax
    jz      sc_flush
    cmp     eax, 5Ch
    jne     sc_notbs
    inc     r14d
    add     rsi, 2
    jmp     sc_char
sc_notbs:
    cmp     eax, 22h
    je      sc_quote
    test    r14d, r14d
    jz      sc_plain
sc_bsout:
    mov     WORD PTR [rdi], 5Ch
    add     rdi, 2
    dec     r14d
    jnz     sc_bsout
sc_plain:
    test    r8d, r8d
    jnz     sc_put
    cmp     eax, ' '
    je      sc_close
    cmp     eax, 9
    je      sc_close
sc_put:
    mov     WORD PTR [rdi], ax
    add     rdi, 2
    add     rsi, 2
    jmp     sc_char
sc_quote:
    mov     eax, r14d
    shr     eax, 1
    jz      sc_qbsdone
sc_qbs:
    mov     WORD PTR [rdi], 5Ch
    add     rdi, 2
    dec     eax
    jnz     sc_qbs
sc_qbsdone:
    test    r14d, 1
    jz      sc_qtog
    mov     WORD PTR [rdi], 22h
    add     rdi, 2
    xor     r14d, r14d
    add     rsi, 2
    jmp     sc_char
sc_qtog:
    xor     r8d, 1
    xor     r14d, r14d
    add     rsi, 2
    jmp     sc_char
sc_flush:
    test    r14d, r14d
    jz      sc_close
sc_flbs:
    mov     WORD PTR [rdi], 5Ch
    add     rdi, 2
    dec     r14d
    jnz     sc_flbs
sc_close:
    mov     WORD PTR [rdi], 0
    add     rdi, 2
    jmp     sc_next
sc_end:
    mov     DWORD PTR [r12], ecx
    mov     rax, rbx
sc_done:
    add     rsp, 20h
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_SplitCommandLine ENDP

END

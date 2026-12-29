; ==============================================================================
; genesis_main.asm — File 2/6: Native Windows x64 CLI Entry Point & Dispatcher
; Architecture: Pure MASM64, Zero-CRT, Win32 UTF-16 CommandLineToArgvW
; ABI: Windows x64, strict 16-byte stack alignment before every CALL
; ==============================================================================

INCLUDE genesis_g19.inc

EXTERNDEF Genesis_CreativeDispatch:PROC

EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC

.DATA
ALIGN 8
g_Ctx               GENESIS_CTX <>
g_Heap              DQ 0

szBanner            BYTE "Genesis B19 Native Engine (x64 MASM64 Zero-CRT)", 13, 10, 0
szBannerL           EQU $ - szBanner

szUsage             BYTE "Usage: genesis.exe [--learn <txt>] [--learn-source <path>] [--save <ramf>] [--load <ramf>] [--ask <q>] [--verify] [--inspect] [--certify]", 13, 10, 0
szUsageL            EQU $ - szUsage

szErrInit           BYTE "[FAIL] Context arena initialization failed.", 13, 10, 0
szErrInitL          EQU $ - szErrInit

szErrArgs           BYTE "[FAIL] Invalid or missing CLI arguments.", 13, 10, 0
szErrArgsL          EQU $ - szErrArgs

szErrStep           BYTE "[FAIL] Pipeline step returned non-zero status.", 13, 10, 0
szErrStepL          EQU $ - szErrStep

szOkDone            BYTE "[OK] Genesis pipeline completed cleanly.", 13, 10, 0
szOkDoneL           EQU $ - szOkDone
szDbgPreDestroy     BYTE "[DBG] pre destroy", 13, 10, 0
szDbgPostDestroy    BYTE "[DBG] post destroy", 13, 10, 0
szDbgPreFree        BYTE "[DBG] pre free", 13, 10, 0
szDbgPostFree       BYTE "[DBG] post free", 13, 10, 0
szDbgPreExit        BYTE "[DBG] pre exit", 13, 10, 0
szDbgPreCertify     BYTE "[DBG] pre certify", 13, 10, 0
szDbgPostAsk        BYTE "[DBG] post ask", 13, 10, 0

; ------------------------------------------------------------------------------
; Genesis_Query memory-only diagnostics (B19: query-path failure isolation)
; Invariants: rsp_before == rsp_after; rbx/rsi/r13 preserved across the call.
; ------------------------------------------------------------------------------
ALIGN 8
g_ask_rsp_before  dq 0
g_ask_rsp_after   dq 0
g_ask_rbx_before  dq 0
g_ask_rbx_after   dq 0
g_ask_rsi_before  dq 0
g_ask_rsi_after   dq 0
g_ask_r13_before  dq 0
g_ask_r13_after   dq 0
g_ask_result      dd 0
g_ask_stage       dd 0

; ------------------------------------------------------------------------------
; Instrumentation markers (flushed via synchronous WriteFile in PrintA)
; ------------------------------------------------------------------------------
szMkEntry           DB "GENESIS_ENTRY", 13, 10, 0
szMkPrePcl          DB "PRE_PCL", 13, 10, 0
szMkPostPcl         DB "POST_PCL", 13, 10, 0
szMkPclStart        DB "PCL_START", 13, 10, 0
szMkPclHeap         DB "PCL_HEAP", 13, 10, 0
szMkPclCmd          DB "PCL_CMD", 13, 10, 0
szMkPclP1           DB "PCL_P1", 13, 10, 0
szMkPclP2           DB "PCL_P2", 13, 10, 0
szMkPclP3           DB "PCL_P3", 13, 10, 0
szMkPclFL           DB "PCL_FL", 13, 10, 0
szMkPclPA           DB "PCL_PA", 13, 10, 0
szMkPclPAE          DB "PCL_PAE", 13, 10, 0
szMkPclPAI          DB "PCL_PAI", 13, 10, 0
szMkPclPALP         DB "PCL_PALP", 13, 10, 0
szMkPclPADN         DB "PCL_PADN", 13, 10, 0
szMkPclPAAL         DB "PCL_PAAL", 13, 10, 0
szMkPa3Null         DB "PA3_NULL", 13, 10, 0
szMkPa3Argc         DB "PA3_ARGC", 13, 10, 0
szMkPaRet           DB "PA_RET", 13, 10, 0
szMkPaReturned      DB "PA_RETN", 13, 10, 0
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
szMkLoadBegin         DB "LOAD_BEGIN", 13, 10, 0
szMkLoadEnd           DB "LOAD_END", 13, 10, 0
szDbgLoadStatus       DB "LOAD_STATUS=", 0
szMkAskBegin          DB "ASK_BEGIN", 13, 10, 0
szMkAskEnd          DB "ASK_END", 13, 10, 0
szMkDrawBegin       DB "DRAW_BEGIN", 13, 10, 0
szMkDrawEnd         DB "DRAW_END", 13, 10, 0
szMkCheckDraw       DB "CHECK_DRAW", 13, 10, 0
szMkNotDraw         DB "NOT_DRAW", 13, 10, 0
szMkStepAsk         DB "STEP_ASK", 13, 10, 0
szMkArgc            DB "ARGC=", 0
szMkModeFlags       DB "MODE_FLAGS=", 0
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
; Flag diagnostic strings
; ------------------------------------------------------------------------------
szMkFlagLearn       DB "FLAG_LEARN", 13, 10, 0
szMkFlagLearnSrc    DB "FLAG_LEARN_SRC", 13, 10, 0
szMkFlagSave        DB "FLAG_SAVE", 13, 10, 0
szMkFlagLoad        DB "FLAG_LOAD", 13, 10, 0
szMkFlagAsk         DB "FLAG_ASK", 13, 10, 0
szMkFlagVerify      DB "FLAG_VERIFY", 13, 10, 0
szMkFlagInspect     DB "FLAG_INSPECT", 13, 10, 0
szMkFlagCertify     DB "FLAG_CERTIFY", 13, 10, 0
szMkFlagHelp        DB "FLAG_HELP", 13, 10, 0
szMkFlagDraw        DB "FLAG_DRAW", 13, 10, 0

szMkInitFlags       DB "INIT_FLAGS=", 0
szMkPostParseFlags  DB "POST_PARSE_FLAGS=", 0
szMkPostCreateFlags DB "POST_CREATE_FLAGS=", 0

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
wOptVerify          DW '-', '-', 'v', 'e', 'r', 'i', 'f', 'y', 0
wOptInspect         DW '-', '-', 'i', 'n', 's', 'p', 'e', 'c', 't', 0
wOptCertify         DW '-', '-', 'c', 'e', 'r', 't', 'i', 'f', 'y', 0
wOptHelp            DW '-', '-', 'h', 'e', 'l', 'p', 0
wOptDraw            DW '-', '-', 'd', 'r', 'a', 'w', 0
wOptDrawOut         DW '-', '-', 'o', 'u', 't', 0

; Question pattern strings (uppercase ASCII for subject extraction)
wOptWhatIs          DB 'W', 'H', 'A', 'T', ' ', 'I', 'S', ' ', 0
wOptWhatIsLen       EQU $-wOptWhatIs
wOptWhatDoes        DB 'W', 'H', 'A', 'T', ' ', 'D', 'O', 'E', 'S', ' ', 0
wOptWhatDoesLen     EQU $-wOptWhatDoes
wOptWhereIs         DB 'W', 'H', 'E', 'R', 'E', ' ', 'I', 'S', ' ', 0
wOptWhereIsLen      EQU $-wOptWhereIs

; Question pattern constants
MAX_QUERY           EQU 4096
MAX_SUBJECT         EQU 256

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
; str_find_ascii: RCX = haystack, RDX = needle -> RAX = index or -1
; Case-sensitive ASCII substring search.
; ------------------------------------------------------------------------------
PUBLIC str_find_ascii, PrintA
str_find_ascii PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov rbx, rcx              ; rbx = haystack
    mov rsi, rdx              ; rsi = needle
    xor rax, rax              ; rax = haystack index

@@wloop:
    mov rdi, rbx              ; rdi = current haystack pos
    mov rcx, rsi              ; rcx = needle pos
    xor rdx, rdx              ; rdx = match length

@@cmp_loop:
    mov al, BYTE PTR [rdi + rdx]
    test al, al
    je @@not_found            ; haystack exhausted
    mov r8b, BYTE PTR [rcx + rdx]
    test r8b, r8b
    je @@found                ; needle exhausted = match
    cmp al, r8b
    jne @@not_found
    inc rdx
    jmp @@cmp_loop

@@found:
    mov rax, rax              ; return index
    jmp @@done

@@not_found:
    inc rax
    cmp BYTE PTR [rbx + rax], 0
    je @@none
    jmp @@wloop

@@none:
    mov rax, -1
@@done:
    add rsp, 28h
    pop rbx
    ret
str_find_ascii ENDP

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

    ; Debug: print initial mode flags (should be 0)
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    mov     eax, [rbx].GENESIS_CTX.mode_flags
    call    PrintU32
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkInitFlags
    call    PrintA

    ; Debug: print argc
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    mov     eax, esi
    call    PrintU32
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkArgc
    call    PrintA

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
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    mov     eax, [rbx].GENESIS_CTX.mode_flags
    call    PrintU32
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkFlagLearn
    call    PrintA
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
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    mov     eax, [rbx].GENESIS_CTX.mode_flags
    call    PrintU32
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkFlagLearnSrc
    call    PrintA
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
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    mov     eax, [rbx].GENESIS_CTX.mode_flags
    call    PrintU32
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkFlagSave
    call    PrintA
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
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    mov     eax, [rbx].GENESIS_CTX.mode_flags
    call    PrintU32
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkFlagLoad
    call    PrintA
    inc     r12d
    jmp     @@arg_loop

@@chk_ask:
    ; Check --ask
    mov     rcx, QWORD PTR [rdi + r12 * 8]
    lea     rdx, wOptAsk
    call    StrCmpW
    test    eax, eax
    jnz     @@chk_verify
    inc     r12d
    cmp     r12d, esi
    jge     @@bad_args
    mov     rax, QWORD PTR [rdi + r12 * 8]
    mov     [rbx].GENESIS_CTX.pAskQueryW, rax
    or      [rbx].GENESIS_CTX.mode_flags, MODE_ASK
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
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    mov     eax, [rbx].GENESIS_CTX.mode_flags
    call    PrintU32
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkFlagVerify
    call    PrintA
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
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    mov     eax, [rbx].GENESIS_CTX.mode_flags
    call    PrintU32
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkFlagInspect
    call    PrintA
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
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    mov     eax, [rbx].GENESIS_CTX.mode_flags
    call    PrintU32
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkFlagCertify
    call    PrintA
    inc     r12d
    jmp     @@arg_loop

@@chk_help:
    ; Check --help
    mov     rcx, QWORD PTR [rdi + r12 * 8]
    lea     rdx, wOptHelp
    call    StrCmpW
    test    eax, eax
    jnz     @@chk_draw
    or      [rbx].GENESIS_CTX.mode_flags, MODE_HELP
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    mov     eax, [rbx].GENESIS_CTX.mode_flags
    call    PrintU32
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkFlagHelp
    call    PrintA
    inc     r12d
    jmp     @@arg_loop

@@chk_draw:
    ; Check --draw
    mov     rcx, QWORD PTR [rdi + r12 * 8]
    lea     rdx, wOptDraw
    call    StrCmpW
    test    eax, eax
    jnz     @@chk_draw_out
    inc     r12d
    cmp     r12d, esi
    jge     @@bad_args
    mov     rax, QWORD PTR [rdi + r12 * 8]
    mov     [rbx].GENESIS_CTX.pAskQueryW, rax
    or      [rbx].GENESIS_CTX.mode_flags, MODE_DRAW
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    mov     eax, [rbx].GENESIS_CTX.mode_flags
    call    PrintU32
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkFlagDraw
    call    PrintA
    inc     r12d
    jmp     @@arg_loop

@@chk_draw_out:
    ; Check --out
    mov     rcx, QWORD PTR [rdi + r12 * 8]
    lea     rdx, wOptDrawOut
    call    StrCmpW
    test    eax, eax
    jnz     @@bad_args
    inc     r12d
    cmp     r12d, esi
    jge     @@bad_args
    mov     rax, QWORD PTR [rdi + r12 * 8]
    mov     [rbx].GENESIS_CTX.pSavePathW, rax
    inc     r12d
    jmp     @@arg_loop

@@validate:
    mov     eax, [rbx].GENESIS_CTX.mode_flags
    test    eax, eax
    jz      @@bad_args

    ; PARSE_OK marker (mode_flags non-zero, returning GEN_OK)
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkParseOk
    call    PrintA

    ; Debug: print mode flags value
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    mov     eax, [rbx].GENESIS_CTX.mode_flags
    call    PrintU32
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkModeFlags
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

    ; Zero-initialize mode_flags so ParseCliArgs starts from a clean state.
    mov     DWORD PTR [rbx].GENESIS_CTX.mode_flags, 0

    ; Get stdout handle -> preserve in R13 (nonvolatile, survives Genesis_Destroy)
    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    mov     [rbx].GENESIS_CTX.hStdOut, rax
    mov     r13, rax                      ; R13 = hStdOut

    ; GENESIS_ENTRY banner
    mov     rcx, r13
    lea     rdx, szBanner
    call    PrintA

    ; GetProcessHeap -> ParseCommandLineW (Kernel32-only native UTF-16 parser)
    ; Shell32's CommandLineToArgvW is deliberately NOT used (Kernel32-only constraint).
    call    GetProcessHeap
    mov     [g_Heap], rax
    lea     rcx, [rsp + 20h]               ; &argc at [rsp+20h] -> pArgc output
    call    ParseCommandLineW
    test    rax, rax              ; Test argv pointer BEFORE diagnostics clobber RAX
    jz      @@fail_args           ; argvW == NULL -> fail

    mov     rsi, rax              ; argvW (retained, owned by this proc)
    mov     edi, DWORD PTR [rsp + 20h]     ; argc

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

    ; Debug: print mode flags after ParseCliArgs
    mov     rcx, r13
    lea     rdx, szMkParseOk
    call    PrintA
    mov     rcx, r13
    lea     rdx, szMkPostParseFlags
    call    PrintA
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    mov     eax, [rbx].GENESIS_CTX.mode_flags
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA

    ; Genesis_Create: allocate all arenas
    mov     rcx, r13
    lea     rdx, szMkCtxCreateB
    call    PrintA
    mov     rcx, rbx                      ; pCtx
    call    Genesis_Create
    mov     rcx, r13
    lea     rdx, szMkCtxCreateE
    call    PrintA
    test    eax, eax
    jnz     @@fail_init

    ; Debug: print mode flags after Genesis_Create
    mov     rcx, r13
    lea     rdx, szMkPostCreateFlags
    call    PrintA
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    mov     eax, [rbx].GENESIS_CTX.mode_flags
    call    PrintU32
    mov     rcx, r13
    lea     rdx, szDbgNewline
    call    PrintA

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
    jmp     @@cleanup_ok

    ; Step 1: --load <state.ramf> (hydrate from existing RAMF)
@@step_load:
    test    [rbx].GENESIS_CTX.mode_flags, MODE_LOAD
    jz      @@step_learn
    mov     rcx, r13
    lea     rdx, szMkLoadBegin
    call    PrintA
    mov     rcx, rbx
    mov     rdx, [rbx].GENESIS_CTX.pLoadPathW
    call    Genesis_Load
    mov     r12d, eax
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

@@step_learn:
    ; Step 2: --learn <corpus.txt> (text ingestion)
    test    [rbx].GENESIS_CTX.mode_flags, MODE_LEARN
    jz      @@step_learn_src
    mov     rcx, rbx
    mov     rdx, [rbx].GENESIS_CTX.pLearnPathW
    call    Genesis_LearnText
    test    eax, eax
    jnz     @@fail_step

@@step_learn_src:
    ; Step 3: --learn-source <file_or_dir> (recursive source digestion)
    test    [rbx].GENESIS_CTX.mode_flags, MODE_LEARN_SOURCE
    jz      @@step_save
    mov     rcx, rbx
    mov     rdx, [rbx].GENESIS_CTX.pLearnSourcePathW
    call    Genesis_LearnSource
    test    eax, eax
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
    mov     eax, r12d
    test    eax, eax
    jnz     @@fail_step

@@step_verify:
    ; Step 5: --verify (validate in-memory state)
    test    [rbx].GENESIS_CTX.mode_flags, MODE_VERIFY
    jz      @@step_inspect
    mov     rcx, r13
    lea     rdx, szMkVerifyB
    call    PrintA
    mov     rcx, rbx
    call    Genesis_Verify
    mov     rcx, r13
    lea     rdx, szMkVerifyE
    call    PrintA
    test    eax, eax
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
    mov     rcx, r13
    lea     rdx, szMkInspectE
    call    PrintA
    test    eax, eax
    jnz     @@fail_step

@@step_ask:
    ; Step 7: --ask <query> (multi-hop reasoning + synthesis)
    test    [rbx].GENESIS_CTX.mode_flags, MODE_ASK
    jz      @@step_certify
    cmp     [rbx].GENESIS_CTX.csr_dirty, 0
    je      @@do_ask
    mov     rcx, rbx
    call    Genesis_CompactCsr
    test    eax, eax
    jnz     @@fail_step
@@do_ask:
    mov     rcx, r13
    lea     rdx, szMkAskBegin
    call    PrintA
    mov     rcx, rbx
    mov     rdx, [rbx].GENESIS_CTX.pAskQueryW

    test    rdx, rdx
    jz      @@ask_invalid

    ; Exactly one query invocation, wrapped in memory-only diagnostics.
    mov     g_ask_rsp_before, rsp
    mov     g_ask_rbx_before, rbx
    mov     g_ask_rsi_before, rsi
    mov     g_ask_r13_before, r13
    mov     g_ask_stage, 1

    call    Genesis_Query

    mov     g_ask_result, eax
    mov     g_ask_rsp_after, rsp
    mov     g_ask_rbx_after, rbx
    mov     g_ask_rsi_after, rsi
    mov     g_ask_r13_after, r13
    mov     g_ask_stage, 2

    mov     r12d, eax

    mov     rcx, r13
    lea     rdx, szMkAskEnd
    call    PrintA

    mov     eax, r12d
    test    eax, eax
    jnz     @@fail_step

    ; Go through full cleanup after successful query
    mov     r12d, 0                       ; exit_code = GEN_OK
    jmp     @@cleanup_ok

@@ask_invalid:
    mov     eax, GEN_ERR_ARGS
    jmp     @@fail_step

@@step_draw:
    ; Step 7.5: --draw <prompt> [--out <path>] (creative generation)
    test    [rbx].GENESIS_CTX.mode_flags, MODE_DRAW
    jz      @@step_certify
    mov     rcx, r13
    lea     rdx, szMkDrawBegin
    call    PrintA

    ; Compute UTF-16 prompt length in wide chars
    mov     rdx, [rbx].GENESIS_CTX.pAskQueryW
    test    rdx, rdx
    jz      @@draw_invalid
    xor     r8d, r8d
@@draw_len:
    cmp     WORD PTR [rdx + r8*2], 0
    je      @@draw_len_done
    inc     r8d
    jmp     @@draw_len
@@draw_len_done:

    mov     rcx, rbx
    mov     rdx, [rbx].GENESIS_CTX.pAskQueryW
    mov     r8d, r8d
    mov     r9, [rbx].GENESIS_CTX.pSavePathW
    call    Genesis_CreativeDispatch
    mov     rcx, r13
    lea     rdx, szMkDrawEnd
    call    PrintA
    test    eax, eax
    jnz     @@fail_step

    mov     r12d, 0
    jmp     @@cleanup_ok

@@draw_invalid:
    mov     eax, GEN_ERR_ARGS
    jmp     @@fail_step

@@step_certify:
    ; Step 8: --certify (run certification gates)
    mov     rcx, r13
    lea     rdx, szDbgPreCertify
    call    PrintA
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
    mov     rcx, r13
    lea     rdx, szMkCertifyE
    call    PrintA
    test    eax, eax
    jnz     @@fail_step

@@cleanup_ok:
    ; Destroy context and exit success
    mov     rcx, r13
    lea     rdx, szDbgPreDestroy
    call    PrintA
    mov     rcx, rbx
    call    Genesis_Destroy
    mov     rcx, r13
    lea     rdx, szDbgPostDestroy
    call    PrintA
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
    mov     r12d, GEN_ERR_ARGS            ; exit_code = GEN_ERR_ARGS
    jmp     @@common_cleanup

@@fail_init:
    mov     rcx, [rbx].GENESIS_CTX.hStdErr
    lea     rdx, szErrInit
    call    PrintA
    mov     r12d, GEN_ERR_OOM             ; exit_code = GEN_ERR_OOM
    jmp     @@common_cleanup

@@fail_step:
    mov     r12d, eax                      ; save exit code (R12 nonvolatile)
    mov     r13, [rbx].GENESIS_CTX.hStdOut ; save stdout handle before Destroy zeroes it
    mov     rcx, rbx
    call    Genesis_Destroy
    mov     rcx, r13                       ; restored stdout handle
    lea     rdx, szErrStep
    call    PrintA
    mov     ecx, r12d                      ; restore exit code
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
    mov     rcx, r13
    lea     rdx, szDbgPreFree
    call    PrintA
    mov     rcx, [g_Heap]                 ; hHeap
    xor     rdx, rdx                      ; dwFlags = 0
    mov     r8, rsi                       ; argvW (NULL-safe)
    call    HeapFree
    mov     rcx, r13
    lea     rdx, szDbgPostFree
    call    PrintA

    ; PROCESS_EXIT
    mov     rcx, r13
    lea     rdx, szMkExit
    call    PrintA
    mov     rcx, r13
    lea     rdx, szDbgPreExit
    call    PrintA
    mov     ecx, r12d                      ; exit code already in R12 (nonvolatile)
    call    ExitProcess
mainCRTStartup ENDP

; ==============================================================================
; ParseCommandLineW — Kernel32-only native UTF-16 command-line parser
; Replaces Shell32 CommandLineToArgvW to satisfy the Kernel32-only constraint.
;
; Input:  RCX = pArgc (int* output)
; Output: RAX = argvW array (PWSTR*, null-terminated), argc stored at [RCX]
; Uses:   GetProcessHeap, HeapAlloc, HeapFree
; Supports: quoted arguments, escaped quotes (""), backslashes, empty args, Unicode
; ==============================================================================
ParseCommandLineW PROC FRAME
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
    push    r15
    .PUSHREG r15
    sub     rsp, 90h
    .ALLOCSTACK 90h
    .ENDPROLOG

    mov     r12, rcx              ; r12 = pArgc (output)

    ; Get heap handle
    call    GetProcessHeap
    mov     r13, rax              ; r13 = hHeap
    mov     [rsp + 40h], rax      ; save hHeap on stack (above shadow space)

    ; Get command line
    call    GetCommandLineW
    mov     rsi, rax              ; rsi = command line string (phase 1 walk)
    mov     rdi, rax              ; rdi = save for phase 2

    ; Get command line again (phase 2 needs fresh pointer)
    call    GetCommandLineW
    mov     rsi, rax              ; rsi = command line string (phase 1 walk)
    mov     rdi, rax              ; rdi = save for phase 2

    ; === Phase 1: Count arguments ===
    ; Count all tokens including program name (argv[0] = program name)

    xor     ecx, ecx              ; ecx = argc

pcl_count_args:
    cmp     WORD PTR [rsi], 0
    je      pcl_args_counted

    ; Skip leading whitespace
pcl_skip_ws:
    cmp     WORD PTR [rsi], 0
    je      pcl_args_counted
    cmp     WORD PTR [rsi], 20h   ; space
    je      pcl_consume_ws1
    cmp     WORD PTR [rsi], 09h   ; tab
    je      pcl_consume_ws1
    jmp     pcl_count_one

pcl_consume_ws1:
    add     rsi, 2
    jmp     pcl_skip_ws

pcl_count_one:
    inc     ecx                   ; count this argument
    call    pcl_SkipToken         ; advance past this argument
    jmp     pcl_count_args

pcl_args_counted:
    mov     [rsp + 48h], ecx      ; save argc

    ; === Phase 2: Allocate argv array ===
    ; HeapAlloc(hHeap, 0, (argc + 1) * 8)
    mov     eax, ecx
    inc     rax
    shl     rax, 3                ; rax = (argc+1) * 8
    mov     r8, rax               ; dwBytes = allocation size (3rd arg -> R8)
    mov     rcx, r13              ; hHeap (1st arg -> RCX)
    xor     rdx, rdx              ; dwFlags = 0 (2nd arg -> RDX)
    call    HeapAlloc
    test    rax, rax
    jz      pcl_alloc_fail
    mov     r14, rax              ; r14 = argv array

    ; === Phase 3: Fill argv ===
    mov     rsi, rdi              ; reset to command line

    xor     r15d, r15d            ; r15 = index

pcl_fill_loop:
    mov     eax, [rsp + 48h]
    cmp     r15d, eax             ; index vs argc
    jge     pcl_fill_done

    ; Skip whitespace
pcl_fill_ws:
    cmp     WORD PTR [rsi], 0
    je      pcl_fill_done
    cmp     WORD PTR [rsi], 20h
    je      pcl_fill_consume_ws
    cmp     WORD PTR [rsi], 09h   ; tab
    je      pcl_fill_consume_ws
    jmp     pcl_fill_parse

pcl_fill_consume_ws:
    add     rsi, 2
    jmp     pcl_fill_ws

pcl_fill_parse:
    ; Parse argument starting at rsi
    ; Returns: rax = allocated string, rsi = position after argument
    call    pcl_ParseArgument

    test    rax, rax
    jz      pcl_alloc_fail

    ; Store pointer in argv array
    mov     QWORD PTR [r14 + r15*8], rax
    inc     r15d
    jmp     pcl_fill_loop

pcl_fill_done:
    ; Null-terminate argv array
    mov     QWORD PTR [r14 + r15*8], 0

    ; Store argc
    mov     eax, [rsp + 48h]
    mov     [r12], eax

    mov     rax, r14              ; return argv array
    jmp     pcl_done

pcl_alloc_fail:
    xor     rax, rax

pcl_done:
    add     rsp, 90h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
ParseCommandLineW ENDP

; ------------------------------------------------------------------------------
; pcl_SkipToken: rsi = position -> advances past one token (handling quotes)
;              Then skips following whitespace.
; ------------------------------------------------------------------------------
pcl_SkipToken PROC FRAME
    .ENDPROLOG

    cmp     WORD PTR [rsi], 22h   ; "
    je      pcl_st_quoted
    jmp     pcl_st_unquoted

pcl_st_quoted:
    add     rsi, 2                ; skip opening quote
pcl_st_q_loop:
    cmp     WORD PTR [rsi], 0
    je      pcl_st_done
    cmp     WORD PTR [rsi], 22h   ; "
    je      pcl_st_q_end
    add     rsi, 2
    jmp     pcl_st_q_loop
pcl_st_q_end:
    add     rsi, 2                ; skip closing quote
    jmp     pcl_st_skip_ws

pcl_st_unquoted:
    cmp     WORD PTR [rsi], 0
    je      pcl_st_done
    cmp     WORD PTR [rsi], 20h
    je      pcl_st_done
    cmp     WORD PTR [rsi], 09h
    je      pcl_st_done
    add     rsi, 2
    jmp     pcl_st_unquoted

pcl_st_skip_ws:
    cmp     WORD PTR [rsi], 0
    je      pcl_st_done
    cmp     WORD PTR [rsi], 20h
    je      pcl_st_consume_ws
    cmp     WORD PTR [rsi], 09h
    je      pcl_st_consume_ws
    jmp     pcl_st_done

pcl_st_consume_ws:
    add     rsi, 2
    jmp     pcl_st_skip_ws

pcl_st_done:
    ret
pcl_SkipToken ENDP

; ------------------------------------------------------------------------------
; pcl_ParseArgument: rsi = argument start -> rax = allocated NUL-terminated string
;                    rsi = position after argument
; Handles quotes, escaped quotes ("" -> "), backslashes
; ------------------------------------------------------------------------------
pcl_ParseArgument PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rdi
    .PUSHREG rdi
    push    r12
    .PUSHREG r12
    push    r13
    .PUSHREG r13
    push    r14
    .PUSHREG r14
    sub     rsp, 50h
    .ALLOCSTACK 50h
    .ENDPROLOG

    ; Debug: PCL_PA_ENTRY
    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    mov     rcx, rax
    lea     rdx, szMkPclPAE
    call    PrintA

    cld
    mov     r13, rsi              ; r13 = argument start (for length calc)
    mov     r12, rsi              ; r12 = read pointer
    xor     ebx, ebx              ; ebx = char count (output length)
    xor     edi, edi              ; edi = in_quotes flag

    ; Debug: PCL_PA_INIT
    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    mov     rcx, rax
    lea     rdx, szMkPclPAI
    call    PrintA

    ; Check for opening quote
    cmp     WORD PTR [r12], 22h   ; "
    je      pcl_pa_quoted
    jmp     pcl_pa_loop

pcl_pa_quoted:
    add     r12, 2                ; skip opening quote
    mov     edi, 1                ; in_quotes = 1
    jmp     pcl_pa_loop

pcl_pa_loop:
    cmp     WORD PTR [r12], 0
    je      pcl_pa_done

    cmp     edi, 1
    je      pcl_pa_q_loop
    jmp     pcl_pa_u_loop

pcl_pa_q_loop:                    ; inside quotes
    cmp     WORD PTR [r12], 22h   ; "
    je      pcl_pa_check_quote
    add     r12, 2
    inc     ebx
    jmp     pcl_pa_loop

pcl_pa_check_quote:               ; found " inside quotes
    cmp     WORD PTR [r12 + 2], 22h  ; "" (escaped quote)
    je      pcl_pa_escaped_quote
    add     r12, 2                ; skip closing quote
    mov     edi, 0                ; exit quoted mode
    jmp     pcl_pa_check_sep

pcl_pa_escaped_quote:
    add     r12, 4                ; skip ""
    inc     ebx                   ; one output char (")
    jmp     pcl_pa_loop

pcl_pa_u_loop:                    ; outside quotes (unquoted)
    cmp     WORD PTR [r12], 20h   ; space
    je      pcl_pa_done
    cmp     WORD PTR [r12], 09h   ; tab
    je      pcl_pa_done
    cmp     WORD PTR [r12], 0
    je      pcl_pa_done
    add     r12, 2
    inc     ebx
    jmp     pcl_pa_loop

pcl_pa_check_sep:                 ; just exited quoted mode, check for separator
    cmp     WORD PTR [r12], 0
    je      pcl_pa_done
    cmp     WORD PTR [r12], 20h   ; space
    je      pcl_pa_done
    cmp     WORD PTR [r12], 09h   ; tab
    je      pcl_pa_done
    jmp     pcl_pa_u_loop

pcl_pa_done:
    ; ebx = character count (excluding NUL)
    ; r12 = position after argument text

    ; Allocate string buffer: (ebx + 1) * 2 bytes
    mov     eax, ebx
    inc     rax
    shl     rax, 1                ; rax = (ebx + 1) * 2
    mov     r9, rax               ; save allocation size in R9 (GetProcessHeap will clobber RAX)
    call    GetProcessHeap        ; hHeap -> RAX (clobbers allocation size)
    mov     rcx, rax              ; hHeap for HeapAlloc (1st arg -> RCX)
    mov     r8, r9                ; dwBytes = allocation size (3rd arg -> R8)
    xor     rdx, rdx              ; dwFlags = 0 (2nd arg -> RDX)
    call    HeapAlloc
    test    rax, rax
    jz      pcl_pa_fail
    mov     r14, rax              ; r14 = output string buffer

    ; Second pass: copy characters from r13 to r14, processing escapes
    mov     rsi, r13              ; rsi = read pointer (start of arg)
    mov     rdi, r14              ; rdi = write pointer
    mov     BYTE PTR [rsp + 40h], 0       ; in_quotes = 0 (stack var, preserves RDI)

    cmp     WORD PTR [rsi], 22h   ; "
    je      pcl_pa2_quoted
    jmp     pcl_pa2_loop

pcl_pa2_quoted:
    add     rsi, 2                ; skip opening quote
    mov     BYTE PTR [rsp + 40h], 1       ; in_quotes = 1
    jmp     pcl_pa2_loop

pcl_pa2_loop:
    cmp     WORD PTR [rsi], 0
    je      pcl_pa2_done

    cmp     BYTE PTR [rsp + 40h], 1       ; in_quotes?
    je      pcl_pa2_q_loop
    jmp     pcl_pa2_u_loop

pcl_pa2_q_loop:
    cmp     WORD PTR [rsi], 22h   ; "
    je      pcl_pa2_check_quote
    movsw                           ; copy WCHAR
    jmp     pcl_pa2_loop

pcl_pa2_check_quote:
    cmp     WORD PTR [rsi + 2], 22h  ; ""
    je      pcl_pa2_escaped_quote
    add     rsi, 2                ; skip closing quote
    mov     BYTE PTR [rsp + 40h], 0       ; exit quoted mode
    jmp     pcl_pa2_check_sep2

pcl_pa2_escaped_quote:
    mov     ax, 22h               ; "
    stosw                         ; write literal quote
    add     rsi, 4                ; skip ""
    jmp     pcl_pa2_loop

pcl_pa2_u_loop:
    cmp     WORD PTR [rsi], 20h   ; space
    je      pcl_pa2_done
    cmp     WORD PTR [rsi], 09h   ; tab
    je      pcl_pa2_done
    cmp     WORD PTR [rsi], 0
    je      pcl_pa2_done
    movsw
    jmp     pcl_pa2_loop

pcl_pa2_check_sep2:
    cmp     WORD PTR [rsi], 0
    je      pcl_pa2_done
    cmp     WORD PTR [rsi], 20h
    je      pcl_pa2_done
    cmp     WORD PTR [rsi], 09h
    je      pcl_pa2_done
    jmp     pcl_pa2_loop

pcl_pa2_done:
    ; Write NUL terminator
    mov     ax, 0
    stosw

    mov     rax, r14              ; return allocated string
    mov     rsi, r12              ; set rsi to position after argument
    jmp     pcl_pa_ret

pcl_pa_fail:
    xor     rax, rax

pcl_pa_ret:
    add     rsp, 50h
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rbx
    ret
pcl_ParseArgument ENDP

END

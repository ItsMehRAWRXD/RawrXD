; ==============================================================================
; rawr.asm — RawrXD Genesis Native Entry Point (IC020/IC021/IC022)
; Architecture: Windows x64 MASM64, Zero-CRT
; Purpose: Native command-line host for Genesis candidate dispatch.
;          Parses command-line arguments, classifies the user's objective,
;          registers skills from genesis_candidates_clean.lib, and routes
;          the request to the appropriate handler.
; Self-contained: implements PrintA inline; does NOT link genesis_main.obj
;          (production executable left intact).
; ==============================================================================

INCLUDE genesis_g19.inc

OPTION CASEMAP:NONE

; ------------------------------------------------------------------------------
; Objective classification codes
; ------------------------------------------------------------------------------
OBJ_NONE            EQU 0
OBJ_GREETING        EQU 1       ; "hello", "hi", "hey"
OBJ_CAPABILITIES    EQU 2       ; "what can you do", "capabilities", "list skills"
OBJ_LIST_SKILLS     EQU 3       ; "list your skills", "show skills"
OBJ_WORKSPACE_AUDIT EQU 4       ; "audit the IDE", "audit workspace", "inspect source"
OBJ_EXPLAIN_BUILD   EQU 5       ; "explain the build system", "how does build work"
OBJ_FIND_UNFINISHED EQU 6       ; "find unfinished implementations"
OBJ_REMEMBER        EQU 7       ; "remember these findings"
OBJ_UNKNOWN         EQU 255     ; controlled abstention

; Skill registry equates (from registry.asm)
SKILL_ARG_CTX       EQU 00000001h
SKILL_ARG_STR       EQU 00000002h
SKILL_ARG_SIZE      EQU 00000010h
SKILL_ARG_PTR       EQU 00000008h
SKILL_RET_STATUS    EQU 0
BATCH_B_FOUNDATION  EQU 1
SKILL_FLAG_READ_ONLY EQU 00000001h
SKILL_FLAG_INVOKE   EQU 00000002h

; ------------------------------------------------------------------------------
; Data section
; ------------------------------------------------------------------------------
.DATA

ALIGN 8
g_Ctx               GENESIS_CTX <>

szRawrBanner        DB "rawr run genesis — native candidate dispatch", 13, 10, 0
szMkCtxOk           DB "CTX_CREATE_OK", 13, 10, 0
szSkillInitOk       DB "SKILL_REGISTRY_OK", 13, 10, 0
szPhase2Start       DB "PHASE2_START", 13, 10, 0
szGetCmdOk          DB "GETCMD_OK", 13, 10, 0
szGBValidateName    DB "GB_Validate", 0
szGBFileCRCName     DB "GB_FileCRC", 0
szGBPublishPreparedName DB "GB_PublishPrepared", 0
szGBRestoreBytesName  DB "GB_RestoreBytes", 0
szGBDiscardOwnedTempName DB "GB_DiscardOwnedTemp", 0
szGBVersionName       DB "GB_Version", 0
szGBEqualBytesName    DB "GB_EqualBytes", 0
szGBSnapshotName      DB "GB_Snapshot", 0
szGBRestoreV4Name     DB "GB_RestoreV4", 0
szGBCheckModesName    DB "GB_CheckModes", 0
szGBABIVersionName    DB "GB_ABIVersion", 0
szGBRegisterName      DB "GB_Register", 0
szGBDiscoverName      DB "GB_Discover", 0
szGBInvokeName        DB "GB_Invoke", 0
szGwsHashBytesName    DB "GwsHashBytes", 0
szGwsFirstDifferenceName DB "GwsFirstDifference", 0
szGwsGenerationName   DB "GwsGeneration", 0
szGwsConceptName      DB "GwsConcept", 0
szGwsDegreeName       DB "GwsDegree", 0
szGwsFindSymbolName   DB "GwsFindSymbol", 0
szGwsFindByteName     DB "GwsFindByte", 0
szGwsApplyEqualEditName DB "GwsApplyEqualEdit", 0
szGwsFindSkillName    DB "GwsFindSkill", 0
szGwsIntersectCountName DB "GwsIntersectCount", 0
szGwsAllPassedName    DB "GwsAllPassed", 0
szGwsCopyCheckpointName DB "GwsCopyCheckpoint", 0
szGwsCountFailuresName DB "GwsCountFailures", 0
szSkillRegOk        DB "SKILL_REG_OK", 13, 10, 0
szArgvOk            DB "ARGV_OK", 13, 10, 0
szObjHeader         DB "OBJECTIVE: ", 0
szFoundSpace1       DB "SPACE1", 13, 10, 0
szFoundSpace2       DB "SPACE2", 13, 10, 0
szFoundSpace3       DB "SPACE3", 13, 10, 0
szParseStep1        DB "PARSE_STEP1", 13, 10, 0
szParseStep2        DB "PARSE_STEP2", 13, 10, 0
szParseStep3        DB "PARSE_STEP3", 13, 10, 0
szParseOk           DB "PARSE_OK", 13, 10, 0
szWideOk            DB "WIDE_OK", 13, 10, 0

; Complete null-terminated response strings
szGreetingResp      DB "Hello. I am Genesis, RawrXD's native intelligence layer.", 13, 10
                    DB "I can list my registered skills and", 13, 10
                    DB "explain how Genesis is built.", 13, 10, 0

szCapabilitiesResp  DB "Genesis native capabilities:", 13, 10
                    DB "  - Validate RAMF v4 structural integrity", 13, 10
                    DB "  - Invoke registered candidate skills", 13, 10
                    DB "  - Classify natural-language objectives", 13, 10
                    DB "  - Enumerate registered skills", 13, 10, 0

szListSkillsHeader  DB "Registered skills:", 13, 10, 0
szNoSkills          DB "No skills registered yet.", 13, 10, 0
szSkillEntryPrefix  DB "  - ", 0

szUnknownResp       DB "I do not yet support that objective. Try: 'hello', 'what can you do?',", 13, 10
                    DB "'list your skills', 'audit the IDE', 'explain the build system',", 13, 10
                    DB "'find unfinished implementations'.", 13, 10, 0

szAuditHeader       DB "Workspace audit is not implemented in this host.", 13, 10, 0

szBuildExplain      DB "RawrXD build system:", 13, 10
                    DB "  - Canonical build: CMakeLists.txt at repo root", 13, 10
                    DB "  - Genesis MASM modules assemble via ml64.exe (/W3 /WX)", 13, 10
                    DB "  - Objects link via link.exe into genesis.exe", 13, 10
                    DB "  - Candidate library: src/asm/genesis/candidates", 13, 10
                    DB "  - Entry point: rawr.exe (this binary)", 13, 10, 0

szUnfinishedHeader  DB "Unfinished implementations — acceptance pending:", 13, 10
                    DB "  - IC019: Runtime skill registry (implemented, awaiting verification)", 13, 10
                    DB "  - IC021: Command-line routing (this build)", 13, 10
                    DB "  - IC022: Objective classification (this build)", 13, 10
                    DB "  - IC023–IC030: Workspace discovery, ingestion, retrieval, reasoning,", 13, 10
                    DB "    response generation, persistence, autonomous execution, acceptance", 13, 10, 0

szRememberResp      DB "Nothing was recorded. Persistent workspace memory", 13, 10
                    DB "requires IC028 (RAMF v4 transactional persistence) — not yet implemented.", 13, 10, 0

szMkDone            DB "RAWR_DONE", 13, 10, 0

szErrCreate         DB "CTX_CREATE_FAIL", 13, 10, 0
szErrNoArgs         DB "No objective provided. Usage: rawr.exe run genesis <objective text>", 13, 10, 0

szNewlineStr        DB 13, 10, 0

; Test buffer: 448-byte RAMF v4 header matching GB_Validate structural contract.
ALIGN 8
g_TestBuffer LABEL BYTE
    DWORD 464D4152h          ; +00h: magic 'RAMF'
    DWORD 00070004h          ; +04h: version V4 + section_count 7
    BYTE 24 DUP(0)           ; +08h-0x1F: reserved (24 bytes)
    QWORD 448                ; +20h: total_file_size = 448
    QWORD 0                  ; +28h: reserved
    QWORD 448                ; +30h: first_payload_off = 448
    BYTE 8 DUP(0)            ; +38h-0x3F: reserved (8 bytes)

    ; 7 section descriptors at +40h, 48 bytes each
    sid = 1
    REPT 7
        DWORD sid            ; section ID (1..7)
        DWORD 0              ; pad
        QWORD 448            ; section offset = 448
        QWORD 0              ; value added to offset (=0 for empty sections)
        BYTE 24 DUP(0)       ; padding to 48 bytes
        sid = sid + 1
    ENDM
    BYTE 48 DUP(0)           ; pad to exactly 448 bytes
    .ERRNZ ($ - g_TestBuffer) - 448

.DATA?

ALIGN 8
g_ArgCount    DWORD ?
g_ArgVector   QWORD ?
g_ObjectiveW  QWORD ?
g_ObjectiveA  BYTE 272 DUP(?)

.CODE

; ------------------------------------------------------------------------------
; PrintA — RCX = hHandle, RDX = pStrA -> preserves RAX
; ------------------------------------------------------------------------------
PrintA PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 40h                      ; 64 bytes → RSP ≡ 8 mod 16 before CALL WriteFile
    .allocstack 40h
    .endprolog

    mov     QWORD PTR [rsp + 38h], rax   ; preserve incoming RAX
    mov     rbx, rcx                      ; hHandle
    mov     rsi, rdx                      ; pStrA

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

    mov     QWORD PTR [rsp + 20h], 0      ; lpOverlapped = NULL
    mov     QWORD PTR [rsp + 28h], 0      ; lpNumberOfBytesWritten storage
    lea     r9, [rsp + 30h]               ; lpNumberOfBytesWritten
    mov     rcx, rbx                      ; hFile
    mov     rdx, rsi                      ; lpBuffer
    call    WriteFile

pa_exit:
    mov     rax, QWORD PTR [rsp + 38h]   ; restore RAX
    add     rsp, 40h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
PrintA ENDP

; ------------------------------------------------------------------------------
; WideCharToMultiByte inline: convert wide string to ASCII buffer
; RCX = pWideSrc, RDX = pAsciiDst, R8 = maxBytes
; Returns RAX = bytes written (excl. NUL)
; ------------------------------------------------------------------------------
WideToAscii PROC
    xor     r9d, r9d
    xor     r10d, r10d
w2a_loop:
    movzx   eax, WORD PTR [rcx + r9*2]
    test    eax, eax
    jz      w2a_done
    inc     r9d
    cmp     eax, 22h
    je      w2a_loop
    cmp     r10, r8
    jae     w2a_done
    cmp     eax, 'A'
    jb      w2a_put
    cmp     eax, 'Z'
    ja      w2a_put
    add     eax, 20h
w2a_put:
    mov     BYTE PTR [rdx + r10], al
    inc     r10d
    jmp     w2a_loop
w2a_done:
    mov     BYTE PTR [rdx + r10], 0
    mov     eax, r10d
    ret
WideToAscii ENDP

; ------------------------------------------------------------------------------
; ClassifyObjective — RCX = pAsciiObjective -> RAX = OBJ_* code
; Keyword-based classification (lexical, not concept-ID dependent).
; ------------------------------------------------------------------------------
ClassifyObjective PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    .endprolog

    mov     rbx, rcx                      ; rbx = pObjective
    xor     eax, eax

    ; Check for greeting: "hello", "hi", "hey"
    mov     esi, DWORD PTR [rbx]          ; first 4 bytes
    cmp     esi, 6C6C6568h               ; "hell" little-endian
    je      @@is_greeting
    cmp     esi, 00006968h               ; "hi\0\0" little-endian
    je      @@check_hi
    cmp     esi, 00796568h               ; "hey\0" little-endian
    je      @@is_greeting
    jmp @@check_capabilities

@@check_hi:
    cmp     BYTE PTR [rbx + 2], 0
    je      @@greeting_ok
    cmp     BYTE PTR [rbx + 2], ' '
    je      @@greeting_ok
    jmp @@check_capabilities
@@is_greeting:
@@greeting_ok:
    mov     eax, OBJ_GREETING
    jmp @@done

@@check_capabilities:
    mov     esi, DWORD PTR [rbx]
    cmp     esi, 74616877h               ; "what" little-endian
    je      @@check_what
    jmp @@check_list_skills

@@check_what:
    mov     esi, DWORD PTR [rbx + 4]
    cmp     esi, 6E616320h               ; " can" little-endian
    je      @@is_capabilities
    jmp @@check_list_skills

@@is_capabilities:
    mov     eax, OBJ_CAPABILITIES
    jmp @@done

@@check_list_skills:
    mov     esi, DWORD PTR [rbx]
    cmp     esi, 7473696Ch               ; "list" little-endian
    je      @@is_list_skills
    jmp @@check_workspace_audit

@@is_list_skills:
    mov     eax, OBJ_LIST_SKILLS
    jmp @@done

@@check_workspace_audit:
    mov     esi, DWORD PTR [rbx]
    cmp     esi, 69647561h               ; "audit" little-endian
    je      @@is_workspace_audit
    jmp @@check_explain_build

@@is_workspace_audit:
    mov     eax, OBJ_WORKSPACE_AUDIT
    jmp @@done

@@check_explain_build:
    mov     esi, DWORD PTR [rbx]
    cmp     esi, 6C707865h               ; "expl" little-endian
    je      @@is_explain_build
    jmp @@check_find_unfinished

@@is_explain_build:
    mov     eax, OBJ_EXPLAIN_BUILD
    jmp @@done

@@check_find_unfinished:
    mov     esi, DWORD PTR [rbx]
    cmp     esi, 646E6966h               ; "find" little-endian
    je      @@is_find_unfinished
    jmp @@check_remember

@@is_find_unfinished:
    mov     eax, OBJ_FIND_UNFINISHED
    jmp @@done

@@check_remember:
    mov     esi, DWORD PTR [rbx]
    cmp     esi, 656D6572h               ; "reme" little-endian
    je      @@is_remember
    jmp @@unknown

@@is_remember:
    mov     eax, OBJ_REMEMBER
    jmp @@done

@@unknown:
    mov     eax, OBJ_UNKNOWN

@@done:
    pop     rsi
    pop     rbx
    ret
ClassifyObjective ENDP

; ------------------------------------------------------------------------------
; EXTERN candidate adapter + Win32 APIs + registry
; ------------------------------------------------------------------------------
EXTERNDEF Genesis_CandidateValidate:PROC  ; (RCX=pCtx, RDX=pBuffer, R8=size) -> EAX
EXTERNDEF Genesis_SkillInit:PROC          ; (RCX=pCtx) -> EAX
EXTERNDEF Genesis_SkillRegister:PROC      ; (RCX=pCtx, RDX=pName, R8=pProc, R9=arg_sig, stack: ret_type, ctx_type, batch_id, module_id, flags)
EXTERNDEF Genesis_SkillInvoke:PROC        ; (RCX=pCtx, RDX=skill_index) -> EAX
EXTERNDEF Genesis_SkillEnumerate:PROC     ; (RCX=pCtx) -> EAX
EXTERNDEF g_SkillCount:DWORD              ; defined in registry.asm
EXTERNDEF ExitProcess:PROC
EXTERNDEF GetStdHandle:PROC
EXTERNDEF WriteFile:PROC
EXTERNDEF GetCommandLineW:PROC

; Batch 1 candidate symbols (B002–B014)
EXTERNDEF GB_FileCRC:PROC           ; (RCX=ptr, RDX=size) -> EAX
EXTERNDEF GB_PublishPrepared:PROC   ; (RCX=ptr, RDX=size) -> EAX
EXTERNDEF GB_RestoreBytes:PROC      ; (RCX=dst, RDX=src, R8=count) -> EAX
EXTERNDEF GB_DiscardOwnedTemp:PROC  ; (RCX=ptr, RDX=size) -> EAX
EXTERNDEF GB_Version:PROC           ; () -> EAX
EXTERNDEF GB_EqualBytes:PROC        ; (RCX=a, RDX=b, R8=len) -> EAX
EXTERNDEF GB_Snapshot:PROC          ; (RCX=dst, RDX=src, R8=count) -> EAX
EXTERNDEF GB_CheckModes:PROC        ; () -> EAX
EXTERNDEF GB_ABIVersion:PROC        ; () -> EAX
EXTERNDEF GB_Register:PROC          ; (RCX=array, RDX=index, R8=value) -> EAX
EXTERNDEF GB_Discover:PROC          ; () -> EAX
EXTERNDEF GB_Invoke:PROC            ; (RCX=fnptr, RDX=a1, R8=a2, R9=a3) -> tail

; Batch 2 candidate symbols (B016-B030)
EXTERNDEF GwsHashBytes:PROC         ; (RCX=bytes, RDX=len) -> EAX=hash
EXTERNDEF GwsFirstDifference:PROC   ; (RCX=a, RDX=b, R8=len) -> EAX=offset
EXTERNDEF GwsGeneration:PROC        ; (RCX=ctx) -> EAX
EXTERNDEF GwsConcept:PROC           ; (RCX=ctx, RDX=name) -> EAX=concept_id
EXTERNDEF GwsDegree:PROC            ; (RCX=ctx, RDX=concept_id) -> EAX=degree
EXTERNDEF GwsFindSymbol:PROC        ; (RCX=ctx, RDX=name) -> EAX=addr
EXTERNDEF GwsFindByte:PROC          ; (RCX=ctx, RDX=byte, R8=start) -> EAX=offset
EXTERNDEF GwsApplyEqualEdit:PROC    ; (RCX=ctx, RDX=edit) -> EAX
EXTERNDEF GwsFindSkill:PROC         ; (RCX=ctx, RDX=name) -> EAX=skill_idx
EXTERNDEF GwsIntersectCount:PROC    ; (RCX=a, RDX=b, R8=count) -> EAX=count
EXTERNDEF GwsAllPassed:PROC         ; (RCX=ctx) -> EAX=bool
EXTERNDEF GwsCopyCheckpoint:PROC    ; (RCX=ctx, RDX=dst) -> EAX
EXTERNDEF GwsCountFailures:PROC     ; (RCX=ctx) -> EAX=count

; ------------------------------------------------------------------------------
; Rawr_ParseObjective — Parse command line manually
; Returns: EAX = 0 success, 1 failure; g_ObjectiveW set on success
; Stack: entry RSP ≡ 0 mod 16; sub rsp,28h -> RSP ≡ 8 mod 16 before CALL
; ------------------------------------------------------------------------------
Rawr_ParseObjective PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    GetCommandLineW
    test    rax, rax
    jz      parse_fail
    mov     rcx, rax
    xor     edx, edx
po_token:
    cmp     WORD PTR [rcx], ' '
    jne     po_start
    add     rcx, 2
    jmp     po_token
po_start:
    cmp     WORD PTR [rcx], 0
    je      parse_fail
    cmp     edx, 3
    je      po_found
    xor     r8d, r8d
po_scan:
    movzx   eax, WORD PTR [rcx]
    test    eax, eax
    jz      parse_fail
    add     rcx, 2
    cmp     eax, 22h
    jne     po_space
    xor     r8d, 1
    jmp     po_scan
po_space:
    cmp     eax, ' '
    jne     po_scan
    test    r8d, r8d
    jnz     po_scan
    inc     edx
    jmp     po_token
po_found:
    mov     g_ObjectiveW, rcx
    xor     eax, eax
    jmp     parse_done
parse_fail:
    mov     eax, 1
parse_done:
    add     rsp, 28h
    ret
Rawr_ParseObjective ENDP

; ------------------------------------------------------------------------------
; mainCRTStartup — Zero-CRT Entry Point
; Stack: entry RSP ≡ 8 (mod 16), 6 pushes + sub rsp,20h -> RSP ≡ 0 (mod 16)
; ------------------------------------------------------------------------------
PUBLIC mainCRTStartup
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
    push    r14
    .pushreg r14
    sub     rsp, 58h
    .allocstack 58h
    .endprolog

    lea     rbx, g_Ctx                    ; RBX = pCtx
    mov     r13, 0                        ; R13 = exit code (default 0)
    mov     r14, 0                        ; R14 = objective classification result

    ; Get stdout handle
    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    mov     [rbx].GENESIS_CTX.hStdOut, rax
    mov     r12, rax                      ; R12 = hStdOut (nonvolatile)

    ; Banner
    mov     rcx, r12
    lea     rdx, szRawrBanner
    call    PrintA

    ; Zero-initialize the context (Genesis_Create equivalent)
    mov     rcx, rbx                      ; pCtx
    xor     eax, eax
    mov     rcx, SIZEOF GENESIS_CTX / 8
    mov     rdi, rbx
    rep     stosq                         ; Zero entire context
    mov     QWORD PTR [rbx].GENESIS_CTX.hStdOut, r12
    xor     eax, eax                      ; GEN_OK
    test    eax, eax
    jnz     @@fail_create

    mov     rcx, r12
    lea     rdx, szMkCtxOk
    call    PrintA

    ; ----------------------------------------------------------
    ; Phase 1: Initialize skill registry (IC019)
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    call    Genesis_SkillInit
    test    eax, eax
    jnz     @@skill_init_fail

    mov     rcx, r12
    lea     rdx, szSkillInitOk
    call    PrintA

    ; ----------------------------------------------------------
    ; Phase 1.5: Register candidate skills (IC019)
    ; ----------------------------------------------------------
    ; Register Genesis_CandidateValidate (GB_Validate wrapper)
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGBValidateName         ; pName
    mov     r8, OFFSET Genesis_CandidateValidate  ; pProc
    mov     r9d, SKILL_ARG_CTX + SKILL_ARG_STR + SKILL_ARG_SIZE   ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 1                      ; module_id (B001)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY + SKILL_FLAG_INVOKE ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B002 — GB_FileCRC
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGBFileCRCName          ; pName
    mov     r8, OFFSET GB_FileCRC         ; pProc
    mov     r9d, SKILL_ARG_CTX + SKILL_ARG_STR + SKILL_ARG_SIZE   ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 2                      ; module_id (B002)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B003 — GB_PublishPrepared
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGBPublishPreparedName  ; pName
    mov     r8, OFFSET GB_PublishPrepared ; pProc
    mov     r9d, SKILL_ARG_CTX + SKILL_ARG_STR + SKILL_ARG_SIZE   ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 3                      ; module_id (B003)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B004 — GB_RestoreBytes
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGBRestoreBytesName     ; pName
    mov     r8, OFFSET GB_RestoreBytes    ; pProc
    mov     r9d, SKILL_ARG_CTX + SKILL_ARG_STR + SKILL_ARG_PTR    ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 4                      ; module_id (B004)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B005 — GB_DiscardOwnedTemp
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGBDiscardOwnedTempName ; pName
    mov     r8, OFFSET GB_DiscardOwnedTemp; pProc
    mov     r9d, SKILL_ARG_CTX + SKILL_ARG_STR + SKILL_ARG_SIZE   ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 5                      ; module_id (B005)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B006 — GB_Version
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGBVersionName          ; pName
    mov     r8, OFFSET GB_Version         ; pProc
    mov     r9d, SKILL_ARG_CTX            ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 6                      ; module_id (B006)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B007 — GB_EqualBytes
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGBEqualBytesName       ; pName
    mov     r8, OFFSET GB_EqualBytes      ; pProc
    mov     r9d, SKILL_ARG_CTX + SKILL_ARG_STR + SKILL_ARG_SIZE   ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 7                      ; module_id (B007)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B008 — GB_Snapshot
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGBSnapshotName         ; pName
    mov     r8, OFFSET GB_Snapshot        ; pProc
    mov     r9d, SKILL_ARG_CTX + SKILL_ARG_STR + SKILL_ARG_PTR    ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 8                      ; module_id (B008)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B010 — GB_CheckModes
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGBCheckModesName       ; pName
    mov     r8, OFFSET GB_CheckModes      ; pProc
    mov     r9d, SKILL_ARG_CTX            ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 10                     ; module_id (B010)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B011 — GB_ABIVersion
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGBABIVersionName       ; pName
    mov     r8, OFFSET GB_ABIVersion      ; pProc
    mov     r9d, SKILL_ARG_CTX            ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 11                     ; module_id (B011)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B012 — GB_Register
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGBRegisterName         ; pName
    mov     r8, OFFSET GB_Register        ; pProc
    mov     r9d, SKILL_ARG_CTX + SKILL_ARG_STR + SKILL_ARG_PTR    ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 12                     ; module_id (B012)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B013 — GB_Discover
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGBDiscoverName         ; pName
    mov     r8, OFFSET GB_Discover        ; pProc
    mov     r9d, SKILL_ARG_CTX            ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 13                     ; module_id (B013)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B014 — GB_Invoke
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGBInvokeName           ; pName
    mov     r8, OFFSET GB_Invoke          ; pProc
    mov     r9d, SKILL_ARG_CTX + SKILL_ARG_STR + SKILL_ARG_PTR + SKILL_ARG_SIZE   ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 14                     ; module_id (B014)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B016 — GwsHashBytes
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGwsHashBytesName       ; pName
    mov     r8, OFFSET GwsHashBytes       ; pProc
    mov     r9d, SKILL_ARG_CTX + SKILL_ARG_STR + SKILL_ARG_SIZE   ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 16                     ; module_id (B016)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B017 — GwsFirstDifference
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGwsFirstDifferenceName   ; pName
    mov     r8, OFFSET GwsFirstDifference   ; pProc
    mov     r9d, SKILL_ARG_CTX + SKILL_ARG_STR + SKILL_ARG_SIZE   ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 17                     ; module_id (B017)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B018 — GwsGeneration
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGwsGenerationName        ; pName
    mov     r8, OFFSET GwsGeneration        ; pProc
    mov     r9d, SKILL_ARG_CTX            ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 18                     ; module_id (B018)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B019 — GwsConcept
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGwsConceptName           ; pName
    mov     r8, OFFSET GwsConcept           ; pProc
    mov     r9d, SKILL_ARG_CTX + SKILL_ARG_STR    ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 19                     ; module_id (B019)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B020 — GwsDegree
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGwsDegreeName            ; pName
    mov     r8, OFFSET GwsDegree            ; pProc
    mov     r9d, SKILL_ARG_CTX + SKILL_ARG_STR    ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 20                     ; module_id (B020)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B021 — GwsFindSymbol
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGwsFindSymbolName        ; pName
    mov     r8, OFFSET GwsFindSymbol        ; pProc
    mov     r9d, SKILL_ARG_CTX + SKILL_ARG_STR    ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 21                     ; module_id (B021)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B022 — GwsFindByte
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGwsFindByteName          ; pName
    mov     r8, OFFSET GwsFindByte          ; pProc
    mov     r9d, SKILL_ARG_CTX + SKILL_ARG_STR + SKILL_ARG_SIZE   ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 22                     ; module_id (B022)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B024 — GwsApplyEqualEdit
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGwsApplyEqualEditName    ; pName
    mov     r8, OFFSET GwsApplyEqualEdit    ; pProc
    mov     r9d, SKILL_ARG_CTX + SKILL_ARG_STR    ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 24                     ; module_id (B024)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B026 — GwsFindSkill
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGwsFindSkillName         ; pName
    mov     r8, OFFSET GwsFindSkill         ; pProc
    mov     r9d, SKILL_ARG_CTX + SKILL_ARG_STR    ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 26                     ; module_id (B026)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B027 — GwsIntersectCount
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGwsIntersectCountName    ; pName
    mov     r8, OFFSET GwsIntersectCount    ; pProc
    mov     r9d, SKILL_ARG_CTX + SKILL_ARG_STR + SKILL_ARG_SIZE   ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 27                     ; module_id (B027)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B028 — GwsAllPassed
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGwsAllPassedName         ; pName
    mov     r8, OFFSET GwsAllPassed         ; pProc
    mov     r9d, SKILL_ARG_CTX            ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 28                     ; module_id (B028)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B029 — GwsCopyCheckpoint
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGwsCopyCheckpointName    ; pName
    mov     r8, OFFSET GwsCopyCheckpoint    ; pProc
    mov     r9d, SKILL_ARG_CTX + SKILL_ARG_STR    ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 29                     ; module_id (B029)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Register B030 — GwsCountFailures
    ; ----------------------------------------------------------
    mov     rcx, rbx                      ; pCtx
    lea     rdx, szGwsCountFailuresName     ; pName
    mov     r8, OFFSET GwsCountFailures     ; pProc
    mov     r9d, SKILL_ARG_CTX            ; arg_signature
    mov     QWORD PTR [rsp + 20h], SKILL_RET_STATUS       ; ret_type
    mov     QWORD PTR [rsp + 28h], 0                      ; context_type
    mov     QWORD PTR [rsp + 30h], BATCH_B_FOUNDATION     ; batch_id
    mov     QWORD PTR [rsp + 38h], 30                     ; module_id (B030)
    mov     QWORD PTR [rsp + 40h], SKILL_FLAG_READ_ONLY   ; flags
    call    Genesis_SkillRegister
    test    eax, eax
    jz      @@skill_reg_fail
    mov     rcx, r12
    lea     rdx, szSkillRegOk
    call    PrintA

    ; Exercise the registry through its invocation path.
    mov     rcx, rbx
    xor     edx, edx
    lea     r8, g_TestBuffer
    mov     r9d, 448
    call    Genesis_SkillInvoke
    test    eax, eax
    jnz     @@skill_reg_fail

    ; ----------------------------------------------------------
    ; Phase 2: Parse command-line arguments (IC021)
    ; ----------------------------------------------------------
    mov     rcx, r12
    lea     rdx, szPhase2Start
    call    PrintA

    call    Rawr_ParseObjective
    test    eax, eax
    jnz     @@no_objective

    mov     rcx, r12
    lea     rdx, szGetCmdOk
    call    PrintA

    lea     rdi, g_ObjectiveA
    xor     eax, eax
    mov     ecx, 34
    rep     stosq
    mov     rcx, g_ObjectiveW
    lea     rdx, g_ObjectiveA
    mov     r8d, 255
    call    WideToAscii
    test    eax, eax
    jz      @@no_objective
    lea     rcx, g_ObjectiveA
    call    ClassifyObjective
    mov     r14d, eax
    mov     rcx, r12
    lea     rdx, szObjHeader
    call    PrintA
    mov     rcx, r12
    lea     rdx, g_ObjectiveA
    call    PrintA
    mov     rcx, r12
    lea     rdx, szNewlineStr
    call    PrintA

    jmp @@dispatch_objective

@@no_objective:
    mov     rcx, r12
    lea     rdx, szErrNoArgs
    call    PrintA
    mov     r13d, 1
    jmp @@cleanup

@@skill_init_fail:
    mov     rcx, r12
    lea     rdx, szErrCreate
    call    PrintA
    mov     r13d, 1
    jmp @@cleanup

@@skill_reg_fail:
    mov     rcx, r12
    lea     rdx, szErrCreate
    call    PrintA
    mov     r13d, 1
    jmp @@cleanup

; ----------------------------------------------------------
; Phase 3: Dispatch based on classification (IC022)
; ----------------------------------------------------------
@@dispatch_objective:
    cmp     r14d, OBJ_GREETING
    je      @@handle_greeting
    cmp     r14d, OBJ_CAPABILITIES
    je      @@handle_capabilities
    cmp     r14d, OBJ_LIST_SKILLS
    je      @@handle_list_skills
    cmp     r14d, OBJ_WORKSPACE_AUDIT
    je      @@handle_workspace_audit
    cmp     r14d, OBJ_EXPLAIN_BUILD
    je      @@handle_explain_build
    cmp     r14d, OBJ_FIND_UNFINISHED
    je      @@handle_find_unfinished
    cmp     r14d, OBJ_REMEMBER
    je      @@handle_remember
    jmp     @@handle_unknown

@@handle_greeting:
    mov     rcx, r12
    lea     rdx, szGreetingResp
    call    PrintA
    jmp @@cleanup

@@handle_capabilities:
    mov     rcx, r12
    lea     rdx, szCapabilitiesResp
    call    PrintA
    jmp @@cleanup

@@handle_list_skills:
    mov     rcx, rbx                      ; pCtx
    call    Genesis_SkillEnumerate
    mov     r13d, eax
    jmp @@cleanup

@@handle_workspace_audit:
    mov     rcx, r12
    lea     rdx, szAuditHeader
    call    PrintA
    jmp @@cleanup

@@handle_explain_build:
    mov     rcx, r12
    lea     rdx, szBuildExplain
    call    PrintA
    jmp @@cleanup

@@handle_find_unfinished:
    mov     rcx, r12
    lea     rdx, szUnfinishedHeader
    call    PrintA
    jmp @@cleanup

@@handle_remember:
    mov     rcx, r12
    lea     rdx, szRememberResp
    call    PrintA
    jmp @@cleanup

@@handle_unknown:
    mov     rcx, r12
    lea     rdx, szUnknownResp
    call    PrintA
    jmp @@cleanup

@@cleanup:
    mov     rcx, r12
    lea     rdx, szMkDone
    call    PrintA

    mov     ecx, r13d
    call    ExitProcess

@@fail_create:
    mov     r13d, 1
    jmp     @@cleanup

mainCRTStartup ENDP

END

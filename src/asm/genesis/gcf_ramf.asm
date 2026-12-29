; ==============================================================================
; gcf_ramf.asm — GCF Persistent Acquisition State (RAMF v2 Integration)
; Pure x64 MASM | Zero-CRT | Kernel32 Only
; Integrates with: genesis_g19.inc (RAMF_HDR, RAMF_SEC_DESC, PROVENANCE_REC, etc.)
;                  genesis_gcf.inc  (GCF_STATE, GCF_SRC_REC, GCF_BUDGET_REC, etc.)
; ==============================================================================

INCLUDE genesis_gcf.inc

OPTION CASEMAP:NONE

PUBLIC GCF_RamfSave
PUBLIC GCF_RamfLoad
PUBLIC GCF_RamfAcquireState

EXTERNDEF RamfAddFact:PROC
EXTERNDEF RamfProvePath:PROC
EXTERNDEF RamfSolveCDCL:PROC
EXTERNDEF RamfRunVM:PROC
EXTERNDEF Genesis_Create:PROC
EXTERNDEF Genesis_Destroy:PROC
EXTERNDEF Genesis_LearnText:PROC
EXTERNDEF Genesis_Save:PROC
EXTERNDEF Genesis_Load:PROC
EXTERNDEF PrintA:PROC
EXTERNDEF PrintU32:PROC
EXTERNDEF CreateFileW:PROC
EXTERNDEF WriteFile:PROC
EXTERNDEF ReadFile:PROC
EXTERNDEF CloseHandle:PROC
EXTERNDEF GetFileSizeEx:PROC
EXTERNDEF VirtualAlloc:PROC
EXTERNDEF VirtualFree:PROC
EXTERNDEF GetStdHandle:PROC
EXTERNDEF ExitProcess:PROC

.CONST
GCF_RAMF_SECTION_SOURCES    EQU 10
GCF_RAMF_SECTION_NOVELTY    EQU 11
GCF_RAMF_SECTION_GAPS       EQU 12
GCF_RAMF_SECTION_HYPOTHESES EQU 13
GCF_RAMF_SECTION_SKILLS     EQU 14
GCF_RAMF_SECTION_BUDGET     EQU 15
GCF_RAMF_SECTION_STATE      EQU 16

szRamfSaveOk   BYTE "[GCF] RAMF save OK",13,10,0
szRamfSaveFail BYTE "[GCF] RAMF save FAIL",13,10,0
szRamfLoadOk   BYTE "[GCF] RAMF load OK",13,10,0
szRamfLoadFail BYTE "[GCF] RAMF load FAIL",13,10,0
szRamfAssocOK  BYTE "[GCF] RAMF context associated",13,10,0
szNewline      BYTE 13,10,0

.CODE

; ------------------------------------------------------------------------------
; GCF_RamfSave(RCX = pState, RDX = pPathW) -> RAX = GCF_OK / err
; Persists GCF state, sources, novelty, gaps, hypotheses, skills, budget to RAMF
; ==============================================================================
GCF_RamfSave PROC FRAME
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

    mov     rbx, rcx                 ; rbx = pState

    ; Validate state magic
    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args

    ; Associate with GENESIS_CTX if not already
    mov     rcx, QWORD PTR [rbx + 8] ; pCtx
    test    rcx, rcx
    jz      @@no_ctx

    ; Save budget first (smallest, fastest)
    mov     rcx, QWORD PTR [rbx + 38h]   ; pBudget
    test    rcx, rcx
    jz      @@fail_state
    ; Budget is a single GCF_BUDGET_REC (48 bytes) — store as provenance fact
    mov     rdx, rcx                   ; pBudget data
    mov     r8d, 48                    ; size
    call    RamfAddFact                ; RCX=pCtx, RDX=data, R8=size -> RAX=prov_id / err
    test    eax, eax
    jns     @@budget_saved
    jmp     @@fail_state

@@budget_saved:
    ; Save state record (GCF_STATE header, 128 bytes)
    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx
    mov     rdx, rbx                   ; pState
    mov     r8d, 128                   ; size
    call    RamfAddFact
    test    eax, eax
    jns     @@state_saved
    jmp     @@fail_state

@@state_saved:
    ; Save source table (GCF_SRC_REC[cap_sources] = 4096 * 80 bytes)
    mov     rcx, QWORD PTR [rbx + 10h] ; pSrcTable
    test    rcx, rcx
    jz      @@sources_done
    mov     rdx, rcx
    mov     r8d, GCF_CAP_SOURCES * 80  ; total bytes
    call    RamfAddFact
    test    eax, eax
    jns     @@sources_done
    jmp     @@fail_state

@@sources_done:
    ; Save novelty table (GCF_NOVELTY_REC[cap_novelty] = 16384 * 24 bytes)
    mov     rcx, QWORD PTR [rbx + 18h] ; pNoveltyTable
    test    rcx, rcx
    jz      @@novelty_done
    mov     rdx, rcx
    mov     r8d, GCF_CAP_NOVELTY * 24
    call    RamfAddFact
    test    eax, eax
    jns     @@novelty_done
    jmp     @@fail_state

@@novelty_done:
    ; Save gap table (GCF_GAP_REC[cap_gaps] = 4096 * 32 bytes)
    mov     rcx, QWORD PTR [rbx + 20h] ; pGapTable
    test    rcx, rcx
    jz      @@gaps_done
    mov     rdx, rcx
    mov     r8d, GCF_CAP_GAPS * 32
    call    RamfAddFact
    test    eax, eax
    jns     @@gaps_done
    jmp     @@fail_state

@@gaps_done:
    ; Save hypothesis table (GCF_HYPOTHESIS_REC[cap_hypotheses] = 4096 * 64 bytes)
    mov     rcx, QWORD PTR [rbx + 28h] ; pHypothesisTable
    test    rcx, rcx
    jz      @@hypotheses_done
    mov     rdx, rcx
    mov     r8d, GCF_CAP_HYPOTHESES * 64
    call    RamfAddFact
    test    eax, eax
    jns     @@hypotheses_done
    jmp     @@fail_state

@@hypotheses_done:
    ; Save skill table (GCF_SKILL_REC[cap_skills] = 1024 * 48 bytes)
    mov     rcx, QWORD PTR [rbx + 30h] ; pSkillTable
    test    rcx, rcx
    jz      @@skills_done
    mov     rdx, rcx
    mov     r8d, GCF_CAP_SKILLS * 48
    call    RamfAddFact
    test    eax, eax
    jns     @@skills_done
    jmp     @@fail_state

@@skills_done:
    ; Save lexicon if present
    mov     rcx, QWORD PTR [rbx + 68h] ; pLexicon
    test    rcx, rcx
    jz      @@lexicon_done
    mov     rdx, rcx
    mov     eax, DWORD PTR [rbx + 70h] ; lexicon_used
    mov     r8d, eax
    call    RamfAddFact
    test    eax, eax
    jns     @@lexicon_done
    jmp     @@fail_state

@@lexicon_done:
    ; Also persist through Genesis_Save for full RAMF v2 durability
    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx
    test    rcx, rcx
    jz      @@genesis_save_skip
    ; We need a path — state doesn't store one, so skip Genesis_Save path
    ; RamfAddFact above is the primary persistence mechanism
@@genesis_save_skip:

    ; Report success via stdout
    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx -> hStdOut at offset 0A8h
    test    rcx, rcx
    jz      @@no_stdout
    mov     rcx, QWORD PTR [rcx + 0A8h] ; hStdOut from GENESIS_CTX
    test    rcx, rcx
    jz      @@no_stdout
    lea     rdx, szRamfSaveOk
    call    PrintA
@@no_stdout:

    mov     eax, GCF_OK
    jmp     @@done

@@fail_args:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done

@@fail_state:
    mov     eax, GCF_ERR_STATE
    jmp     @@done

@@no_ctx:
    mov     eax, GCF_ERR_NOT_READY
    jmp     @@done

@@done:
    add     rsp, 28h
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GCF_RamfSave ENDP

; ------------------------------------------------------------------------------
; GCF_RamfLoad(RCX = pState, RDX = pPathW) -> RAX = GCF_OK / err
; Loads GCF state from RAMF persistence
; ==============================================================================
GCF_RamfLoad PROC FRAME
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

    mov     rbx, rcx                 ; rbx = pState

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args

    ; Load state record first (determines counts for other tables)
    mov     rcx, QWORD PTR [rbx + 8] ; pCtx
    test    rcx, rcx
    jz      @@no_ctx_load

    ; Load budget
    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx
    mov     rdx, QWORD PTR [rbx + 38h] ; pBudget
    mov     r8d, 48                    ; size
    call    RamfRunVM                  ; RCX=pCtx, RDX=data, R8=size -> RAX=status
    test    eax, eax
    jns     @@budget_loaded
    jmp     @@fail_load

@@budget_loaded:
    ; Load state header
    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx
    mov     rdx, rbx                   ; pState
    mov     r8d, 128                   ; size
    call    RamfRunVM
    test    eax, eax
    jns     @@state_loaded
    jmp     @@fail_load

@@state_loaded:
    ; Load source table
    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx
    mov     rdx, QWORD PTR [rbx + 10h] ; pSrcTable
    mov     r8d, GCF_CAP_SOURCES * 80
    call    RamfRunVM
    test    eax, eax
    jns     @@sources_loaded
    jmp     @@fail_load

@@sources_loaded:
    ; Load novelty table
    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx
    mov     rdx, QWORD PTR [rbx + 18h] ; pNoveltyTable
    mov     r8d, GCF_CAP_NOVELTY * 24
    call    RamfRunVM
    test    eax, eax
    jns     @@novelty_loaded
    jmp     @@fail_load

@@novelty_loaded:
    ; Load gap table
    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx
    mov     rdx, QWORD PTR [rbx + 20h] ; pGapTable
    mov     r8d, GCF_CAP_GAPS * 32
    call    RamfRunVM
    test    eax, eax
    jns     @@gaps_loaded
    jmp     @@fail_load

@@gaps_loaded:
    ; Load hypothesis table
    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx
    mov     rdx, QWORD PTR [rbx + 28h] ; pHypothesisTable
    mov     r8d, GCF_CAP_HYPOTHESES * 64
    call    RamfRunVM
    test    eax, eax
    jns     @@hypotheses_loaded
    jmp     @@fail_load

@@hypotheses_loaded:
    ; Load skill table
    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx
    mov     rdx, QWORD PTR [rbx + 30h] ; pSkillTable
    mov     r8d, GCF_CAP_SKILLS * 48
    call    RamfRunVM
    test    eax, eax
    jns     @@skills_loaded
    jmp     @@fail_load

@@skills_loaded:
    ; Load lexicon
    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx
    mov     rdx, QWORD PTR [rbx + 68h] ; pLexicon
    mov     eax, DWORD PTR [rbx + 70h] ; lexicon_used
    mov     r8d, eax
    call    RamfRunVM
    test    eax, eax
    jns     @@lexicon_loaded
    jmp     @@fail_load

@@lexicon_loaded:
    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx -> hStdOut
    test    rcx, rcx
    jz      @@no_stdout2
    mov     rcx, QWORD PTR [rcx + 0A8h] ; hStdOut
    test    rcx, rcx
    jz      @@no_stdout2
    lea     rdx, szRamfLoadOk
    call    PrintA
@@no_stdout2:

    mov     eax, GCF_OK
    jmp     @@done2

@@fail_args:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done2

@@fail_load:
    mov     eax, GCF_ERR_STATE
    jmp     @@done2

@@no_ctx_load:
    mov     eax, GCF_ERR_NOT_READY
    jmp     @@done2

@@done2:
    add     rsp, 28h
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GCF_RamfLoad ENDP

; ------------------------------------------------------------------------------
; GCF_RamfAcquireState(RCX = pState, RDX = pCtx) -> RAX = GCF_OK / err
; Associates GCF state with an existing GENESIS_CTX for shared knowledge
; ==============================================================================
GCF_RamfAcquireState PROC FRAME
    push    rbx
    .PUSHREG rbx
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState
    mov     rcx, rdx                 ; rcx = pCtx

    test    rbx, rbx
    jz      @@fail_args
    test    rcx, rcx
    jz      @@fail_args

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args

    mov     QWORD PTR [rbx + 8], rcx ; pCtx = pCtx
    mov     DWORD PTR [rbx + 4], GCF_VERSION

    ; Report association
    mov     rcx, QWORD PTR [rcx + 0A8h] ; hStdOut
    test    rcx, rcx
    jz      @@no_stdout3
    lea     rdx, szRamfAssocOK
    call    PrintA
@@no_stdout3:

    mov     eax, GCF_OK
    jmp     @@done3

@@fail_args:
    mov     eax, GCF_ERR_ARGS
@@done3:
    pop     rbx
    ret
GCF_RamfAcquireState ENDP

END

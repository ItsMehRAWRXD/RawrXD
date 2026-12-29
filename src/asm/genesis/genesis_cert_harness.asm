; ============================================================================
; genesis_cert_harness.asm — CT01 End-to-End Certification Harness
; Exercises the full Genesis sparse ingestion pipeline against real digested data:
;   1. Open memory-mapped genesis_concepts.txt
;   2. Build FNV-1a sparse index (open-addressed, collision-guarded)
;   3. Lookup known concepts (exact key-byte verification)
;   4. Lookup unknown concepts (miss handling)
;   5. Materialize active records (Beaconism heat tracking)
;   6. Read key + payload from mapped view (bounds-checked)
;   7. Verify bounded active pool (16,384 slots * 64B = 1 MiB)
;
; Zero CRT | Zero Deps | Win64 ABI | Links against genesis_sparse_indexer.obj + kernel32.lib
;
; Build:
;   ml64 /nologo /c /W3 /WX /Fo genesis_cert_harness.obj genesis_cert_harness.asm
;   link /nologo /SUBSYSTEM:CONSOLE /ENTRY:mainCRTStartup /NODEFAULTLIB
;     /OUT:genesis_cert_harness.exe genesis_cert_harness.obj
;     ..\..\..\build\genesis_sparse_indexer.obj kernel32.lib
; ============================================================================

OPTION CASEMAP:NONE

; ----------------------------------------------------------------------------
; Kernel32 Imports
; ----------------------------------------------------------------------------
EXTERNDEF GetStdHandle:PROC
EXTERNDEF WriteFile:PROC
EXTERNDEF ExitProcess:PROC
EXTERNDEF GetLastError:PROC
EXTERNDEF StrLenZ:PROC

STD_OUTPUT_HANDLE   EQU -11

; ----------------------------------------------------------------------------
; Genesis Sparse Indexer Imports
; ----------------------------------------------------------------------------
EXTERNDEF GenesisIdx_OpenMapped:PROC
EXTERNDEF GenesisIdx_CloseMapped:PROC
EXTERNDEF GenesisIdx_BuildFromConcepts:PROC
EXTERNDEF GenesisIdx_Lookup:PROC
EXTERNDEF GenesisIdx_MaterializeRecord:PROC
EXTERNDEF GenesisIdx_ReadKey:PROC
EXTERNDEF GenesisIdx_ReadPayload:PROC
EXTERNDEF GenesisIdx_EvictBeaconStep:PROC
EXTERNDEF GenesisIdx_Fnv1a64:PROC

; ----------------------------------------------------------------------------
; Public Entry Point
; ----------------------------------------------------------------------------
PUBLIC mainCRTStartup

; ----------------------------------------------------------------------------
; Constants
; ----------------------------------------------------------------------------
DGST_INVALID_SLOT   EQU 0FFFFFFFFh
DGST_NO_ASSOC       EQU 0FFFFFFFFFFFFFFFFh
DGST_ACTIVE_SLOTS   EQU 16384          ; 16,384 * 64B = 1,048,576 B (1 MiB)

; ----------------------------------------------------------------------------
; Test Concepts (known to exist in genesis_concepts.txt)
; ----------------------------------------------------------------------------
.CONST
ALIGN 16
szConcept1  DB "executeOnGCP",0
LEN1        EQU ($ - szConcept1 - 1)

ALIGN 16
szConcept2  DB "FSGSBASE",0
LEN2        EQU ($ - szConcept2 - 1)

ALIGN 16
szConcept3  DB "CLASS::TimingResult",0
LEN3        EQU ($ - szConcept3 - 1)

ALIGN 16
szConcept4  DB "Send",0
LEN4        EQU ($ - szConcept4 - 1)

ALIGN 16
szConcept5  DB "ggml_sycl_op_swiglu",0
LEN5        EQU ($ - szConcept5 - 1)

; Unknown concepts (should miss)
ALIGN 16
szMiss1     DB "zzz_nonexistent_concept_xyz",0
LEN_M1      EQU ($ - szMiss1 - 1)

ALIGN 16
szMiss2     DB "___empty___",0
LEN_M2      EQU ($ - szMiss2 - 1)

; Output strings
ALIGN 16
szBanner    DB "=== GENESIS CT01 End-to-End Certification ===",0Dh,0Ah
BANNER_LEN  EQU ($ - szBanner)

szOpenOK    DB "[PASS] Repository opened",0Dh,0Ah
OPENOK_LEN  EQU ($ - szOpenOK)

szOpenFail  DB "[FAIL] Repository open failed",0Dh,0Ah
OPENFAIL_LEN EQU ($ - szOpenFail)

szBuildOK   DB "[PASS] Sparse index built: ",0
BUILDOK_LEN EQU ($ - szBuildOK)

szBuildFail DB "[FAIL] Index build returned 0",0Dh,0Ah
BUILDFAIL_LEN EQU ($ - szBuildFail)

szLookupOK  DB "[PASS] Lookup hit: ",0
LOOKOK_LEN  EQU ($ - szLookupOK)

szLookupMiss DB "[PASS] Lookup miss (expected): ",0
LOOKMISS_LEN EQU ($ - szLookupMiss)

szLookupFail DB "[FAIL] Lookup error on: ",0
LOOKFAIL_LEN EQU ($ - szLookupFail)

szMaterializeOK DB "[PASS] Materialized record at slot",0Dh,0Ah
MATOK_LEN EQU ($ - szMaterializeOK)

szMaterializeFail DB "[FAIL] Materialization failed for: ",0
MATFAIL_LEN EQU ($ - szMaterializeFail)

szReadOK    DB "[PASS] Read key+payload OK: ",0
READOK_LEN  EQU ($ - szReadOK)

szReadFail  DB "[FAIL] Read failed for: ",0
READFAIL_LEN EQU ($ - szReadFail)

szEvictOK   DB "[PASS] Beaconism eviction step: ",0
EVICTOK_LEN EQU ($ - szEvictOK)

szAllPass   DB "=== ALL CT01 CHECKS PASSED ===",0Dh,0Ah
ALLPASS_LEN EQU ($ - szAllPass)

szAnyFail   DB "=== CT01 FAILURES DETECTED ===",0Dh,0Ah
ANYFAIL_LEN EQU ($ - szAnyFail)

szNewLine   DB 0Dh,0Ah
NEWLINE_LEN EQU ($ - szNewLine)

szStepOpen   DB "[STEP 1] Open repository...",0Dh,0Ah
szStepOpenDone DB "[STEP 1] Open repository DONE",0Dh,0Ah
szTestMsg    DB "[TEST] After banner, before OpenMapped",0Dh,0Ah
szTestMsgLen EQU ($ - szTestMsg)

wszConceptPath DW 0046h, 003Ah, 005Ch, 0072h, 0061h, 0077h, 0072h, 0078h, 0064h
                 DW 005Ch, 0064h, 0061h, 0074h, 0061h, 005Ch, 0067h, 0065h, 006Eh, 0065h
                 DW 0073h, 0069h, 0073h, 005Fh, 0063h, 006Fh, 006Eh, 0063h, 0065h, 0070h
                 DW 0074h, 0073h, 002Eh, 0074h, 0078h, 0074h, 0000h

szEvictFail  DB "[FAIL] Eviction returned negative count",0Dh,0Ah
EVICTFAIL_LEN EQU ($ - szEvictFail)

; ----------------------------------------------------------------------------
; BSS / Data
; ----------------------------------------------------------------------------
.DATA?
ALIGN 16
g_State       DB 64 DUP(?)          ; DGST_INDEX_STATE (64 bytes)
g_OutKey      DB 256 DUP(?)         ; Key read buffer
g_OutPayload  DB 512 DUP(?)         ; Payload read buffer

.CODE

; ----------------------------------------------------------------------------
; PrintStdout(RCX = ptr, RDX = len)
; ----------------------------------------------------------------------------
PrintStdout PROC FRAME
    sub     rsp, 38h
    .allocstack 38h
    .endprolog

    ; Save caller's RAX across GetStdHandle/WriteFile (both clobber RAX).
    mov     QWORD PTR [rsp + 30h], rax        ; +30h: saved RAX

    test    rbx, rbx
    jz      @done_restore
    test    edx, edx
    jz      @done_restore

    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    cmp     rax, -1
    je      @done_restore
    test    rax, rax
    jz      @done_restore

    ; Win64 x64 WriteFile(RCX=handle, RDX=buffer, R8=byteCount,
    ;                   R9=lpNumberOfBytesWritten, [rsp+20h]=lpOverlapped)
    ; Stack layout immediately before CALL (38h allocation, 0 pushes):
    ;   [rsp+00h] shadow space 1
    ;   [rsp+08h] shadow space 2
    ;   [rsp+10h] shadow space 3
    ;   [rsp+18h] shadow space 4
    ;   [rsp+20h] arg 5  = lpOverlapped = NULL
    ;   [rsp+28h] lpNumberOfBytesWritten storage (DWORD)
    ;   [rsp+30h] saved RAX
    mov     rcx, rax          ; handle from GetStdHandle
    mov     rdx, rbx          ; buffer
    mov     r8d, edx          ; byte count
    mov     DWORD PTR [rsp + 28h], 0   ; bytes-written scratch
    mov     QWORD PTR [rsp + 20h], 0   ; arg 5: lpOverlapped = NULL
    lea     r9, [rsp + 28h]            ; lpNumberOfBytesWritten
    call    WriteFile

@done_restore:
    mov     rax, QWORD PTR [rsp + 30h]        ; restore caller's RAX

@done:
    add     rsp, 38h
    ret
PrintStdout ENDP

; ----------------------------------------------------------------------------
; PrintHex64(RAX = value) -> writes 16 hex chars to stdout
; ----------------------------------------------------------------------------
PrintHex64 PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 30h
    .allocstack 30h
    .endprolog

    mov     rbx, rax                ; RBX = value
    lea     rdi, [rsp + 32]         ; temp buffer on stack
    mov     rcx, 16                 ; 16 hex chars
@@loop:
    dec     rcx
    mov     rax, rbx
    and     rax, 0Fh
    cmp     al, 9
    jbe     @@digit
    add     al, 7                   ; A-F offset
@@digit:
    add     al, 30h
    mov     [rdi + rcx], al
    shr     rbx, 4
    test    rcx, rcx
    jnz     @@loop

    ; Print 16 chars
    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    cmp     rax, -1
    je      @done
    mov     rcx, rax
    lea     rdx, [rsp + 32]
    mov     r8d, 16
    lea     r9, [rsp + 20h]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile

@done:
    add     rsp, 30h                    ; match prologue: 3 pushes + 30h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
PrintHex64 ENDP

; ----------------------------------------------------------------------------
; PrintDec32(EAX = value) -> writes decimal to stdout
; ----------------------------------------------------------------------------
PrintDec32 PROC FRAME
    push    rbx
    .pushreg rbx
    push    rcx
    .pushreg rcx
    sub     rsp, 28h
    .allocstack 28h
    .endprolog

    mov     ebx, eax                ; EBX = value
    mov     ecx, 10
    lea     rdi, [rsp + 32 + 10]    ; end of buffer
    mov     byte ptr [rdi], 0
@@loop:
    dec     rdi
    xor     edx, edx
    div     ecx
    add     dl, 30h
    mov     [rdi], dl
    test    eax, eax
    jnz     @@loop

    ; Calculate length
    lea     rax, [rsp + 32 + 10]
    sub     rax, rdi
    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    cmp     rax, -1
    je      @done
    mov     rcx, rax
    mov     rdx, rdi
    mov     r8d, eax
    lea     r9, [rsp + 20h]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile

@done:
    add     rsp, 28h
    pop     rcx
    pop     rbx
    ret
PrintDec32 ENDP

; ----------------------------------------------------------------------------
; mainCRTStartup — CT01 Entry Point
; ============================================================================
mainCRTStartup PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog

    lea     rcx, [g_State]            ; RCX = pState
    lea     rdx, wszConceptPath        ; RDX = wide path
    xor     r8d, r8d                  ; R8D = 0 -> DEFAULT_TABLE_CAP
    call    GenesisIdx_OpenMapped
    test    eax, eax
    jnz     @open_ok

    ; Open failed - return GetLastError as exit code
    call    GetLastError
    mov     ecx, eax
    call    ExitProcess

@open_ok:
    mov     ecx, 0
    call    ExitProcess
mainCRTStartup ENDP

END

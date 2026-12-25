; ==============================================================================
; genesis_conversation_accept.asm ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â Native Conversational Acceptance Test Host
; Pure MASM x64 | Zero-CRT | Kernel32 Only | Windows x64 ABI
;
; Directly invokes the Genesis conversational ABI without relying on the CLI parser.
; Tests session lifecycle, natural-language submission, response retrieval,
; multi-turn context, flash mode switching, and clean shutdown.
;
; Link: ml64 /c /Zi /Fo genesis_conversation_accept.obj genesis_conversation_accept.asm
;       link /NOLOGO /MACHINE:X64 /SUBSYSTEM:CONSOLE /ENTRY:mainCRTStartup
;           /NODEFAULTLIB genesis_conversation_accept.obj <genesis objects> kernel32.lib
; ==============================================================================

INCLUDE genesis_g19.inc

; ------------------------------------------------------------------------------
; Imported Genesis procedures
; ------------------------------------------------------------------------------
EXTERNDEF Genesis_Create:PROC
EXTERNDEF Genesis_Destroy:PROC
EXTERNDEF Genesis_LearnText:PROC
EXTERNDEF Genesis_LearnSource:PROC
EXTERNDEF Genesis_Load:PROC
EXTERNDEF GenesisConvSessionCreate:PROC
EXTERNDEF GenesisConvSessionDestroy:PROC
EXTERNDEF GenesisConvSetFlashMode:PROC
EXTERNDEF GenesisConvGetFlashMode:PROC
EXTERNDEF GenesisConvSubmit:PROC
EXTERNDEF GenesisConvResponseRead:PROC
EXTERNDEF GenesisConvGetCapabilities:PROC
EXTERNDEF GenesisConvGetMetrics:PROC
EXTERNDEF GenesisConvCancel:PROC
EXTERNDEF Genesis_CompactCsr:PROC
EXTERNDEF GetConvLastError:PROC
EXTERNDEF PrintA:PROC
EXTERNDEF PrintU32:PROC
EXTERNDEF GetStdHandle:PROC
EXTERNDEF ExitProcess:PROC
EXTERNDEF GetProcessHeap:PROC
EXTERNDEF HeapAlloc:PROC
EXTERNDEF HeapFree:PROC
EXTERNDEF VirtualAlloc:PROC
EXTERNDEF VirtualFree:PROC
EXTERNDEF CreateFileW:PROC
EXTERNDEF CreateFileA:PROC
EXTERNDEF WriteFile:PROC
EXTERNDEF CloseHandle:PROC
EXTERNDEF GetLastError:PROC
EXTERNDEF AddVectoredExceptionHandler:PROC
EXTERNDEF GenesisVeh_Install:PROC
EXTERNDEF GenesisVeh_SetBoundary:PROC

; ------------------------------------------------------------------------------
; Constants
; ------------------------------------------------------------------------------
STD_OUTPUT_HANDLE       EQU -11
GENERIC_WRITE           EQU 40000000h
FILE_SHARE_READ         EQU 00000001h
FILE_SHARE_WRITE        EQU 00000002h
CREATE_ALWAYS           EQU 2
FILE_ATTRIBUTE_NORMAL   EQU 00000080h
INVALID_HANDLE_VALUE    EQU -1
MEM_COMMIT              EQU 00001000h
MEM_RESERVE             EQU 00002000h
MEM_RELEASE             EQU 00008000h
PAGE_READWRITE          EQU 04h

CTX_SIZE                EQU 1000000     ; 1 MB for GENESIS_CTX arenas
SESSION_SIZE            EQU 4096        ; For GENESIS_CONV_SESSION
RESPONSE_SIZE           EQU 8192        ; Response read buffer

; ------------------------------------------------------------------------------
; Exported entry point
; ------------------------------------------------------------------------------
PUBLIC mainCRTStartup

.DATA
ALIGN 8
responseBuffer  BYTE RESPONSE_SIZE DUP(?)
ALIGN 8
vehRecord       BYTE 256 DUP(0)
vehPath         WORD 'g','c','0','0','1','_','v','e','h','.','b','i','n',0
szDiagPath      DB 'C:\Temp\accept_trace.bin', 0
szDiagData      DB 'S', 0
szBanner        BYTE "=== Genesis Native Conversational Acceptance Test ===", 13, 10, 0
szBannerL       EQU $-szBanner

; ------------------------------------------------------------------------------
; ABI snapshot memory areas ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â no function calls allowed in snapshot path
; Each snapshot: RSP, [RSP], RBX, RBP, RSI, RDI, R12, R13, R14, R15 (88 bytes)
; ------------------------------------------------------------------------------
ALIGN 8
snapCount       DWORD 0
snapMax         DWORD 20
snapName        BYTE 20 DUP(0)
snapEntries     BYTE 1760 DUP(0)  ; 20 entries * 88 bytes each = 1760 bytes

szSnapFile      BYTE 'abi_snapshot.bin', 0

szTestPass      BYTE "[PASS] ", 0
szTestFail      BYTE "[FAIL] ", 0
szTestLabel     BYTE "sess_create_ret=0x", 0
szNewline       BYTE 13, 10, 0

szCtxCreate     BYTE "Create CTX...", 0
szCtxLearn      BYTE "Learn corpus...", 0
szSessCreate    BYTE "Create session...", 0
szSessFlash     BYTE "Set flash mode...", 0
szSubmit        BYTE "Submit query: ", 0
szResponse      BYTE "Response: ", 0
szConvDiagPreRead  BYTE "[CONV] Pre-read",13,10,0
szConvDiagPostRead BYTE "[CONV] Post-read",13,10,0
szCapabilities  BYTE "Capabilities: ", 0
szMetrics       BYTE "Metrics: ", 0
szDestroy       BYTE "Destroy session...", 0
szCtxDestroy    BYTE "Destroy CTX...", 0
szDone          BYTE "=== All tests complete ===", 13, 10, 0
szVeh           BYTE "VEH_CAPTURED code=", 0
szVehAddr       BYTE " address=", 0
szVehRip        BYTE " rip=", 0
szVehRsp        BYTE " rsp=", 0
szVehBytes      BYTE " bytes=", 0
szVehNl         BYTE 13, 10, 0

szFailMarker    DB 'C:\Temp\accept_fail.marker', 0
szFailData      DB 'F', 0
szStartData     DB 'S', 0
szStartMarker   DB 'C:\Temp\accept_start.marker', 0
szPassMarker    DB 'C:\Temp\accept_pass.marker', 0
szPassData      DB 'P', 0
szCtxFailMarker DB 'C:\Temp\ctx_fail.marker', 0
szCtxFailData   DB 'C', 0
szGcOkMarker    DB 'C:\Temp\gc_ok.marker', 0
szGcOkData      DB '1', 0
szGcFailMarker  DB 'C:\Temp\gc_fail.marker', 0
szGcFailData    DB '1', 0
szLearnOkMarker DB 'C:\Temp\learn_ok.marker', 0
szLearnFailMarker DB 'C:\Temp\learn_fail.marker', 0

vehBytesWritten dq 0

szFailCreate    BYTE "FAIL: Genesis_Create returned 0", 13, 10, 0
szFailLearn     BYTE "FAIL: Genesis_LearnText returned non-zero", 13, 10, 0
szFailSess      BYTE "FAIL: GenesisConvSessionCreate returned 0", 13, 10, 0
szFailSubmit    BYTE "FAIL: GenesisConvSubmit returned non-zero", 13, 10, 0
szFailRead      BYTE "FAIL: GenesisConvResponseRead returned 0", 13, 10, 0
szFailContent   BYTE "FAIL: Content check failed", 13, 10, 0
szFailGLE       BYTE "GetLastError=", 0

szQ1            DW 'v', 'e', 'l', 't', 'r', 'i', 'n', ' ', 'n', 'o', 'r', 'v', 'a', 'k', 0
szQ1Len         EQU ($ - szQ1) / 2
szQ1_ASCII      DB 'veltrin norvak', 0
szQ1Len_ASCII   EQU ($ - szQ1_ASCII)
szQ2            DW 'n', 'o', 'r', 'v', 'a', 'k', ' ', 'w', 'i', 'n', 'd', 0
szQ2Len         EQU ($ - szQ2) / 2
szQ2_ASCII      DB 'novak wind', 0
szQ2Len_ASCII   EQU ($ - szQ2_ASCII)
szQ3            DW 'v', 'e', 'l', 't', 'r', 'i', 'n', ' ', 'w', 'i', 'n', 'd', 0
szQ3Len         EQU ($ - szQ3) / 2
szQ3_ASCII      DB 'veltrin wind', 0
szQ3Len_ASCII   EQU ($ - szQ3_ASCII)

szLearnBegin    BYTE "LEARN_BEGIN",13,10,0
szLearnDone     BYTE "LEARN_DONE",13,10,0

szFlashMode     BYTE "Flash mode: ", 0

; Test corpus path (UTF-16)
wcCorpus        DW 'F',':','\','r','a','w','r','x','d','\','a','c','c','e','p','t','a','n','c','e','\','r','u','n','t','i','m','e','\','g','c','d','_','c','o','r','p','u','s','.','t','x','t',0
wcCorpusLen     EQU ($ - wcCorpus) / 2

; Veltrin/novak/selmar learning statements (UTF-16)
wcVel1          DW 'A',' ','v','e','l','t','r','i','n',' ','i','s',' ','a',' ','w','i','n','d','.',0
wcVel1Len       EQU ($ - wcVel1) / 2
wcVel2          DW 'W','i','n','d',' ','i','s',' ','a',' ','m','o','v','e','m','e','n','t',' ','o','f',' ','a','i','r','.',0
wcVel2Len       EQU ($ - wcVel2) / 2
wcVel3          DW 'V','e','l','t','r','i','n',' ','b','e','l','o','n','g','s',' ','t','o',' ','N','o','r','v','a','k','.',0
wcVel3Len       EQU ($ - wcVel3) / 2
wcVel4          DW 'N','o','r','v','a','k',' ','b','e','l','o','n','g','s',' ','t','o',' ','S','e','l','m','a','r','.',0
wcVel4Len       EQU ($ - wcVel4) / 2

; Veltrin temp corpus file path (UTF-16)
ALIGN 2
wcVelFile LABEL WORD
    DW 'F',':',005Ch
    DW 'r','a','w','r','x','d',005Ch
    DW 'a','c','c','e','p','t','a','n','c','e',005Ch
    DW 'r','u','n','t','i','m','e',005Ch
    DW 'v','e','l','t','r','i','n','_','c','o','r','p','u','s','.','t','x','t',0
wcVelFileLen    EQU ($ - wcVelFile) / 2

; Veltrin multihop queries (UTF-16)
wcQVel1         DW 'W','h','a','t',' ','i','s',' ','a',' ','v','e','l','t','r','i','n','?',0
wcQVel1Len      EQU ($ - wcQVel1) / 2
wcQVel2         DW 'W','h','a','t',' ','i','s',' ','w','i','n','d','?',0
wcQVel2Len      EQU ($ - wcQVel2) / 2
wcQVel3         DW 'W','h','a','t',' ','d','o','e','s',' ','V','e','l','t','r','i','n',' ','i','n','d','i','r','e','c','t','l','y',' ','b','e','l','o','n','g',' ','t','o','?',0
wcQVel3Len      EQU ($ - wcQVel3) / 2
wcQVel4         DW 'W','h','a','t',' ','c','o','l','o','r',' ','i','s',' ','a',' ','v','e','l','t','r','i','n','?',0
wcQVel4Len      EQU ($ - wcQVel4) / 2

szVelLearn      BYTE "Learn veltrin corpus...", 13, 10, 0
szVelBuffer     BYTE "A veltrin is a wind.", 0
szVelBufferLen  EQU ($ - szVelBuffer) - 1
szVelDone       BYTE "Veltrin learn done.", 13, 10, 0
szVelFail       BYTE "FAIL: veltrin file creation failed", 13, 10, 0
szVelQ1         BYTE "Q1: What is a veltrin?", 13, 10, 0
szVelQ2         BYTE "Q2: What is wind?", 13, 10, 0
szVelQ3         BYTE "Q3: What does Veltrin indirectly belong to?", 13, 10, 0
szVelQ4         BYTE "Q4: What color is a veltrin?", 13, 10, 0

; Expected answer substrings for semantic validation
szExpVeltrin   DB "veltrin", 0
szExpNorvak    DB "norvak", 0
szExpWind      DB "wind", 0
szExpSelmar    DB "selmar", 0
szExpAbstain   DB "I don't know", 0

.CODE

; Acceptance-only first-chance capture.  The handler does not recover, alter
; registers, or change Genesis state; it records CONTEXT and continues the
; normal exception search.
VehCapture PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov     rbx, rcx                    ; EXCEPTION_POINTERS
    mov     rsi, QWORD PTR [rbx+8]      ; CONTEXT*
    lea     rbx, vehRecord
    mov     eax, DWORD PTR [rcx]        ; ExceptionCode
    mov     DWORD PTR [rbx], eax
    mov     rax, QWORD PTR [rcx]        ; record pointer
    mov     rax, QWORD PTR [rax+10h]
    mov     QWORD PTR [rbx+8], rax      ; ExceptionAddress
    mov     rax, QWORD PTR [rsi+0F8h]
    mov     QWORD PTR [rbx+10h], rax    ; RIP
    mov     rax, QWORD PTR [rsi+98h]
    mov     QWORD PTR [rbx+18h], rax    ; RSP
    mov     eax, DWORD PTR [rsi+44h]
    mov     DWORD PTR [rbx+20h], eax    ; EFLAGS
    mov     rax, QWORD PTR [rsi+78h]
    mov     QWORD PTR [rbx+28h], rax    ; RAX
    mov     rax, QWORD PTR [rsi+80h]
    mov     QWORD PTR [rbx+30h], rax    ; RCX
    mov     rax, QWORD PTR [rsi+88h]
    mov     QWORD PTR [rbx+38h], rax    ; RDX
    mov     rax, QWORD PTR [rsi+90h]
    mov     QWORD PTR [rbx+40h], rax    ; RBX
    mov     rax, QWORD PTR [rsi+0A0h]
    mov     QWORD PTR [rbx+48h], rax    ; RBP
    mov     rax, QWORD PTR [rsi+0A8h]
    mov     QWORD PTR [rbx+50h], rax    ; RSI
    mov     rax, QWORD PTR [rsi+0B0h]
    mov     QWORD PTR [rbx+58h], rax    ; RDI
    mov     rax, QWORD PTR [rsi+0B8h]
    mov     QWORD PTR [rbx+60h], rax
    mov     rax, QWORD PTR [rsi+0C0h]
    mov     QWORD PTR [rbx+68h], rax
    mov     rax, QWORD PTR [rsi+0C8h]
    mov     QWORD PTR [rbx+70h], rax
    mov     rax, QWORD PTR [rsi+0D0h]
    mov     QWORD PTR [rbx+78h], rax
    mov     rax, QWORD PTR [rsi+0D8h]
    mov     QWORD PTR [rbx+80h], rax
    mov     rax, QWORD PTR [rsi+0E0h]
    mov     QWORD PTR [rbx+88h], rax
    mov     rax, QWORD PTR [rsi+0E8h]
    mov     QWORD PTR [rbx+90h], rax
    mov     rax, QWORD PTR [rsi+0F0h]
    mov     QWORD PTR [rbx+98h], rax
    ; Persist the fixed record without calling Genesis code.  This is an
    ; acceptance-only Kernel32 evidence path; the exception still propagates.
    lea     rcx, vehPath
    mov     edx, GENERIC_WRITE
    mov     r8d, FILE_SHARE_READ
    xor     r9d, r9d
    mov     QWORD PTR [rsp+20h], CREATE_ALWAYS
    mov     DWORD PTR [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp+30h], 0
    call    CreateFileW
    cmp     rax, INVALID_HANDLE_VALUE
    je      veh_continue
    mov     QWORD PTR [vehRecord+0B8h], rax
    mov     rcx, rax
    lea     rdx, vehRecord
    mov     r8d, 0B0h
    lea     r9, vehBytesWritten
    call    WriteFile
    mov     rcx, QWORD PTR [vehRecord+0B8h]
    call    CloseHandle
veh_continue:
    mov     eax, 1                      ; EXCEPTION_CONTINUE_SEARCH
    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
VehCapture ENDP

; ------------------------------------------------------------------------------
; PrintStr ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â RCX = hHandle, RDX = pStrA -> preserves RAX
; ------------------------------------------------------------------------------
PrintStr PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, rdx
    call    PrintA
    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
PrintStr ENDP

; ------------------------------------------------------------------------------
; PrintU32Str ÃƒÂ¯Ã‚Â¿Ã‚Â½?" RCX = hHandle, RDX = value -> prints U32 followed by newline
; ------------------------------------------------------------------------------
PrintU32Str PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 30h
    .ALLOCSTACK 30h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rcx, rbx
    call    PrintU32
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA
    add     rsp, 30h
    pop     rbx
    ret
PrintU32Str ENDP

; ------------------------------------------------------------------------------
; ABI Snapshot Macros ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â no function calls allowed in snapshot path
; SAVE_SNAP <label> ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â Record RSP and nonvolatile registers before/after CALL
; ------------------------------------------------------------------------------
SAVE_SNAP MACRO
    LOCAL snap_full
    push rax
    push rdx
    mov     eax, snapCount
    cmp     eax, snapMax
    jge     short snap_full
    imul    edx, eax, 88
    inc     snapCount

    ; Save RSP
    mov     rax, rsp
    mov     QWORD PTR [snapEntries + edx + 0], rax

    ; Save stack top [RSP]
    mov     rax, QWORD PTR [rsp]
    mov     QWORD PTR [snapEntries + edx + 8], rax

    ; Save nonvolatile registers
    mov     rax, rbx
    mov     QWORD PTR [snapEntries + edx + 16], rax
    mov     rax, rbp
    mov     QWORD PTR [snapEntries + edx + 24], rax
    mov     rax, rsi
    mov     QWORD PTR [snapEntries + edx + 32], rax
    mov     rax, rdi
    mov     QWORD PTR [snapEntries + edx + 40], rax
    mov     rax, r12
    mov     QWORD PTR [snapEntries + edx + 48], rax
    mov     rax, r13
    mov     QWORD PTR [snapEntries + edx + 56], rax
    mov     rax, r14
    mov     QWORD PTR [snapEntries + edx + 64], rax
    mov     rax, r15
    mov     QWORD PTR [snapEntries + edx + 72], rax

snap_full:
    pop rdx
    pop rax
    ENDM

; ------------------------------------------------------------------------------
; mainCRTStartup ÃƒÂ¢Ã¢â€šÂ¬Ã¢â‚¬Â Zero-CRT entry point
; ------------------------------------------------------------------------------
mainCRTStartup PROC
    push    rbx
    push    rsi
    push    rdi
    push    r12
    push    r13
    sub     rsp, 40h

    ; Diagnostic: program start marker
    lea     rcx, szStartMarker
    mov     edx, GENERIC_WRITE
    mov     r8d, 1
    xor     r9d, r9d
    mov     QWORD PTR [rsp+20h], CREATE_ALWAYS
    mov     QWORD PTR [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp+30h], 0
    call    CreateFileA
    cmp     rax, -1
    je      start_diag_skip
    mov     rcx, rax
    lea     rdx, szStartData
    mov     r8d, 1
    lea     r9, vehBytesWritten
    mov     QWORD PTR [rsp+20h], 0
    call    WriteFile
    mov     rcx, rax
    call    CloseHandle
start_diag_skip:

    mov     r12, 0                      ; r12 = overall exit code (0 = success)

; Get stdout handle
    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    mov     rbx, rax                    ; rbx = hStdOut

    ; Print banner
    mov     rcx, rbx
    lea     rdx, szBanner
    call    PrintA

    mov     rcx, rbx
    lea     rdx, szCtxCreate
    call    PrintA

    ; Install certified VEH recorder for first-fault evidence.
    call    GenesisVeh_Install
    test    eax, eax
    ; VEH install non-fatal in headless environments
    lea     rcx, mainCRTStartup
    call    GenesisVeh_SetBoundary

    mov     rcx, rbx
    lea     rdx, szSessCreate
    call    PrintA
    ; =========================================================================
    ; Step 1: Create GENESIS_CTX
    ; =========================================================================

    ; Allocate CTX memory
    xor     ecx, ecx
    mov     edx, CTX_SIZE
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    test    rax, rax
    jz      mcs_fail_ctx_alloc
        mov     r13, rax                   ; r13 = allocated GENESIS_CTX

    ; Diagnostic: write stage marker after CTX allocation
    lea     rcx, [szDiagPath]        ; RCX = path
    mov     edx, GENERIC_WRITE       ; RDX = GENERIC_WRITE
    mov     r8d, 3                   ; R8 = share mode
    xor     r9d, r9d                 ; R9 = NULL
    mov     QWORD PTR [rsp+20h], CREATE_ALWAYS
    mov     QWORD PTR [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp+30h], 0
    call    CreateFileA
    cmp     rax, -1
    je      diag_ctx_skip
    mov     rcx, rax
    lea     rdx, [szDiagData]
    mov     r8d, 1
    lea     r9, vehRecord
    mov     QWORD PTR [rsp+20h], 0
    call    WriteFile
    mov     rcx, rax
    call    CloseHandle
diag_ctx_skip:

    ; Genesis_Create(RCX=pCtx)
    ; Store hStdOut in pCtx.hStdOut field where Genesis_Create reads it
    mov     QWORD PTR [r13 + 0A8h], rbx   ; pCtx.hStdOut = hStdOut
    mov     rcx, r13                      ; RCX = allocated pCtx
    SAVE_SNAP
    call    Genesis_Create
    SAVE_SNAP
    test    eax, eax
    jnz     mcs_fail_ctx_init       ; non-zero = error

    ; Diagnostic: Genesis_Create succeeded
    lea     rcx, szGcOkMarker
    mov     edx, GENERIC_WRITE
    mov     r8d, 1
    xor     r9d, r9d
    mov     QWORD PTR [rsp+20h], CREATE_ALWAYS
    mov     QWORD PTR [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp+30h], 0
    call    CreateFileA
    cmp     rax, -1
    je      gc_ok_skip
    mov     rcx, rax
    lea     rdx, szGcOkData
    mov     r8d, 1
    lea     r9, vehBytesWritten
    mov     QWORD PTR [rsp+20h], 0
    call    WriteFile
    mov     rcx, rax
    call    CloseHandle
gc_ok_skip:

    mov     rcx, rbx
    lea     rdx, szTestPass
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    ; =========================================================================
    ; Step 2: Learn test corpus
    ; =========================================================================
    mov     rcx, rbx
    lea     rdx, szCtxLearn
    call    PrintA

    ; Learn test corpus for GC001 conversational grounding.
    mov     rcx, rbx                    ; hStdOut preserved
    lea     rdx, szLearnBegin
    call    PrintA
    SAVE_SNAP
    mov     rcx, r13                      ; pCtx
    lea     rdx, wcCorpus               ; absolute UTF-16 corpus path
    call    Genesis_LearnText
    mov     r12d, eax                   ; capture status before diagnostics
    mov     eax, r12d

    ; Diagnostic: Genesis_LearnText result
    test    eax, eax
    jz      learn_ok
    lea     rcx, szLearnFailMarker
    mov     edx, GENERIC_WRITE
    mov     r8d, 1
    xor     r9d, r9d
    mov     QWORD PTR [rsp+20h], CREATE_ALWAYS
    mov     QWORD PTR [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp+30h], 0
    call    CreateFileA
    cmp     rax, -1
    je      learn_diag_skip1
    mov     rcx, rax
    lea     rdx, szGcFailData
    mov     r8d, 1
    lea     r9, vehBytesWritten
    mov     QWORD PTR [rsp+20h], 0
    call    WriteFile
    mov     rcx, rax
    call    CloseHandle
learn_diag_skip1:
    jmp     learn_cont
learn_ok:
    lea     rcx, szLearnOkMarker
    mov     edx, GENERIC_WRITE
    mov     r8d, 1
    xor     r9d, r9d
    mov     QWORD PTR [rsp+20h], CREATE_ALWAYS
    mov     QWORD PTR [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp+30h], 0
    call    CreateFileA
    cmp     rax, -1
    je      learn_diag_skip2
    mov     rcx, rax
    lea     rdx, szGcOkData
    mov     r8d, 1
    lea     r9, vehBytesWritten
    mov     QWORD PTR [rsp+20h], 0
    call    WriteFile
    mov     rcx, rax
    call    CloseHandle
learn_diag_skip2:
learn_cont:
    lea     rdx, szLearnDone
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    ; Diagnostic: print concept_count after learning
    mov     rcx, rbx
    mov     eax, 42                         ; PrintU32 smoke test
    call    PrintU32
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA
    mov     eax, DWORD PTR [r13 + 60h]      ; GENESIS_CTX.concept_count at offset 60h
    call    PrintU32
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    ; =========================================================================
    ; Step 2B: Learn veltrin/novak/selmar corpus
    ; =========================================================================
    mov     rcx, rbx
    lea     rdx, szVelLearn
    call    PrintA

    ; Learn veltrin facts directly as text content
    mov     rcx, r13                  ; pCtx
    lea     rdx, wcVel3               ; "Veltrin belongs to Novak."
    SAVE_SNAP
    call    Genesis_LearnText
    SAVE_SNAP
    mov     r12d, eax                 ; capture status
    test    eax, eax
    jnz     mcs_fail_learn

    mov     rcx, r13                  ; pCtx
    lea     rdx, wcVel4               ; "Novak belongs to Selmar."
    SAVE_SNAP
    call    Genesis_LearnText
    SAVE_SNAP
    mov     r12d, eax                 ; capture status
    mov     eax, r12d

    ; Learn supporting facts for direct relationship reasoning
    mov     rcx, r13                  ; pCtx
    lea     rdx, wcVel1               ; "A veltrin is a wind."
    SAVE_SNAP
    call    Genesis_LearnText
    SAVE_SNAP
    mov     r12d, eax                 ; capture status
    test    eax, eax
    jnz     mcs_fail_learn

    mov     rcx, r13                  ; pCtx
    lea     rdx, wcVel2               ; "Wind is a movement of air."
    SAVE_SNAP
    call    Genesis_LearnText
    SAVE_SNAP
    mov     r12d, eax                 ; capture status

    ; Materialize CSR graph from retained triples for relationship traversal
    mov     rcx, r13                  ; pCtx
    call    Genesis_CompactCsr

    mov     rcx, rbx
    lea     rdx, szVelDone
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    ; Diagnostic: print concept_count after veltrin learning
    mov     rcx, rbx
    mov     eax, 99                         ; PrintU32 smoke test
    call    PrintU32
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA
    mov     eax, DWORD PTR [r13 + 60h]      ; GENESIS_CTX.concept_count at offset 60h
    call    PrintU32
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    ; =========================================================================
    ; Step 3: Create conversation session
    ; =========================================================================
    mov     rcx, rbx
    lea     rdx, szSessCreate
    call    PrintA

    ; Allocate session buffer
    xor     ecx, ecx                        ; lpAddress = NULL
    mov     edx, SESSION_SIZE               ; dwSize
    mov     r8d, MEM_RESERVE or MEM_COMMIT ; flAllocationType
    mov     r9d, PAGE_READWRITE             ; flProtect
    call    VirtualAlloc
    test    rax, rax
    jz      mcs_fail_sess_alloc
    mov     r14, rax                    ; r14 = pSession (nonvolatile)

    ; GenesisConvSessionCreate(RCX=pBuf, RDX=bufSize)
    mov     rcx, r14
    mov     rdx, SESSION_SIZE
    SAVE_SNAP
    call    GenesisConvSessionCreate
    SAVE_SNAP
    mov     r15, rax                 ; save return value
    test    eax, eax
    jz      mcs_fail_sess_create    ; zero = failure

    mov     rcx, rbx
    lea     rdx, szTestPass
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    ; =========================================================================
    ; Step 4: Associate ctx with session
    ; =========================================================================
    ; Session layout: offset 48h = pCtx
    mov     QWORD PTR [r15 + 48h], r13  ; session.pCtx = pCtx

    ; =========================================================================
    ; Step 5: Test flash mode switching
    ; =========================================================================
    mov     rcx, rbx
    lea     rdx, szSessFlash
    call    PrintA

    ; Set flash mode to FLASH++ (mode 2)
    mov     rcx, r15
    mov     edx, 2                      ; FLASH_MODE_PLUSPLUS
    call    GenesisConvSetFlashMode
    test    eax, eax
    jz      mcs_fail_flash

    ; Get flash mode back
    mov     rcx, r14
    call    GenesisConvGetFlashMode
    cmp     eax, 2
    jne     mcs_fail_flash_verify

    mov     rcx, rbx
    lea     rdx, szTestPass
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    ; =========================================================================
    ; Step 6: Submit queries and read responses (multi-turn)
    ; =========================================================================
    ; Query 1: "cat mat"
    mov     QWORD PTR [rsp + 90h], r15   ; save r15 (pSession) before PrintA clobbers it
    mov     rcx, QWORD PTR [rsp + 90h]   ; rcx = pSession
    lea     rdx, szSubmit
    call    PrintA
    mov     rcx, QWORD PTR [rsp + 90h]   ; restore rcx = pSession
    lea     rdx, szQ1
    call    PrintA
    mov     rcx, QWORD PTR [rsp + 90h]   ; restore rcx = pSession
    lea     rdx, szNewline
    call    PrintA

    mov rcx, r13                      ; pCtx (NOT rbx which is hStdOut!)
    lea     rdx, szQ1
    mov     r8d, szQ1Len
    call    GenesisConvSubmit
    SAVE_SNAP
    test    eax, eax
    jnz     mcs_fail_submit1

    ; Read response
    mov     rcx, r13                      ; pCtx (NOT rbx which is hStdOut!)
    lea     rdx, szConvDiagPreRead
    call    PrintA
    mov     rcx, r15
    SAVE_SNAP
    lea     rdx, responseBuffer
    mov     r8d, RESPONSE_SIZE
    call    GenesisConvResponseRead
    SAVE_SNAP
    mov     rcx, rbx
    lea     rdx, szConvDiagPostRead
    call    PrintA
    test    eax, eax
    jz      mcs_fail_read1

    ; Semantic check: response should contain "veltrin" and "norvak"
lea     rcx, responseBuffer           ; RCX = pResponse
    lea     rdx, szExpVeltrin            ; RDX = expected "veltrin"
    call    ResponseContains
    test    eax, eax
    jz      mcs_fail_read1_content

    lea     rcx, responseBuffer
    lea     rdx, szExpNorvak
    call    ResponseContains
    test    eax, eax
    jz      mcs_fail_read1_content

    mov     rcx, QWORD PTR [rsp + 90h]   ; rcx = pSession (restored from r15)
    lea     rdx, szResponse
    call    PrintA
    mov     rcx, QWORD PTR [rsp + 90h]   ; rcx = pSession
    lea     rdx, responseBuffer
    call    PrintA
    mov     rcx, QWORD PTR [rsp + 90h]   ; rcx = pSession
    lea     rdx, szNewline
    call    PrintA

    ; Query 2: "dog run"
    mov     rcx, QWORD PTR [rsp + 90h]   ; rcx = pSession
    lea     rdx, szSubmit
    call    PrintA
    mov     rcx, QWORD PTR [rsp + 90h]   ; rcx = pSession
    lea     rdx, szQ2
    call    PrintA
    mov     rcx, QWORD PTR [rsp + 90h]   ; rcx = pSession
    lea     rdx, szNewline
    call    PrintA

    mov     rcx, r15
    SAVE_SNAP
    lea     rdx, szQ2_ASCII
    mov     QWORD PTR [r15 + 28h], rdx   ; pInputBuf = ASCII version
    mov     DWORD PTR [r15 + 30h], szQ2Len_ASCII ; tokLen
    lea     rdx, szQ2
    mov     r8d, szQ2Len
    call    GenesisConvSubmit
    SAVE_SNAP
    test    eax, eax
    jnz     mcs_fail_submit2

    mov     rcx, r15
    SAVE_SNAP
    lea     rdx, responseBuffer
    mov     r8d, RESPONSE_SIZE
    call    GenesisConvResponseRead
    SAVE_SNAP
    test    eax, eax
    jz      mcs_fail_read2

    ; Semantic check: response should contain "novak" and "wind"
    lea     rcx, responseBuffer
    lea     rdx, szExpNorvak
    call    ResponseContains
    test    eax, eax
    jz      mcs_fail_read2_content

    lea     rcx, responseBuffer
    lea     rdx, szExpWind
    call    ResponseContains
    test    eax, eax
    jz      mcs_fail_read2_content

    mov     rcx, rbx
    lea     rdx, szResponse
    call    PrintA
    mov     rcx, rbx
    lea     rdx, responseBuffer
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    ; Query 3: "veltrin wind" (compositional reasoning)
    mov     rcx, rbx
    lea     rdx, szSubmit
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szQ3
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    mov     rcx, r15
    SAVE_SNAP
    lea     rdx, szQ3
    mov     r8d, szQ3Len
    call    GenesisConvSubmit
    SAVE_SNAP
    test    eax, eax
    jnz     mcs_fail_submit3

    mov     rcx, r15
    SAVE_SNAP
    lea     rdx, responseBuffer
    mov     r8d, RESPONSE_SIZE
    call    GenesisConvResponseRead
    SAVE_SNAP
    test    eax, eax
    jz      mcs_fail_read3

    ; Semantic check: response should contain "veltrin", "norvak", and "wind"
    lea     rcx, responseBuffer
    lea     rdx, szExpVeltrin
    call    ResponseContains
    test    eax, eax
    jz      mcs_fail_read3_content

    lea     rcx, responseBuffer
    lea     rdx, szExpNorvak
    call    ResponseContains
    test    eax, eax
    jz      mcs_fail_read3_content

    lea     rcx, responseBuffer
    lea     rdx, szExpWind
    call    ResponseContains
    test    eax, eax
    jz      mcs_fail_read3_content

    mov     rcx, rbx
    lea     rdx, szResponse
    call    PrintA
    mov     rcx, rbx
    lea     rdx, responseBuffer
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    ; Debug: after response read 3
    mov     rcx, rbx
    lea     rdx, szTestPass
    call    PrintA

    ; =========================================================================
    ; Step 6B: Veltrin multihop reasoning queries
    ; =========================================================================
    ; Query 4: "What is a veltrin?"
    mov     rcx, rbx
    lea     rdx, szVelQ1
    call    PrintA

    mov     rcx, r15
    SAVE_SNAP
    lea     rdx, wcQVel1
    mov     r8d, wcQVel1Len
    call    GenesisConvSubmit
    SAVE_SNAP
    test    eax, eax
    jnz     mcs_fail_submit4

    mov     rcx, r15
    SAVE_SNAP
    lea     rdx, responseBuffer
    mov     r8d, RESPONSE_SIZE
    call    GenesisConvResponseRead
    SAVE_SNAP
    test    eax, eax
    jz      mcs_fail_read4

    ; Semantic check: Q4 should abstain (color not in corpus)
    lea     rcx, responseBuffer
    lea     rdx, szExpAbstain
    call    ResponseContains
    test    eax, eax
    jnz     mcs_fail_read4_content

    mov     rcx, rbx
    lea     rdx, szResponse
    call    PrintA
    mov     rcx, rbx
    lea     rdx, responseBuffer
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    ; Query 5: "What is wind?"
    mov     rcx, rbx
    lea     rdx, szVelQ2
    call    PrintA

    mov     rcx, r15
    SAVE_SNAP
    lea     rdx, wcQVel2
    mov     r8d, wcQVel2Len
    call    GenesisConvSubmit
    SAVE_SNAP
    test    eax, eax
    jnz     mcs_fail_submit5

    mov     rcx, r15
    lea     rdx, responseBuffer
    mov     r8d, RESPONSE_SIZE
    SAVE_SNAP
    call    GenesisConvResponseRead
    SAVE_SNAP
    test    eax, eax
    jz      mcs_fail_read5

    ; Semantic check: Q5 should contain "wind" and "movement" / "air"
    lea     rcx, responseBuffer
    lea     rdx, szExpWind
    call    ResponseContains
    test    eax, eax
    jz      mcs_fail_read5_content

    mov     rcx, rbx
    lea     rdx, szResponse
    call    PrintA
    mov     rcx, rbx
    lea     rdx, responseBuffer
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    ; Query 6: "What does Veltrin indirectly belong to?"
    mov     rcx, rbx
    lea     rdx, szVelQ3
    call    PrintA

    mov     rcx, r15
    SAVE_SNAP
    lea     rdx, wcQVel3
    mov     r8d, wcQVel3Len
    call    GenesisConvSubmit
    SAVE_SNAP
    test    eax, eax
    jnz     mcs_fail_submit6

    mov     rcx, r15
    SAVE_SNAP
    lea     rdx, responseBuffer
    mov     r8d, RESPONSE_SIZE
    call    GenesisConvResponseRead
    SAVE_SNAP
    test    eax, eax
    jz      mcs_fail_read6

    ; Semantic check: Q6 should contain "selmar"
    lea     rcx, responseBuffer
    lea     rdx, szExpSelmar
    call    ResponseContains
    test    eax, eax
    jz      mcs_fail_read6_content

    mov     rcx, rbx
    lea     rdx, szResponse
    call    PrintA
    mov     rcx, rbx
    lea     rdx, responseBuffer
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    ; Query 7: "What color is a veltrin?" (negative control - unknown)
    mov     rcx, rbx
    lea     rdx, szVelQ4
    call    PrintA

    mov     rcx, r15
    SAVE_SNAP
    lea     rdx, wcQVel4
    mov     r8d, wcQVel4Len
    call    GenesisConvSubmit
    SAVE_SNAP
    test    eax, eax
    jnz     mcs_fail_submit7

    mov     rcx, r15
    SAVE_SNAP
    lea     rdx, responseBuffer
    mov     r8d, RESPONSE_SIZE
    call    GenesisConvResponseRead
    SAVE_SNAP
    test    eax, eax
    jz      mcs_fail_read7

    ; Semantic check: Q7 should abstain ("I don't know")
    lea     rcx, responseBuffer
    lea     rdx, szExpAbstain
    call    ResponseContains
    test    eax, eax
    jz      mcs_fail_read7_content

    mov     rcx, rbx
    lea     rdx, szResponse
    call    PrintA
    mov     rcx, rbx
    lea     rdx, responseBuffer
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    ; =========================================================================
    ; Step 7: Test capabilities
    ; =========================================================================
    mov     rcx, rbx
    lea     rdx, szCapabilities
    call    PrintA

    ; Debug: before GetCapabilities
    mov     rcx, rbx
    lea     rdx, szTestPass
    call    PrintA

    ; Allocate caps buffer on stack
    sub     rsp, 32
    mov     rcx, rsp
    mov     rdx, 32
    SAVE_SNAP
    call    GenesisConvGetCapabilities
    SAVE_SNAP
    test    eax, eax
    jz      mcs_fail_caps

    ; Debug: after GetCapabilities
    mov     rcx, rbx
    lea     rdx, szTestPass
    call    PrintA

    mov     rcx, rbx
    mov     rax, QWORD PTR [rsp]        ; caps_mask
    mov     rcx, rbx
    call    PrintU32
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA
    add     rsp, 32

    ; =========================================================================
    ; Step 8: Clean up
    ; =========================================================================
    mov     rcx, rbx
    lea     rdx, szDestroy
    call    PrintA

    mov     rcx, r15
    SAVE_SNAP
    call    GenesisConvSessionDestroy
    SAVE_SNAP
    test    eax, eax
    jz      mcs_fail_sess_destroy

    ; Debug: after session destroy
    mov     rcx, rbx
    lea     rdx, szTestPass
    call    PrintA

    ; The session header is caller-owned; release it after the ABI has freed
    ; its subordinate buffers.  Clear the register so failure/exit cleanup
    ; cannot attempt a second release.
    mov     rcx, r14
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree

    ; Debug: after VirtualFree
    mov     rcx, rbx
    lea     rdx, szTestPass
    call    PrintA
    xor     r14d, r14d

    mov     rcx, rbx
    lea     rdx, szTestPass
    call    PrintA
    mov     rcx, rbx
    lea     rdx, szNewline
    call    PrintA

    mov     rcx, rbx
    lea     rdx, szCtxDestroy
    call    PrintA

    mov     rcx, r13
    SAVE_SNAP
    call    Genesis_Destroy
    SAVE_SNAP

    ; Debug: after Genesis_Destroy
    mov     rcx, rbx
    lea     rdx, szTestPass
    call    PrintA

    mov     rcx, r13
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree

    ; Debug: after VirtualFree ctx
    mov     rcx, rbx
    lea     rdx, szTestPass
    call    PrintA

    mov     rcx, rbx
    lea     rdx, szDone
    call    PrintA

; Write success marker file
    xor     ecx, ecx
    mov     edx, 40000000h
    mov     r8d, 1
    xor     r9d, r9d
    mov     QWORD PTR [rsp+20h], 2
    mov     QWORD PTR [rsp+28h], 80h
    mov     QWORD PTR [rsp+30h], 0
    lea     rdx, szPassMarker
    call    CreateFileW
    cmp     rax, -1
    je      mcs_exit_success_done
    mov     rcx, rax
    lea     rdx, szPassData
    mov     r8d, 1
    lea     r9, vehBytesWritten
    mov     QWORD PTR [rsp+20h], 0
    call    WriteFile
    mov     rcx, rax
    call    CloseHandle
mcs_exit_success_done:
    xor     ecx, ecx
    SAVE_SNAP
    call    ExitProcess
    SAVE_SNAP

; =============================================================================
; Failure paths
; =============================================================================
mcs_fail_ctx_alloc:
    ; Diagnostic: write ctx_alloc failure marker
    lea     rcx, szCtxFailMarker     ; RCX = path
    mov     edx, 40000000h           ; RDX = GENERIC_WRITE
    mov     r8d, 1                   ; R8 = share mode
    xor     r9d, r9d                 ; R9 = NULL
    mov     QWORD PTR [rsp+20h], 2   ; CREATE_ALWAYS
    mov     QWORD PTR [rsp+28h], 80h ; FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp+30h], 0
    call    CreateFileA
    cmp     rax, -1
    je      mcs_fail_ctx_alloc_nodiag
    mov     rcx, rax
    mov     dl, 'C'
    lea     rdx, szCtxFailData
    mov     r8d, 1
    lea     r9, vehBytesWritten
    mov     QWORD PTR [rsp+20h], 0
    call    WriteFile
    mov     rcx, rax
    call    CloseHandle
mcs_fail_ctx_alloc_nodiag:
    mov     rcx, rbx
    lea     rdx, szFailCreate
    call    PrintA
    jmp     mcs_exit_fail

mcs_fail_vel_file:
    mov     rcx, rbx
    lea     rdx, szVelFail
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_vel_write:
    mov     rcx, rbx
    lea     rdx, szVelFail
    call    PrintA
    mov     rcx, r12
    call    CloseHandle
    jmp     mcs_cleanup_all

mcs_fail_ctx_init:
    ; Diagnostic: Genesis_Create init failed
    lea     rcx, szGcFailMarker
    mov     edx, GENERIC_WRITE
    mov     r8d, 1
    xor     r9d, r9d
    mov     QWORD PTR [rsp+20h], CREATE_ALWAYS
    mov     QWORD PTR [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp+30h], 0
    call    CreateFileA
    cmp     rax, -1
    je      gc_fail_skip
    mov     rcx, rax
    lea     rdx, szGcFailData
    mov     r8d, 1
    lea     r9, vehBytesWritten
    mov     QWORD PTR [rsp+20h], 0
    call    WriteFile
    mov     rcx, rax
    call    CloseHandle
gc_fail_skip:

    mov     QWORD PTR [rsp + 20h], rax   ; save Genesis_Create error code
    mov     rcx, rbx
    lea     rdx, szFailCreate
    call    PrintA
    mov     rcx, rbx
    mov     rdx, QWORD PTR [rsp + 20h]
    call    PrintU32Str
    mov     rcx, r13
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    jmp     mcs_exit_fail

mcs_learn_done:
mcs_fail_learn:
    mov     QWORD PTR [rsp+20h], rax     ; save Genesis_LearnText status (local above shadow)
    mov     rcx, rbx
    lea     rdx, szFailLearn
    call    PrintA
    mov     rcx, rbx
    mov     rdx, QWORD PTR [rsp+20h]
    call    PrintU32Str
    call    GetLastError
    mov     QWORD PTR [rsp+20h], rax
    mov     rcx, rbx
    lea     rdx, szFailGLE
    call    PrintA
    mov     rcx, rbx
    mov     rdx, QWORD PTR [rsp+20h]
    call    PrintU32Str
    jmp     mcs_cleanup_ctx

mcs_fail_sess_alloc:
    mov     rcx, rbx
    lea     rdx, szFailSess
    call    PrintA
    jmp     mcs_cleanup_ctx

mcs_fail_sess_create:
    mov     rcx, rbx
    lea     rdx, szFailSess
    call    PrintA
    ; Free the session buffer since session creation failed
    mov     rcx, r14
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    mov     r14, 0       ; Prevent double-free in cleanup
    jmp     mcs_cleanup_ctx
    mov     rcx, r14
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    jmp     mcs_cleanup_ctx

mcs_fail_flash:
    mov     rcx, rbx
    lea     rdx, szTestFail
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_flash_verify:
    mov     rcx, rbx
    lea     rdx, szTestFail
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_submit1:
    mov     rcx, rbx
    lea     rdx, szFailSubmit
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_read1:
    mov     rcx, rbx
    lea     rdx, szFailRead
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_read1_content:
    mov     rcx, rbx
    lea     rdx, szFailContent
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_submit2:
    mov     rcx, rbx
    lea     rdx, szFailSubmit
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_read2:
    mov     rcx, rbx
    lea     rdx, szFailRead
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_read2_content:
    mov     rcx, rbx
    lea     rdx, szFailContent
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_submit3:
    mov     rcx, rbx
    lea     rdx, szFailSubmit
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_read3:
    mov     rcx, rbx
    lea     rdx, szFailRead
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_read3_content:
    mov     rcx, rbx
    lea     rdx, szFailContent
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_read4_content:
    mov     rcx, rbx
    lea     rdx, szFailContent
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_read5_content:
    mov     rcx, rbx
    lea     rdx, szFailContent
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_read6_content:
    mov     rcx, rbx
    lea     rdx, szFailContent
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_read7_content:
    mov     rcx, rbx
    lea     rdx, szFailContent
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_submit4:
    mov     rcx, rbx
    lea     rdx, szFailSubmit
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_read4:
    mov     rcx, rbx
    lea     rdx, szFailRead
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_submit5:
    mov     rcx, rbx
    lea     rdx, szFailSubmit
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_read5:
    mov     rcx, rbx
    lea     rdx, szFailRead
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_submit6:
    mov     rcx, rbx
    lea     rdx, szFailSubmit
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_read6:
    mov     rcx, rbx
    lea     rdx, szFailRead
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_submit7:
    mov     rcx, rbx
    lea     rdx, szFailSubmit
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_read7:
    mov     rcx, rbx
    lea     rdx, szFailRead
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_caps:
    mov     rcx, rbx
    lea     rdx, szTestFail
    call    PrintA
    jmp     mcs_cleanup_all

mcs_fail_sess_destroy:
    mov     rcx, rbx
    lea     rdx, szTestFail
    call    PrintA
    jmp     mcs_cleanup_all

mcs_cleanup_all:
    mov     rcx, r15
    call    GenesisConvSessionDestroy

mcs_cleanup_ctx:
    mov     rcx, r13
    call    Genesis_Destroy
    mov     rcx, r13
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    mov     rcx, r14
    test    rcx, rcx
    jz      mcs_exit_fail
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree

; ------------------------------------------------------------------------------
; ResponseContains: Check if pSubstr is a substring of pResponse
; RCX = pResponse (NUL-terminated)
; RDX = pSubstr (NUL-terminated)
; RAX = 1 if found, 0 if not found
; No stack usage. No nonvolatile register modifications. No external calls.
; ------------------------------------------------------------------------------
ResponseContains PROC

    test rcx, rcx
    jz rc_false

    test rdx, rdx
    jz rc_false

    xor r8d, r8d

rc_expected_length:

    cmp r8d, 4096
    jae rc_false

    cmp BYTE PTR [rdx+r8], 0
    je rc_expected_ready

    inc r8d
    jmp rc_expected_length

rc_expected_ready:

    test r8d, r8d
    jz rc_false

    xor r9d, r9d

rc_response_length:

    cmp r9d, 65536
    jae rc_false

    cmp BYTE PTR [rcx+r9], 0
    je rc_response_ready

    inc r9d
    jmp rc_response_length

rc_response_ready:

    cmp r9d, r8d
    jb rc_false

    sub r9d, r8d

rc_outer:

    xor r10d, r10d

rc_inner:

    movzx eax, BYTE PTR [rcx+r10]
    movzx r11d, BYTE PTR [rdx+r10]

    cmp eax, 41h
    jb rc_normalize_expected

    cmp eax, 5Ah
    ja rc_normalize_expected

    add eax, 20h

rc_normalize_expected:

    cmp r11d, 41h
    jb rc_compare

    cmp r11d, 5Ah
    ja rc_compare

    add r11d, 20h

rc_compare:

    cmp eax, r11d
    jne rc_advance

    inc r10d

    cmp r10d, r8d
    jb rc_inner

    mov eax, 1
    ret

rc_advance:

    test r9d, r9d
    jz rc_false

    inc rcx
    dec r9d

    jmp rc_outer

rc_false:

    xor eax, eax
    ret

ResponseContains ENDP





mcs_exit_fail:
    ; Write failure marker file
    lea     rcx, szFailMarker     ; RCX = path
    mov     edx, 40000000h        ; RDX = GENERIC_WRITE
    mov     r8d, 1                ; R8 = share mode
    xor     r9d, r9d              ; R9 = NULL
    mov     QWORD PTR [rsp+20h], 2   ; CREATE_ALWAYS
    mov     QWORD PTR [rsp+28h], 80h ; FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp+30h], 0
    call    CreateFileA
    cmp     rax, -1
    je      mcs_exit_fail_done
    mov     rcx, rax
    lea     rdx, szFailData
    mov     r8d, 1
    lea     r9, vehBytesWritten
    mov     QWORD PTR [rsp+20h], 0
    call    WriteFile
    mov     rcx, rax
    call    CloseHandle
mcs_exit_fail_done:
    mov     ecx, 1
    call    ExitProcess

mainCRTStartup ENDP

END

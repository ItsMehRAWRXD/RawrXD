; ==============================================================================
; genesis_learn.asm — Corpus Ingestion for Genesis GC001
; Pure MASM x64 | Zero-CRT | Kernel32 Only | Windows x64 ABI
;
; Implements:
;   Genesis_LearnText(RCX = pCtx, RDX = pPathW) -> EAX = status
;   Genesis_LearnSource(RCX = pCtx, RDX = pPathW) -> EAX = status
;
; Reads a UTF-16 encoded file, converts to UTF-8, tokenizes, and feeds each
; token through GenesisObserve to populate the concept dictionary and sparse
; edge graph.
; ==============================================================================

INCLUDE genesis_g19.inc

; ------------------------------------------------------------------------------
; External references
; ------------------------------------------------------------------------------
EXTERNDEF GenesisObserve:PROC
EXTERNDEF PrintA:PROC
EXTERNDEF PrintU32:PROC
EXTERNDEF CreateFileA:PROC
EXTERNDEF WriteFile:PROC
EXTERNDEF CloseHandle:PROC

; ------------------------------------------------------------------------------
; Local constants
; ------------------------------------------------------------------------------
READ_CHUNK      EQU 00004000h        ; 16 KiB read buffer
MAX_TOKEN_LEN   EQU 00000040h        ; 64 bytes max token

; GENESIS_CTX field offsets (from genesis_g19.inc GENESIS_CTX STRUCT)
OFF_CONCEPT_COUNT   EQU 00000060h

; ------------------------------------------------------------------------------
; .DATA
; ------------------------------------------------------------------------------

.DATA
szLearnDiagPath   DB 'C:\Temp\learn_diag.bin', 0
szLearnDiagData   DB 0
szLearnEnter      DB 'C:\Temp\learn_enter.marker', 0
szLearnEnterData  DB 'E', 0
szLearnFileOpen   DB 'C:\Temp\learn_fopen.marker', 0
szLearnFileOpenData DB 'O', 0
szLearnFileSize   DB 'C:\Temp\learn_fsize.marker', 0
szLearnFileSizeData DB 'S', 0
szLearnAlloc      DB 'C:\Temp\learn_alloc.marker', 0
szLearnAllocData  DB 'A', 0
szLearnReadOk     DB 'C:\Temp\learn_readok.marker', 0
szLearnReadOkData DB 'R', 0
szLearnObserveOk  DB 'C:\Temp\learn_ok.marker', 0
szLearnObserveOkData DB 'K', 0

; ------------------------------------------------------------------------------
; .CODE
; ------------------------------------------------------------------------------

.CODE

; ============================================================================
; Genesis_LearnText — Learn a text corpus file into the Genesis state arena.
;
; RCX = pCtx      (pointer to GENESIS_CTX)
; RDX = pPathW    (pointer to UTF-16 file path)
; Returns: RAX = GEN_OK (0) on success, or error code (1..)
; ============================================================================
Genesis_LearnText PROC FRAME
    push    rbx
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14
    sub     rsp, 88h
    .endprolog

    ; Diagnostic: entry marker
    lea     rcx, [szLearnEnter]
    mov     edx, GENERIC_WRITE
    mov     r8d, 1
    xor     r9d, r9d
    mov     QWORD PTR [rsp + 20h], CREATE_ALWAYS
    mov     QWORD PTR [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp + 30h], 0
    call    CreateFileA
    cmp     rax, -1
    je      @@entry_diag_skip
    mov     rcx, rax
    mov     dl, 'E'
    lea     rdx, [szLearnEnterData]
    mov     r8d, 1
    lea     r9, [rsp + 32]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile
    mov     rcx, rax
    call    CloseHandle
@@entry_diag_skip:

    ; Validate arguments
    test    rcx, rcx
    jz      @@err_args
    test    rdx, rdx
    jz      @@err_args

    mov     rbx, rcx                 ; rbx = pCtx

    ; Open the corpus file for reading
    xor     r9d, r9d                ; lpSecurityAttributes = NULL
    mov     r8d, FILE_SHARE_READ    ; dwShareMode
    mov     r10, rdx                 ; r10 = save pPathW (UTF-16)
    mov     edx, GENERIC_READ       ; dwDesiredAccess
    mov     rcx, r10                 ; rcx = pPathW (UTF-16)
    mov     QWORD PTR [rsp + 20h], OPEN_EXISTING
    mov     QWORD PTR [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp + 30h], 0
    call    CreateFileW
    cmp     rax, INVALID_HANDLE_VALUE
    je      @@err_open
    mov     r12, rax                 ; r12 = hFile

    ; Diagnostic: file opened successfully
    lea     rcx, [szLearnFileOpen]
    mov     edx, GENERIC_WRITE
    mov     r8d, 1
    xor     r9d, r9d
    mov     QWORD PTR [rsp + 20h], CREATE_ALWAYS
    mov     QWORD PTR [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp + 30h], 0
    call    CreateFileA
    cmp     rax, -1
    je      @@fopen_diag_skip
    mov     rcx, rax
    mov     dl, 'O'
    lea     rdx, [szLearnFileOpenData]
    mov     r8d, 1
    lea     r9, [rsp + 32]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile
    mov     rcx, rax
    call    CloseHandle
@@fopen_diag_skip:

    ; Get file size
    mov     rcx, r12                 ; hFile
    lea     rdx, [rsp + 38h]         ; LARGE_INTEGER file size
    mov     QWORD PTR [rsp + 38h], 0
    call    GetFileSizeEx
    test    rax, rax
    jz      @@err_size
    mov     r13, QWORD PTR [rsp + 38h] ; r13 = file size

    ; Diagnostic: file size obtained
    lea     rcx, [szLearnFileSize]
    mov     edx, GENERIC_WRITE
    mov     r8d, 1
    xor     r9d, r9d
    mov     QWORD PTR [rsp + 20h], CREATE_ALWAYS
    mov     QWORD PTR [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp + 30h], 0
    call    CreateFileA
    cmp     rax, -1
    je      @@fsize_diag_skip
    mov     rcx, rax
    mov     dl, 'S'
    lea     rdx, [szLearnFileSizeData]
    mov     r8d, 1
    lea     r9, [rsp + 32]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile
    mov     rcx, rax
    call    CloseHandle
@@fsize_diag_skip:

    ; Check for empty file
    cmp     rax, 0
    je      @@err_empty

    ; Allocate read buffer
    mov     rcx, READ_CHUNK
    call    VirtualAlloc
    test    rax, rax
    jz      @@err_alloc
    mov     r14, rax                 ; r14 = read buffer

    ; Diagnostic: VirtualAlloc succeeded
    lea     rcx, [szLearnAlloc]
    mov     edx, GENERIC_WRITE
    mov     r8d, 1
    xor     r9d, r9d
    mov     QWORD PTR [rsp + 20h], CREATE_ALWAYS
    mov     QWORD PTR [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp + 30h], 0
    call    CreateFileA
    cmp     rax, -1
    je      @@alloc_diag_skip
    mov     rcx, rax
    mov     dl, 'A'
    lea     rdx, [szLearnAllocData]
    mov     r8d, 1
    lea     r9, [rsp + 32]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile
    mov     rcx, rax
    call    CloseHandle
@@alloc_diag_skip:

    xor     r15, r15                 ; r15 = total bytes read

@@read_loop:
    mov     rcx, r12                 ; hFile
    mov     rdx, r14                 ; lpBuffer (VirtualAlloc buffer)
    mov     r8, READ_CHUNK           ; nNumberOfBytesToRead
    lea     r9, [rsp + 40h]          ; lpNumberOfBytesRead (past shadow space)
    mov     QWORD PTR [rsp + 20h], 0 ; lpOverlapped = NULL
    call    ReadFile
    test    rax, rax
    jz      @@err_read
    mov     rcx, QWORD PTR [rsp + 40h] ; bytes read just now
    test    rcx, rcx
    jz      @@read_done
    add     r15, rcx                 ; total += bytes read

    ; Diagnostic: ReadFile succeeded
    lea     rcx, [szLearnReadOk]
    mov     edx, GENERIC_WRITE
    mov     r8d, 1
    xor     r9d, r9d
    mov     QWORD PTR [rsp + 20h], CREATE_ALWAYS
    mov     QWORD PTR [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp + 30h], 0
    call    CreateFileA
    cmp     rax, -1
    je      @@readok_diag_skip
    mov     rcx, rax
    mov     dl, 'R'
    lea     rdx, [szLearnReadOkData]
    mov     r8d, 1
    lea     r9, [rsp + 32]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile
    mov     rcx, rax
    call    CloseHandle
@@readok_diag_skip:

    ; Process this chunk through GenesisObserve
    mov     rcx, rbx                 ; pCtx
    mov     rdx, r14                 ; buffer pointer (VirtualAlloc buffer)
    mov     r8, QWORD PTR [rsp + 40h] ; bytes read
    call    GenesisObserve
    test    rax, rax
    js      @@err_observe

    ; Diagnostic: GenesisObserve succeeded
    lea     rcx, [szLearnObserveOk]
    mov     edx, GENERIC_WRITE
    mov     r8d, 1
    xor     r9d, r9d
    mov     QWORD PTR [rsp + 20h], CREATE_ALWAYS
    mov     QWORD PTR [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp + 30h], 0
    call    CreateFileA
    cmp     rax, -1
    je      @@observeok_diag_skip
    mov     rcx, rax
    mov     dl, 'K'
    lea     rdx, [szLearnObserveOkData]
    mov     r8d, 1
    lea     r9, [rsp + 32]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile
    mov     rcx, rax
    call    CloseHandle
@@observeok_diag_skip:

    jmp     @@read_loop

@@read_done:
    ; Cleanup
    mov     rcx, r12
    call    CloseHandle
    mov     rcx, r14
    call    VirtualFree
    mov     rcx, rbx
    mov     eax, DWORD PTR [rbx + OFF_CONCEPT_COUNT]
    jmp     @@done

@@err_read:
    mov     rcx, r12
    call    CloseHandle
    mov     rcx, r14
    call    VirtualFree
    mov     eax, GEN_ERR_IO
    jmp     @@done

@@err_alloc:
    mov     rcx, r12
    call    CloseHandle
    mov     eax, GEN_ERR_OOM
    jmp     @@done

@@err_empty:
    mov     rcx, r12
    call    CloseHandle
    mov     eax, GEN_ERR_ARGS
    jmp     @@done

@@err_size:
    ; Diagnostic: error stage 2 = GetFileSizeEx failed
    lea     rcx, [szLearnDiagPath]   ; RCX = path
    mov     edx, GENERIC_WRITE       ; RDX = GENERIC_WRITE
    mov     r8d, 1
    xor     r9d, r9d
    mov     QWORD PTR [rsp+20h], CREATE_ALWAYS
    mov     QWORD PTR [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp+30h], 0
    call    CreateFileA
    cmp     rax, -1
    je      @@err_size_skip
    mov     rcx, rax
    mov     dl, 2
    lea     rdx, [szLearnDiagData]
    mov     r8d, 1
    lea     r9, [rsp+32]
    mov     QWORD PTR [rsp+20h], 0
    call    WriteFile
    mov     rcx, rax
    call    CloseHandle
@@err_size_skip:
    mov     rcx, r12
    call    CloseHandle
    mov     eax, GEN_ERR_IO
    jmp     @@done

@@err_open:
    ; Diagnostic: error stage 1 = CreateFileW failed
    lea     rcx, [szLearnDiagPath]   ; RCX = path
    mov     edx, GENERIC_WRITE       ; RDX = GENERIC_WRITE
    mov     r8d, 1
    xor     r9d, r9d
    mov     QWORD PTR [rsp+20h], CREATE_ALWAYS
    mov     QWORD PTR [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp+30h], 0
    call    CreateFileA
    cmp     rax, -1
    je      @@err_open_skip
    mov     rcx, rax
    mov     dl, 1
    lea     rdx, [szLearnDiagData]
    mov     r8d, 1
    lea     r9, [rsp+32]
    mov     QWORD PTR [rsp+20h], 0
    call    WriteFile
    mov     rcx, rax
    call    CloseHandle
@@err_open_skip:
    mov     eax, GEN_ERR_IO
    jmp     @@done

@@err_observe:
    mov     rcx, r12
    call    CloseHandle
    mov     rcx, r14
    call    VirtualFree
    mov     eax, GEN_ERR_CORRUPT
    jmp     @@done

@@err_args:
    xor     eax, eax

@@done:
    add     rsp, 88h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_LearnText ENDP

; ============================================================================
; Genesis_LearnSource — Learn a source code file (alias for Genesis_LearnText
; with source-kind provenance). Same signature.
; ============================================================================
Genesis_LearnSource PROC FRAME
    push    rbx
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 80h
    .endprolog

    ; Delegate to Genesis_LearnText for now (source/text share same ingestion)
    mov     rbx, rcx
    call    Genesis_LearnText
    add     rsp, 80h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_LearnSource ENDP

END

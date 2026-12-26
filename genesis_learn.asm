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
    push    r15
    sub     rsp, 80h
    .endprolog

    ; Preserve RCX=pCtx and RDX=pPathW across the diagnostic marker calls below
    mov     rsi, rcx
    mov     rdi, rdx

    mov     rcx, rsi
    mov     rdx, rdi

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


    ; Get file size
    mov     rcx, r12                 ; hFile
    lea     rdx, [rsp + 38h]         ; LARGE_INTEGER file size
    mov     QWORD PTR [rsp + 38h], 0
    call    GetFileSizeEx
    test    rax, rax
    jz      @@err_size
    mov     r13, QWORD PTR [rsp + 38h] ; r13 = file size


    ; Check for empty file (r13 = file size; RAX is clobbered by the marker writes above)
    cmp     r13, 0
    je      @@err_empty

    ; Allocate read buffer
    xor     ecx, ecx                        ; lpAddress = NULL
    mov     edx, READ_CHUNK                 ; dwSize
    mov     r8d, MEM_COMMIT or MEM_RESERVE  ; flAllocationType
    mov     r9d, PAGE_READWRITE             ; flProtect
    call    VirtualAlloc
    test    rax, rax
    jz      @@err_alloc
    mov     r14, rax                 ; r14 = read buffer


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


    ; Process this chunk through GenesisObserve
    mov     rcx, rbx                 ; pCtx
    mov     r8, QWORD PTR [rsp + 40h] ; bytes read
    mov     rdx, r14                 ; buffer pointer (VirtualAlloc buffer)
    cmp     r8, 2
    jb      @@learn_obs_go
    movzx   eax, BYTE PTR [rdx]
    movzx   r10d, BYTE PTR [rdx+1]
    cmp     eax, 0FFh
    jne     @@learn_chk_u16
    cmp     r10d, 0FEh
    jne     @@learn_chk_u16
    add     rdx, 2
    sub     r8, 2
    jmp     @@learn_do_u16
@@learn_chk_u16:
    test    eax, eax
    jz      @@learn_obs_go
    test    r10d, r10d
    jnz     @@learn_obs_go
@@learn_do_u16:
    xor     r10, r10
    xor     r11, r11
@@learn_u16_loop:
    lea     rax, [r10+1]
    cmp     rax, r8
    jae     @@learn_u16_done
    movzx   eax, BYTE PTR [rdx+r10]
    mov     BYTE PTR [rdx+r11], al
    inc     r11
    add     r10, 2
    jmp     @@learn_u16_loop
@@learn_u16_done:
    mov     r8, r11
@@learn_obs_go:
    mov     rcx, rbx                 ; pCtx
    call    GenesisObserve
    test    rax, rax
    js      @@err_observe


    jmp     @@read_loop

@@read_done:
    ; Cleanup
    mov     rcx, r12
    call    CloseHandle
    mov     rcx, r14
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    mov     rcx, rbx
    xor     eax, eax                    ; GEN_OK: callers treat any nonzero status as failure
    jmp     @@done

@@err_read:
    mov     rcx, r12
    call    CloseHandle
    mov     rcx, r14
    xor     edx, edx
    mov     r8d, MEM_RELEASE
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
    mov     rcx, r12
    call    CloseHandle
    mov     eax, GEN_ERR_IO
    jmp     @@done

@@err_open:
    mov     eax, GEN_ERR_IO
    jmp     @@done

@@err_observe:
    mov     rcx, r12
    call    CloseHandle
    mov     rcx, r14
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    mov     eax, GEN_ERR_CORRUPT
    jmp     @@done

@@err_args:
    xor     eax, eax

@@done:
    add     rsp, 80h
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

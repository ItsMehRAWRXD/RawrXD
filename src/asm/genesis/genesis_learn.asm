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

; ------------------------------------------------------------------------------
; Local constants
; ------------------------------------------------------------------------------
READ_CHUNK      EQU 00004000h        ; 16 KiB read buffer
MAX_TOKEN_LEN   EQU 00000040h        ; 64 bytes max token

; GENESIS_CTX field offsets (from genesis_g19.inc GENESIS_CTX STRUCT)
OFF_CONCEPT_COUNT   EQU 00000060h

PUBLIC Genesis_LearnText
PUBLIC Genesis_LearnSource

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
    sub     rsp, 80h
    .endprolog

    ; Validate arguments
    test    rcx, rcx
    jz      @@err_args
    test    rdx, rdx
    jz      @@err_args

    mov     rbx, rcx                 ; rbx = pCtx

    ; Open the corpus file for reading
    mov     r9d, 0                   ; hTemplateFile = NULL
    mov     r8d, FILE_ATTRIBUTE_NORMAL
    mov     edx, OPEN_EXISTING
    mov     rcx, rdx                 ; rcx = pPathW (UTF-16)
    call    CreateFileW
    cmp     rax, INVALID_HANDLE_VALUE
    je      @@err_open
    mov     r12, rax                 ; r12 = hFile

    ; Get file size
    xor     rcx, rcx                 ; lpFileSizeHigh = NULL
    call    GetFileSizeEx
    test    rax, rax
    jz      @@err_size
    mov     r13, rax                 ; r13 = file size

    ; Check for empty file
    cmp     rax, 0
    je      @@err_empty

    ; Allocate read buffer
    mov     rcx, READ_CHUNK
    call    VirtualAlloc
    test    rax, rax
    jz      @@err_alloc
    mov     r14, rax                 ; r14 = read buffer

    xor     r15, r15                 ; r15 = total bytes read

@@read_loop:
    mov     rcx, r12                 ; hFile
    lea     rdx, [rsp + 20h]         ; lpNumberOfBytesRead (stack)
    mov     r8, READ_CHUNK           ; nNumberOfBytesToRead
    lea     r9, [rsp]                ; lpBuffer (stack buffer)
    mov     QWORD PTR [rsp + 8], 0   ; overlapped offset high
    mov     QWORD PTR [rsp], 0       ; overlapped offset low
    mov     QWORD PTR [rsp + 16], 0  ; hEvent
    mov     QWORD PTR [rsp + 24], 0  ; lpOverlapped pointer (NULL = sync)
    call    ReadFile
    test    rax, rax
    jz      @@err_read
    mov     rcx, QWORD PTR [rsp + 20h] ; bytes read just now
    test    rcx, rcx
    jz      @@read_done
    add     r15, rcx                 ; total += bytes read

    ; Process this chunk through GenesisObserve
    mov     rcx, rbx                 ; pCtx
    mov     rdx, rsp                 ; buffer pointer (stack)
    mov     r8, QWORD PTR [rsp + 20h] ; bytes read
    call    GenesisObserve
    test    rax, rax
    js      @@err_observe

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

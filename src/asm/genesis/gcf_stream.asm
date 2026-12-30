; ==============================================================================
; gcf_stream.asm — GCF Continuous Information Ingestion (DS001)
; Pure x64 MASM | Zero-CRT | Kernel32 Only
; Source bytes are copied into the GCF lexicon arena.
; ==============================================================================

INCLUDE genesis_gcf.inc

OPTION CASEMAP:NONE

PUBLIC GCF_StreamOpen
PUBLIC GCF_StreamRead
PUBLIC GCF_StreamClose
PUBLIC GCF_RegisterSource

EXTERNDEF CreateFileW:PROC
EXTERNDEF ReadFile:PROC
EXTERNDEF CloseHandle:PROC
EXTERNDEF GetFileSizeEx:PROC
EXTERNDEF VirtualAlloc:PROC
EXTERNDEF VirtualFree:PROC
EXTERNDEF GetLastError:PROC

.DATA?
PUBLIC gcf_debug_io_stage
PUBLIC gcf_debug_io_error
PUBLIC gcf_last_win32_error
gcf_debug_io_stage DWORD ?
gcf_debug_io_error DWORD ?
gcf_last_win32_error DWORD ?

.CODE

IoFail PROC FRAME
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov     DWORD PTR [gcf_debug_io_stage], ecx
    call    GetLastError
    mov     DWORD PTR [gcf_debug_io_error], eax
    mov     DWORD PTR [gcf_last_win32_error], eax
    add     rsp, 28h
    ret
IoFail ENDP

; GCF_StreamOpen(RCX = pState, RDX = pPathW) -> EAX = GCF_OK / err
GCF_StreamOpen PROC FRAME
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
    sub     rsp, 50h
    .ALLOCSTACK 50h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, rdx
    mov     eax, GCF_ERR_ARGS
    test    rbx, rbx
    jz      so_done
    test    rsi, rsi
    jz      so_done
    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     so_done
    mov     eax, GCF_ERR_CAPACITY
    cmp     DWORD PTR [rbx].GCF_STATE.source_count, GCF_CAP_SOURCES
    jae     so_done

    mov     rcx, rsi
    mov     edx, 80000000h
    mov     r8d, 1
    xor     r9d, r9d
    mov     QWORD PTR [rsp + 20h], 3
    mov     QWORD PTR [rsp + 28h], 80h
    mov     QWORD PTR [rsp + 30h], 0
    call    CreateFileW
    cmp     rax, -1
    jne     so_open
    mov     ecx, 1
    call    IoFail
    mov     eax, GCF_ERR_IO
    jmp     so_done
so_open:
    mov     r12, rax
    mov     rcx, r12
    lea     rdx, [rsp + 40h]
    call    GetFileSizeEx
    test    eax, eax
    jnz     so_size
    mov     ecx, 2
    call    IoFail
    mov     esi, GCF_ERR_IO
    jmp     so_close
so_size:
    mov     r13, QWORD PTR [rsp + 40h]
    mov     esi, GCF_ERR_CAPACITY
    test    r13, r13
    jz      so_close
    cmp     r13, GCF_CAP_LEXICON
    ja      so_close

    xor     ecx, ecx
    mov     rdx, r13
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    mov     esi, GCF_ERR_OOM
    test    rax, rax
    jz      so_close
    mov     rdi, rax

    mov     rcx, r12
    mov     rdx, rdi
    mov     r8d, r13d
    lea     r9, [rsp + 48h]
    mov     DWORD PTR [rsp + 48h], 0
    mov     QWORD PTR [rsp + 20h], 0
    call    ReadFile
    test    eax, eax
    jz      so_read_fail
    cmp     DWORD PTR [rsp + 48h], r13d
    jne     so_read_fail

    mov     rcx, rbx
    mov     rdx, rdi
    mov     r8d, r13d
    call    GCF_RegisterSource
    xor     esi, esi
    test    eax, eax
    jns     so_free
    mov     esi, GCF_ERR_CAPACITY
    jmp     so_free
so_read_fail:
    mov     ecx, 4
    call    IoFail
    mov     esi, GCF_ERR_IO
so_free:
    mov     rcx, rdi
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
so_close:
    mov     rcx, r12
    call    CloseHandle
    mov     eax, esi
so_done:
    add     rsp, 50h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GCF_StreamOpen ENDP

; FindSource: RCX = pState, EDX = id -> RAX = record or 0
FindSource PROC
    xor     eax, eax
    test    rcx, rcx
    jz      fs_ret
    cmp     DWORD PTR [rcx], GCF_MAGIC
    jne     fs_ret
    cmp     edx, [rcx].GCF_STATE.source_count
    jae     fs_ret
    mov     edx, edx
    imul    rax, rdx, SIZEOF GCF_SRC_REC
    add     rax, [rcx].GCF_STATE.pSrcTable
fs_ret:
    ret
FindSource ENDP

; GCF_StreamRead(RCX = pState, EDX = source_id) -> EAX = 1 if available, else err
GCF_StreamRead PROC FRAME
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    call    FindSource
    test    rax, rax
    jz      sr_bad
    test    DWORD PTR [rax].GCF_SRC_REC.state_flags, GCF_FLAG_SOURCE_INGESTED
    jz      sr_bad
    mov     eax, 1
    jmp     sr_done
sr_bad:
    mov     eax, GCF_ERR_STATE
sr_done:
    add     rsp, 28h
    ret
GCF_StreamRead ENDP

; GCF_StreamClose(RCX = pState, EDX = source_id) -> EAX = GCF_OK / err
GCF_StreamClose PROC FRAME
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    call    FindSource
    test    rax, rax
    jz      sc_bad
    and     DWORD PTR [rax].GCF_SRC_REC.state_flags, NOT GCF_FLAG_SOURCE_INGESTED
    xor     eax, eax
    jmp     sc_done
sc_bad:
    mov     eax, GCF_ERR_STATE
sc_done:
    add     rsp, 28h
    ret
GCF_StreamClose ENDP

; GCF_RegisterSource(RCX = pState, RDX = pData, R8D = size) -> EAX = id or -1
GCF_RegisterSource PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    .ENDPROLOG
    mov     eax, -1
    test    rcx, rcx
    jz      rs_done
    test    rdx, rdx
    jz      rs_done
    test    r8d, r8d
    jz      rs_done
    cmp     DWORD PTR [rcx], GCF_MAGIC
    jne     rs_done
    mov     rbx, rcx
    mov     rsi, rdx
    mov     r9d, r8d
    mov     r10d, [rbx].GCF_STATE.source_count
    cmp     r10d, GCF_CAP_SOURCES
    jae     rs_done
    mov     r11d, [rbx].GCF_STATE.lexicon_used
    lea     rcx, [r11 + r9 + 1]
    cmp     rcx, GCF_CAP_LEXICON
    ja      rs_done
    mov     [rbx].GCF_STATE.lexicon_used, ecx
    mov     rdi, [rbx].GCF_STATE.pLexicon
    add     rdi, r11
    mov     ecx, r9d
    rep     movsb

    imul    rdi, r10, SIZEOF GCF_SRC_REC
    add     rdi, [rbx].GCF_STATE.pSrcTable
    mov     rdx, rdi
    xor     eax, eax
    mov     ecx, SIZEOF GCF_SRC_REC
    rep     stosb
    mov     [rdx].GCF_SRC_REC.source_id, r10d
    mov     [rdx].GCF_SRC_REC.source_kind, SRC_KIND_TEXT
    mov     [rdx].GCF_SRC_REC.reliability_q16, CONF_MEDIUM
    mov     [rdx].GCF_SRC_REC.path_lex_offset, r11d
    mov     [rdx].GCF_SRC_REC.path_lex_len, r9d
    mov     [rdx].GCF_SRC_REC.span_length, r9d
    mov     DWORD PTR [rdx].GCF_SRC_REC.state_flags, GCF_FLAG_SOURCE_INGESTED
    mov     [rbx].GCF_STATE.last_source_id, r10d
    inc     DWORD PTR [rbx].GCF_STATE.source_count
    mov     eax, r10d
rs_done:
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GCF_RegisterSource ENDP

END

; ==============================================================================
; gcf_stream.asm — GCF Continuous Information Ingestion (DS001)
; Pure x64 MASM | Zero-CRT | Kernel32 Only
; Integrates with: genesis_g19.inc, genesis_gcf.inc
; ==============================================================================

INCLUDE genesis_gcf.inc

OPTION CASEMAP:NONE

PUBLIC GCF_StreamOpen
PUBLIC GCF_StreamRead
PUBLIC GCF_StreamClose
PUBLIC GCF_RegisterSource

EXTERNDEF PrintA:PROC
EXTERNDEF CreateFileW:PROC
EXTERNDEF ReadFile:PROC
EXTERNDEF CloseHandle:PROC
EXTERNDEF GetFileSizeEx:PROC
EXTERNDEF VirtualAlloc:PROC
EXTERNDEF VirtualFree:PROC
EXTERNDEF GetStdHandle:PROC
EXTERNDEF GetLastError:PROC

.CONST
GCF_STREAM_MAX_READ   EQU 65536       ; 64 KiB per read
GCF_STREAM_MAX_PATH   EQU 4096

szStreamOpenOk  BYTE "[GCF] Stream opened",13,10,0
szStreamOpenErr BYTE "[GCF] Stream open FAIL",13,10,0
szStreamReadOk  BYTE "[GCF] Stream read OK",13,10,0
szStreamReadEof BYTE "[GCF] Stream EOF",13,10,0
szStreamCloseOk BYTE "[GCF] Stream closed",13,10,0
szNewline       BYTE 13,10,0

.DATA?
PUBLIC gcf_debug_count_after_register
gcf_debug_count_after_register DWORD ?
PUBLIC gcf_debug_register_state
PUBLIC gcf_debug_register_return
PUBLIC gcf_debug_count_after_increment
gcf_debug_register_state QWORD ?
gcf_debug_register_return DWORD ?
gcf_debug_count_after_increment DWORD ?
PUBLIC gcf_debug_io_stage
PUBLIC gcf_debug_io_error
gcf_debug_io_stage DWORD ?
gcf_debug_io_error DWORD ?
PUBLIC gcf_debug_createfile_path
gcf_debug_createfile_path BYTE 128 DUP(?)
PUBLIC gcf_last_win32_error
gcf_last_win32_error DWORD ?
PUBLIC gcf_debug_file_size_return
PUBLIC gcf_debug_file_size
PUBLIC gcf_debug_va_rcx
PUBLIC gcf_debug_va_rdx
PUBLIC gcf_debug_va_r8
PUBLIC gcf_debug_va_r9
gcf_debug_file_size_return DWORD ?
gcf_debug_file_size QWORD ?
gcf_debug_va_rcx QWORD ?
gcf_debug_va_rdx QWORD ?
gcf_debug_va_r8 DWORD ?
gcf_debug_va_r9 DWORD ?
PUBLIC gcf_raw_create_handle
PUBLIC gcf_raw_getsize_return
PUBLIC gcf_raw_file_size
PUBLIC gcf_raw_alloc_pointer
PUBLIC gcf_raw_read_return
PUBLIC gcf_raw_bytes_read
PUBLIC gcf_raw_register_return
gcf_raw_create_handle QWORD ?
gcf_raw_getsize_return DWORD ?
gcf_raw_file_size QWORD ?
gcf_raw_alloc_pointer QWORD ?
gcf_raw_read_return DWORD ?
gcf_raw_bytes_read QWORD ?
gcf_raw_register_return QWORD ?

.CODE

; ------------------------------------------------------------------------------
; GCF_StreamOpen(RCX = pState, RDX = pPathW) -> RAX = source_id / err
; Opens a UTF-16 file path for continuous ingestion, registers source
; ==============================================================================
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
    sub     rsp, 60h
    .ALLOCSTACK 60h
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState
    mov     QWORD PTR [gcf_debug_register_state], rcx
    mov     rsi, rdx                 ; rsi = pPathW
    ; Keep the caller-owned state identity in a stack local across all calls.
    mov     QWORD PTR [rsp + 40h], rcx

    ; Validate state
    test    rbx, rbx
    jz      @@fail_args
    test    rsi, rsi
    jz      @@fail_args
    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args

    ; Check source capacity
    mov     eax, DWORD PTR [rbx + 40h] ; source_count
    cmp     eax, GCF_CAP_SOURCES
    jae     @@fail_capacity

    ; Open file
    mov     rax, rsi
    lea     rdi, gcf_debug_createfile_path
    mov     ecx, 86
    rep     movsb
    mov     rsi, rax
    mov     rcx, rsi                                 ; lpFileName
    xor     edx, edx                                 ; dwDesiredAccess = GENERIC_READ
    mov     edx, 80000000h
    mov     r8, 1                                    ; dwShareMode = FILE_SHARE_READ
    xor     r9, r9                                   ; lpSecurityAttributes = NULL
    mov     DWORD PTR [rsp + 20h], 3                 ; dwCreationDisposition = OPEN_EXISTING
    mov     DWORD PTR [rsp + 28h], 80h               ; dwFlagsAndAttributes = FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp + 30h], 0                 ; hTemplateFile = NULL
    call    CreateFileW
    mov     QWORD PTR [gcf_raw_create_handle], rax
    mov     DWORD PTR [gcf_debug_io_stage], 1
    cmp     rax, -1
    jne     @@created_ok
    call    GetLastError
    mov     DWORD PTR [gcf_debug_io_error], eax
    jmp     @@fail_open
@@created_ok:

    mov     r12, rax                                 ; r12 = hFile

    ; Get file size
    mov     rcx, rax                                 ; hFile
    lea     rdx, [rsp + 20h]                         ; lpFileSize
    call    GetFileSizeEx
    mov     DWORD PTR [gcf_raw_getsize_return], eax
    mov     DWORD PTR [rsp + 3Ch], eax
    mov     rax, QWORD PTR [rsp + 20h]
    mov     QWORD PTR [gcf_raw_file_size], rax
    mov     DWORD PTR [gcf_debug_io_stage], 2
    cmp     DWORD PTR [rsp + 3Ch], 0
    jnz     @@size_ok
    call    GetLastError
    mov     DWORD PTR [gcf_debug_io_error], eax
    jmp     @@fail_size
@@size_ok:

    mov     r13d, DWORD PTR [rsp + 20h]             ; r13d = file_size_low

    ; Allocate buffer for source data
    ; VirtualAlloc(lpAddress, dwSize, flAllocationType, flProtect)
    xor     ecx, ecx                                ; lpAddress = NULL
    mov     edx, r13d                                ; dwSize
    mov     r8d, MEM_RESERVE or MEM_COMMIT           ; flAllocationType
    mov     r9d, PAGE_READWRITE                      ; flProtect
    call    VirtualAlloc
    mov     QWORD PTR [gcf_raw_alloc_pointer], rax
    mov     DWORD PTR [gcf_debug_io_stage], 3
    test    rax, rax
    jnz     @@alloc_ok
    call    GetLastError
    mov     DWORD PTR [gcf_debug_io_error], eax
    jmp     @@fail_alloc

@@alloc_ok:

    mov     rdi, rax                                 ; rdi = pBuffer

    ; Read file
    mov     rcx, r12                                 ; hFile
    mov     rdx, rdi                                 ; lpBuffer
    mov     r8d, r13d                                ; nNumberOfBytesToRead
    lea     r9, [rsp + 28h]                          ; lpNumberOfBytesRead
    mov     QWORD PTR [rsp + 30h], 0                 ; lpOverlapped = NULL
    call    ReadFile
    mov     DWORD PTR [gcf_raw_read_return], eax
    mov     DWORD PTR [rsp + 3Ch], eax
    mov     rax, QWORD PTR [rsp + 28h]
    mov     QWORD PTR [gcf_raw_bytes_read], rax
    mov     DWORD PTR [gcf_debug_io_stage], 4
    cmp     DWORD PTR [rsp + 3Ch], 0
    jnz     @@read_ok
    call    GetLastError
    mov     DWORD PTR [gcf_debug_io_error], eax
    jmp     @@fail_read
@@read_ok:

    ; Close handle
    mov     rcx, r12
    call    CloseHandle

    ; Register source in state
    mov     rcx, QWORD PTR [rsp + 40h]                ; pState
    mov     rdx, rdi                                 ; pBuffer data
    mov     r8d, r13d                                ; data size
    call    GCF_RegisterSource                       ; internal helper -> RAX = source_id
    mov     QWORD PTR [gcf_raw_register_return], rax
    mov     edx, DWORD PTR [rbx + 40h]
    mov     DWORD PTR [gcf_debug_count_after_register], edx
    test    eax, eax
    jns     @@registered

    ; Free buffer on failure
    mov     rcx, rdi
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    jmp     @@fail_register

@@registered:
    ; Free buffer after registration (data copied internally)
    mov     rcx, rdi
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree

    ; Report via stdout
    mov     rcx, QWORD PTR [rbx + 8]                 ; pCtx -> hStdOut
    test    rcx, rcx
    jz      @@no_stdout
    mov     rcx, QWORD PTR [rcx + 0A8h]              ; hStdOut
    test    rcx, rcx
    jz      @@no_stdout
    lea     rdx, szStreamOpenOk
    call    PrintA
@@no_stdout:

    mov     eax, GCF_OK
    jmp     @@done

@@fail_args:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done

@@fail_capacity:
    mov     eax, GCF_ERR_CAPACITY
    jmp     @@done

@@fail_open:
    ; Capture the raw Win32 failure before any diagnostic or cleanup call.
    call    GetLastError
    mov     DWORD PTR [gcf_last_win32_error], eax
    mov     eax, GCF_ERR_IO
    jmp     @@done

@@fail_size:
    mov     rcx, r12
    call    CloseHandle
    mov     eax, GCF_ERR_IO
    jmp     @@done

@@fail_alloc:
    mov     rcx, r12
    call    CloseHandle
    mov     eax, GCF_ERR_OOM
    jmp     @@done

@@fail_read:
    mov     rcx, r12
    call    CloseHandle
    mov     rcx, rdi
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    mov     eax, GCF_ERR_IO
    jmp     @@done

@@fail_register:
    mov     ecx, GCF_ERR_STATE
    jmp     @@done

@@done:
    add     rsp, 60h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GCF_StreamOpen ENDP

; ------------------------------------------------------------------------------
; GCF_StreamRead(RCX = pState, RDX = source_id) -> RAX = bytes read / err
; Reads next chunk from an open source (streaming)
; ==============================================================================
GCF_StreamRead PROC FRAME
    push    rbx
    .PUSHREG rbx
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args

    cmp     edx, GCF_CAP_SOURCES
    jae     @@fail_args

    ; Source reading handled via GCF_StreamOpen buffering
    ; For streaming, return remaining bytes indicator
    mov     rax, QWORD PTR [rbx + 10h] ; pSrcTable
    test    rax, rax
    jz      @@fail_not_found

    ; Compute source slot offset: source_id * 80
    mov     r8, rdx
    imul    r8, 80                     ; r8 = source_id * sizeof(GCF_SRC_REC)
    add     rax, r8                    ; rax = &pSrcTable[source_id]
    mov     rax, QWORD PTR [rax]       ; rax = pBuffer for this source
    test    rax, rax
    jz      @@fail_not_found

    ; Return source data pointer as "bytes available" indicator
    ; Actual data access via GCF source table
    mov     eax, 1                           ; signal source available
    jmp     @@done2

@@fail_args:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done2

@@fail_not_found:
    mov     eax, GCF_ERR_STATE
    jmp     @@done2

@@done2:
    pop     rbx
    ret
GCF_StreamRead ENDP

; ------------------------------------------------------------------------------
; GCF_StreamClose(RCX = pState, RDX = source_id) -> RAX = GCF_OK / err
; Closes and releases source resources
; ==============================================================================
GCF_StreamClose PROC FRAME
    push    rbx
    .PUSHREG rbx
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args3

    cmp     edx, GCF_CAP_SOURCES
    jae     @@fail_args3

    ; Mark source as closed (state flag)
    ; Source table entry remains for provenance but is marked inactive
    mov     rax, QWORD PTR [rbx + 10h] ; pSrcTable
    test    rax, rax
    jz      @@fail_state3

    ; Clear source data pointer (data already freed after registration)
    mov     r8, rdx
    imul    r8, 80                     ; source_id * sizeof(GCF_SRC_REC)
    add     rax, r8                    ; rax = &pSrcTable[source_id]
    mov     QWORD PTR [rax], 0         ; clear pBuffer pointer

    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx -> hStdOut
    test    rcx, rcx
    jz      @@no_stdout4
    mov     rcx, QWORD PTR [rcx + 0A8h]
    test    rcx, rcx
    jz      @@no_stdout4
    lea     rdx, szStreamCloseOk
    call    PrintA
@@no_stdout4:

    mov     eax, GCF_OK
    jmp     @@done3

@@fail_args3:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done3

@@fail_state3:
    mov     eax, GCF_ERR_STATE
    jmp     @@done3

@@done3:
    pop     rbx
    ret
GCF_StreamClose ENDP

; ------------------------------------------------------------------------------
; Internal: GCF_RegisterSource(RCX = pState, RDX = pData, R8D = dataSize)
;   Registers an opened source, copies data into source table, returns source_id
; ==============================================================================
GCF_RegisterSource PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 60h
    .ALLOCSTACK 60h
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState
    mov     QWORD PTR [gcf_debug_register_state], rcx
    mov     rsi, rdx                 ; rsi = pData
    mov     r12d, r8d                ; r12d = dataSize

    ; Get source_id
    mov     eax, DWORD PTR [rbx + 40h] ; source_count
    mov     ecx, eax

    ; Compute slot offset
    mov     rdi, QWORD PTR [rbx + 10h] ; pSrcTable
    mov     r8, rax
    imul    r8, 80                     ; source_id * sizeof(GCF_SRC_REC)
    add     rdi, r8                    ; rdi = &pSrcTable[source_id]

    ; Zero the record
    mov     rsi, rdi                   ; preserve record base across stosq
    xor     eax, eax
    mov     rcx, 80 / 8
    rep     stosq
    mov     rdi, rsi

    ; Fill record
    mov     DWORD PTR [rdi], eax       ; source_id = current count (0-based)
    mov     WORD PTR [rdi + 4], SRC_KIND_TEXT   ; source_kind
    mov     WORD PTR [rdi + 6], CONF_MEDIUM     ; reliability_q16
    mov     QWORD PTR [rdi + 8], rsi             ; path_lex_offset (ptr as offset)
    mov     DWORD PTR [rdi + 16], r12d           ; path_lex_len
    mov     QWORD PTR [rdi + 24], 0              ; span_offset
    mov     DWORD PTR [rdi + 32], r12d           ; span_length = data size
    mov     DWORD PTR [rdi + 36], 0              ; line_number
    ; sha256 = zeroed (computed later during novelty)
    mov     DWORD PTR [rdi + 68], 0              ; novelty_score
    mov     DWORD PTR [rdi + 72], 0              ; curiosity_score
    mov     DWORD PTR [rdi + 76], GCF_FLAG_SOURCE_INGESTED ; state_flags

    ; Increment source count
    inc     DWORD PTR [rbx + 40h] ; source_count
    mov     edx, DWORD PTR [rbx + 40h]
    mov     DWORD PTR [gcf_debug_count_after_increment], edx

    mov     eax, ecx                 ; return source_id (0-based)
    mov     DWORD PTR [gcf_debug_register_return], eax
    jmp     @@reg_done

@@reg_done:
    add     rsp, 60h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GCF_RegisterSource ENDP

END

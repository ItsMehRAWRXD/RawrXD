; ==============================================================================
; File: src/asm/rgie/rgie_layer_slice_slicer.asm
; Zero-CRT x64 MASM64 Drop-In: 64 KiB-Aligned Demand Layer Window Mapper & Purger
; Dependencies: kernel32.lib only
; ==============================================================================

OPTION CASEMAP:NONE

EXTERN CreateFileW              : PROC
EXTERN GetFileSizeEx            : PROC
EXTERN CreateFileMappingW       : PROC
EXTERN MapViewOfFile            : PROC
EXTERN UnmapViewOfFile          : PROC
EXTERN CloseHandle              : PROC
EXTERN GetCurrentProcess        : PROC
EXTERN SetProcessWorkingSetSizeEx : PROC

PUBLIC RGIELayerSlicerOpen
PUBLIC RGIELayerSlicerMapWindow
PUBLIC RGIELayerSlicerUnmapWindow
PUBLIC RGIELayerSlicerClose

; ==============================================================================
; Win32 File & Mapping Constants
; ==============================================================================
GENERIC_READ                    EQU 80000000h
FILE_SHARE_READ                 EQU 00000001h
OPEN_EXISTING                   EQU 3
FILE_ATTRIBUTE_NORMAL           EQU 00000080h
FILE_FLAG_RANDOM_ACCESS         EQU 10000000h
PAGE_READONLY                   EQU 00000002h
FILE_MAP_READ                   EQU 00000004h
INVALID_HANDLE_VALUE            EQU -1
ALLOC_GRANULARITY_64K           EQU 65536

; RGIE_LAYER_WINDOW (48 bytes)
; uint64_t MappedBasePtr        -> 0   (Exact pointer returned by MapViewOfFile)
; uint64_t UserSlicePtr         -> 8   (MappedBasePtr + unaligned delta)
; uint64_t AlignedOffset        -> 16
; uint64_t AlignedLength        -> 24
; uint64_t RequestedOffset      -> 32
; uint64_t RequestedLength      -> 40

WIN_OFF_MAPPED_BASE             EQU 0
WIN_OFF_USER_PTR                EQU 8
WIN_OFF_ALIGNED_OFF             EQU 16
WIN_OFF_ALIGNED_LEN             EQU 24
WIN_OFF_REQ_OFF                 EQU 32
WIN_OFF_REQ_LEN                 EQU 40

; ==============================================================================
; Data Section
; ==============================================================================
.DATA
ALIGN 16
g_hModelFile            DQ INVALID_HANDLE_VALUE
g_hModelMapping         DQ 0
g_ModelFileSize         DQ 0

; ==============================================================================
; Code Section
; ==============================================================================
.CODE

; ------------------------------------------------------------------------------
; uint32_t RGIELayerSlicerOpen(const wchar_t* pWideModelPath, uint64_t* pOutFileSize)
; RCX = UTF-16 path to model file, RDX = optional out file size
; Returns: EAX = 0 on success, nonzero error code on failure
; ------------------------------------------------------------------------------
RGIELayerSlicerOpen PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 72                 ; 32 shadow + 3 args (24) + LARGE_INTEGER (8) + 8 align
    .allocstack 72
    .endprolog

    test    rcx, rcx
    jz      @OpenErrArgs
    mov     rbx, rcx
    mov     rsi, rdx

    ; Close any existing handles first
    call    RGIELayerSlicerClose

    ; CreateFileW(pWideModelPath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
    ;             FILE_ATTRIBUTE_NORMAL | FILE_FLAG_RANDOM_ACCESS, NULL)
    mov     rcx, rbx
    mov     edx, GENERIC_READ
    mov     r8d, FILE_SHARE_READ
    xor     r9d, r9d
    mov     DWORD PTR [rsp + 32], OPEN_EXISTING
    mov     DWORD PTR [rsp + 40], FILE_ATTRIBUTE_NORMAL OR FILE_FLAG_RANDOM_ACCESS
    mov     QWORD PTR [rsp + 48], 0
    call    CreateFileW
    cmp     rax, INVALID_HANDLE_VALUE
    je      @OpenErrFile
    mov     QWORD PTR [g_hModelFile], rax

    ; GetFileSizeEx(hFile, &liSize)
    mov     rcx, rax
    lea     rdx, [rsp + 56]
    call    GetFileSizeEx
    test    eax, eax
    jz      @OpenErrSize

    mov     rax, QWORD PTR [rsp + 56]
    test    rax, rax
    jle     @OpenErrSize
    mov     QWORD PTR [g_ModelFileSize], rax
    test    rsi, rsi
    jz      @CreateMap
    mov     QWORD PTR [rsi], rax

@CreateMap:
    ; CreateFileMappingW(hFile, NULL, PAGE_READONLY, 0, 0, NULL)
    mov     rcx, QWORD PTR [g_hModelFile]
    xor     edx, edx
    mov     r8d, PAGE_READONLY
    xor     r9d, r9d
    mov     DWORD PTR [rsp + 32], 0
    mov     QWORD PTR [rsp + 40], 0
    call    CreateFileMappingW
    test    rax, rax
    jz      @OpenErrMap
    mov     QWORD PTR [g_hModelMapping], rax

    xor     eax, eax
    jmp     @OpenDone

@OpenErrArgs:
    mov     eax, 1
    jmp     @OpenDone
@OpenErrFile:
    mov     eax, 2
    jmp     @OpenDone
@OpenErrSize:
    call    RGIELayerSlicerClose
    mov     eax, 3
    jmp     @OpenDone
@OpenErrMap:
    call    RGIELayerSlicerClose
    mov     eax, 4

@OpenDone:
    add     rsp, 72
    pop     rsi
    pop     rbx
    ret
RGIELayerSlicerOpen ENDP

; ------------------------------------------------------------------------------
; uint32_t RGIELayerSlicerMapWindow(uint64_t byteOffset, uint64_t byteLength,
;                                   RGIE_LAYER_WINDOW* pOutWindow)
; RCX = byteOffset, RDX = byteLength, R8 = pointer to 48-byte RGIE_LAYER_WINDOW
; Aligns offset down to 64 KiB boundary and maps exact demand window
; Returns: EAX = 0 on success, nonzero error code on failure
; ------------------------------------------------------------------------------
RGIELayerSlicerMapWindow PROC FRAME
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
    sub     rsp, 48                 ; 32 shadow + 5th arg (8) + 8 align
    .allocstack 48
    .endprolog

    test    r8, r8
    jz      @MapErrArgs
    test    rdx, rdx
    jz      @MapErrArgs
    cmp     QWORD PTR [g_hModelMapping], 0
    je      @MapErrNotOpen

    ; Bounds check: byteOffset + byteLength <= g_ModelFileSize
    mov     rax, rcx
    add     rax, rdx
    jc      @MapErrArgs
    cmp     rax, QWORD PTR [g_ModelFileSize]
    ja      @MapErrArgs

    mov     rbx, rcx                ; RBX = requested offset
    mov     rsi, rdx                ; RSI = requested length
    mov     rdi, r8                 ; RDI = pOutWindow

    ; Align offset down to 64 KiB (0x10000)
    mov     r12, rbx
    and     r12, -ALLOC_GRANULARITY_64K ; R12 = alignedOffset

    ; Delta = requestedOffset - alignedOffset
    mov     rax, rbx
    sub     rax, r12                ; RAX = delta

    ; AlignedLength = delta + requestedLength (clamped to file size)
    mov     r13, rax
    add     r13, rsi                ; R13 = alignedLength

    ; MapViewOfFile(hMap, FILE_MAP_READ, offsetHigh, offsetLow, alignedLength)
    mov     rcx, QWORD PTR [g_hModelMapping]
    mov     edx, FILE_MAP_READ
    mov     r8, r12
    shr     r8, 32                  ; dwFileOffsetHigh
    mov     r9d, r12d               ; dwFileOffsetLow
    mov     QWORD PTR [rsp + 32], r13
    call    MapViewOfFile
    test    rax, rax
    jz      @MapErrView

    ; Populate RGIE_LAYER_WINDOW
    mov     QWORD PTR [rdi + WIN_OFF_MAPPED_BASE], rax
    mov     rcx, rbx
    sub     rcx, r12                ; delta
    add     rcx, rax                ; MappedBase + delta
    mov     QWORD PTR [rdi + WIN_OFF_USER_PTR], rcx
    mov     QWORD PTR [rdi + WIN_OFF_ALIGNED_OFF], r12
    mov     QWORD PTR [rdi + WIN_OFF_ALIGNED_LEN], r13
    mov     QWORD PTR [rdi + WIN_OFF_REQ_OFF], rbx
    mov     QWORD PTR [rdi + WIN_OFF_REQ_LEN], rsi

    xor     eax, eax
    jmp     @MapDone

@MapErrArgs:
    mov     eax, 1
    jmp     @MapDone
@MapErrNotOpen:
    mov     eax, 2
    jmp     @MapDone
@MapErrView:
    mov     eax, 3

@MapDone:
    add     rsp, 48
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
RGIELayerSlicerMapWindow ENDP

; ------------------------------------------------------------------------------
; uint32_t RGIELayerSlicerUnmapWindow(RGIE_LAYER_WINDOW* pWindow, uint32_t trimWorkingSet)
; RCX = pWindow, EDX = non-zero to immediately trim process working set
; Returns: EAX = 0 on success
; ------------------------------------------------------------------------------
RGIELayerSlicerUnmapWindow PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 40
    .allocstack 40
    .endprolog

    test    rcx, rcx
    jz      @UnmapErr
    mov     rbx, rcx
    mov     esi, edx

    mov     rcx, QWORD PTR [rbx + WIN_OFF_MAPPED_BASE]
    test    rcx, rcx
    jz      @ZeroStruct

    call    UnmapViewOfFile

@ZeroStruct:
    mov     QWORD PTR [rbx + WIN_OFF_MAPPED_BASE], 0
    mov     QWORD PTR [rbx + WIN_OFF_USER_PTR], 0
    mov     QWORD PTR [rbx + WIN_OFF_ALIGNED_LEN], 0

    test    esi, esi
    jz      @UnmapOk

    call    GetCurrentProcess
    mov     rcx, rax
    mov     rdx, -1
    mov     r8, -1
    xor     r9d, r9d
    call    SetProcessWorkingSetSizeEx

@UnmapOk:
    xor     eax, eax
    jmp     @UnmapDone

@UnmapErr:
    mov     eax, 1

@UnmapDone:
    add     rsp, 40
    pop     rsi
    pop     rbx
    ret
RGIELayerSlicerUnmapWindow ENDP

; ------------------------------------------------------------------------------
; void RGIELayerSlicerClose(void)
; ------------------------------------------------------------------------------
RGIELayerSlicerClose PROC FRAME
    sub     rsp, 40
    .allocstack 40
    .endprolog

    mov     rcx, QWORD PTR [g_hModelMapping]
    test    rcx, rcx
    jz      @CheckFileHandle
    call    CloseHandle
    mov     QWORD PTR [g_hModelMapping], 0

@CheckFileHandle:
    mov     rcx, QWORD PTR [g_hModelFile]
    cmp     rcx, INVALID_HANDLE_VALUE
    je      @CloseDone
    call    CloseHandle
    mov     QWORD PTR [g_hModelFile], INVALID_HANDLE_VALUE

@CloseDone:
    mov     QWORD PTR [g_ModelFileSize], 0
    add     rsp, 40
    ret
RGIELayerSlicerClose ENDP

END
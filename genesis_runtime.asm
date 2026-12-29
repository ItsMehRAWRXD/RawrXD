OPTION CASEMAP:NONE

EXTERNDEF PrintA:PROC
EXTERNDEF PrintU32:PROC
EXTERNDEF CreateFileA:PROC
EXTERNDEF WriteFile:PROC
EXTERNDEF CloseHandle:PROC
EXTERNDEF VirtualAlloc:PROC
EXTERNDEF VirtualFree:PROC
EXTERNDEF Genesis_Destroy:PROC
EXTERNDEF GetLastError:PROC

INCLUDE genesis_g19.inc

.DATA
ALIGN 8
szMkCreateStart   DB "CREATE_START", 13, 10, 0
szMkCreateDone    DB "CREATE_DONE", 13, 10, 0
szMkAllocStart    DB "ALLOC_START", 13, 10, 0
szMkAllocDone     DB "ALLOC_DONE", 13, 10, 0
szMkEdgeNext      DB "ALLOC_EDGENEXT", 13, 10, 0
szMkAllocEdgeNext DB "ALLOC_EDGENEXT", 13, 10, 0
szAllocDiagPath   DB 'C:\Temp\alloc_diag.bin', 0
GenesisDiagStage  DD 0

.CODE

; AllocateArena PROC FRAME
; RCX = byte count, RDX = protection
; Returns: RAX = base or NULL
AllocateArena PROC FRAME
    sub     rsp, 58h
    .ALLOCSTACK 58h
    .ENDPROLOG
    mov     r10, rcx                    ; r10 = dwSize (saved before zeroing RCX)
    xor     ecx, ecx                    ; RCX = 0 (lpAddress = NULL)
    mov     rdx, r10                    ; RDX = dwSize (saved value)
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    add     rsp, 58h
    ret
AllocateArena ENDP

; FreeArena PROC FRAME
; RCX = base address to free
FreeArena PROC FRAME
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov     rcx, [rcx]                  ; load base address from pointer
    xor     edx, edx                    ; dwSize = 0 (MEM_RELEASE ignores size)
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    add     rsp, 28h
    ret
FreeArena ENDP

.CODE

; Genesis_Create - create a new Genesis context
; RCX = context size (bytes)
; Returns: RAX = context pointer or NULL on failure
Genesis_Create PROC FRAME
    push    rbx
    push    rdi
    sub     rsp, 78h
    .ENDPROLOG

    mov     r10, rcx                    ; r10 = allocation size
    xor     ecx, ecx                    ; RCX = 0 (lpAddress = NULL)
    mov     rdx, r10                    ; RDX = dwSize
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    mov     [rbx].GENESIS_CTX.pConcepts, rax
    test    rax, rax
    jz      create_fail

    ; Initialize concept hash table (-1 = empty sentinel)
    mov     rdi, rax
    mov     ecx, INIT_CAP_CONCEPTS
    mov     eax, -1
    rep     stosd

    mov     eax, 0
    ret

create_fail:
    mov     eax, 1
    ret

Genesis_Create ENDP

END
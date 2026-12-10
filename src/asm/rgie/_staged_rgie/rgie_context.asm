__IMPL_RgieContext_Create EQU 1
__IMPL_RgieContext_Destroy EQU 1
__IMPL_RgieContext_Alloc EQU 1
__IMPL_RgieContext_Reset EQU 1
;==============================================================================
; rgie_context.asm ??? Request-Scoped Context (RGIE Module 010)
; Allocates and manages the RGIE context block and per-request working memory.
;==============================================================================

INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC

.CODE

CTX_BLOCK_SIZE    EQU 512
DEFAULT_WORK_MEM  EQU 65536

;---------------------------------------------------------------------------
; RgieContext_Create
;   rcx = mode (execution mode)
; Returns: rax = pointer to zeroed context block, or NULL.
;---------------------------------------------------------------------------
PUBLIC RgieContext_Create
RgieContext_Create PROC
    push rbx
    mov rbx, ecx              ; rbx = mode (preserve arg)
    call GetProcessHeap       ; rax = heap
    mov rcx, rax              ; hHeap
    mov rdx, 0                ; dwFlags
    mov r8, CTX_BLOCK_SIZE    ; dwBytes
    call HeapAlloc            ; rax = ptr
    test rax, rax
    jz @@fail
    ; zero block: rcx=ptr, rdx=count, al=0
    mov rdi, rax
    mov rcx, CTX_BLOCK_SIZE
    xor al, al
    rep stosb
    ; store magic and mode
    mov qword [rax + CTX_magic], RGIE_MAGIC
    mov [rax + CTX_mode], ebx
    mov edx, RGIE_OK
    mov [rax + CTX_status], edx
    pop rbx
    ret
.@@@@fail:
    xor rax, rax
    pop rbx
    ret
RgieContext_Create ENDP

;---------------------------------------------------------------------------
; RgieContext_Destroy
;   rcx = ctx pointer
;---------------------------------------------------------------------------
PUBLIC RgieContext_Destroy
RgieContext_Destroy PROC
    push rbx
    mov rbx, rcx              ; rbx = ctx ptr (preserve)
    call GetProcessHeap       ; rax = heap
    mov rcx, rax              ; hHeap
    mov rdx, 0                ; dwFlags
    mov r8, rbx               ; lpMem
    call HeapFree
    pop rbx
    ret
RgieContext_Destroy ENDP

;---------------------------------------------------------------------------
; RgieContext_Alloc
;   rcx = ctx
;   rdx = size in bytes
; Returns: rax = allocated pointer from process heap, or NULL.
;---------------------------------------------------------------------------
PUBLIC RgieContext_Alloc
RgieContext_Alloc PROC
    push rbx
    mov rbx, rdx              ; rbx = size
    call GetProcessHeap       ; rax = heap
    mov rcx, rax              ; hHeap
    mov rdx, 0                ; dwFlags
    mov r8, rbx               ; dwBytes
    call HeapAlloc            ; rax = ptr
    pop rbx
    ret
RgieContext_Alloc ENDP

;---------------------------------------------------------------------------
; RgieContext_Reset
;   rcx = ctx
; Zeroes working fields, keeps magic/mode.
;---------------------------------------------------------------------------
PUBLIC RgieContext_Reset
RgieContext_Reset PROC
    push rdi
    mov rdi, rcx
    mov rcx, CTX_BLOCK_SIZE - 16   ; skip magic(8)+mode(8)=16? keep magic+mode
    add rdi, 16                    ; start after magic+mode
    xor al, al
    rep stosb
    mov qword [rcx + CTX_magic], RGIE_MAGIC
    pop rdi
    ret
RgieContext_Reset ENDP
END

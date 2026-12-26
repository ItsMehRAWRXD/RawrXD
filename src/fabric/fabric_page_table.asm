; ============================================================================
; fabric_page_table.asm — Single Authoritative Page Table Owner (x64 MASM)
; ============================================================================
; Fixes defect-ledger items:
;   - D-DUP-01: Single owner of g_page_table_base, g_page_count, g_page_capacity,
;     g_page_lock, g_page_generation_seq, g_page_access_seq (all PUBLIC).
;   - D-INIT-01: Correct VirtualAlloc(NULL, bytes, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE).
;   - D-INIT-02: Explicit RDI = base for rep stosq zero-initialization.
;   - D-INIT-03: Preserves caller page_count into g_page_count & g_page_capacity.
;   - D-ABI-03: Proper .pushreg unwind metadata & 16-byte stack alignment.
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE fabric_layout.inc

EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC
EXTERN FabricFreeExtent:PROC

includelib kernel32.lib

PUBLIC FabricPageTableInit
PUBLIC FabricPageTableShutdown
PUBLIC g_page_table_base
PUBLIC g_page_count
PUBLIC g_page_capacity
PUBLIC g_page_lock
PUBLIC g_page_generation_seq
PUBLIC g_page_access_seq

.data
ALIGN 8
g_page_table_base       QWORD 0
g_page_count            DWORD 0
g_page_capacity         DWORD 0
g_page_lock             QWORD 0
g_page_generation_seq   QWORD 0
g_page_access_seq       QWORD 0

.code

; int FabricPageTableInit(uint32_t page_count, uint64_t reserved_cursor) -> 0 OK, nonzero error
; Entry RSP: 8 mod 16. 3 pushes (24B) + 20h (32B) = 56B -> RSP 0 mod 16.
FabricPageTableInit PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 20h
    .allocstack 20h
    .endprolog

    test ecx, ecx
    jz  fpti_invalid
    cmp ecx, FABRIC_PAGE_MAX
    ja  fpti_invalid
    cmp qword ptr [g_page_table_base], 0
    jne fpti_invalid

    mov ebx, ecx                    ; ebx = page_count

    ; VirtualAlloc(NULL, page_count * 64, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)
    mov rdx, rbx
    shl rdx, PAGE_ENTRY_SHIFT
    xor ecx, ecx
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  fpti_oom
    mov rsi, rax                    ; rsi = base pointer

    ; Zero-initialize entire table with RDI = base
    mov rdi, rsi
    mov rcx, rbx
    shl rcx, PAGE_ENTRY_SHIFT - 3   ; QWORD count
    xor eax, eax
    cld
    rep stosq

    mov qword ptr [g_page_table_base], rsi
    mov dword ptr [g_page_count], ebx
    mov dword ptr [g_page_capacity], ebx
    mov qword ptr [g_page_generation_seq], 0
    mov qword ptr [g_page_access_seq], 0

    xor eax, eax                    ; FABRIC_STATUS_OK
    add rsp, 20h
    pop rdi
    pop rsi
    pop rbx
    ret

fpti_oom:
    mov eax, FABRIC_STATUS_ERR_OOM
    add rsp, 20h
    pop rdi
    pop rsi
    pop rbx
    ret

fpti_invalid:
    mov eax, FABRIC_STATUS_ERR_INVALID
    add rsp, 20h
    pop rdi
    pop rsi
    pop rbx
    ret
FabricPageTableInit ENDP

; int FabricPageTableShutdown(void) -> 1 success
; Entry RSP: 8 mod 16. 3 pushes (24B) + 20h (32B) = 56B -> RSP 0 mod 16.
FabricPageTableShutdown PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 20h
    .allocstack 20h
    .endprolog

    lea rcx, [g_page_lock]
    call AcquireSRWLockExclusive

    mov rsi, qword ptr [g_page_table_base]
    test rsi, rsi
    jz  fpts_unlock_done

    mov edi, dword ptr [g_page_capacity]
    xor ebx, ebx
fpts_loop:
    cmp ebx, edi
    jae fpts_free_table
    mov rax, rbx
    shl rax, PAGE_ENTRY_SHIFT
    add rax, rsi
    mov rcx, qword ptr [rax + PAGE_OFF_ADDR]
    test rcx, rcx
    jz  fpts_next
    mov rdx, qword ptr [rax + PAGE_OFF_ALLOC_BYTES]
    mov qword ptr [rax + PAGE_OFF_ADDR], 0
    mov qword ptr [rax + PAGE_OFF_ALLOC_BYTES], 0
    mov dword ptr [rax + PAGE_OFF_STATE], PAGE_EMPTY
    mov dword ptr [rax + PAGE_OFF_PIN_COUNT], 0
    call FabricFreeExtent
fpts_next:
    inc ebx
    jmp fpts_loop

fpts_free_table:
    mov rcx, rsi
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov qword ptr [g_page_table_base], 0
    mov dword ptr [g_page_count], 0
    mov dword ptr [g_page_capacity], 0

fpts_unlock_done:
    lea rcx, [g_page_lock]
    call ReleaseSRWLockExclusive

    mov eax, 1
    add rsp, 20h
    pop rdi
    pop rsi
    pop rbx
    ret
FabricPageTableShutdown ENDP

END

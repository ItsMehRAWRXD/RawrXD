; ============================================================================
; RawrXD Fabric Paging - Page Table
; Target: Windows x64 / MASM ml64
;
; Page entry (32 bytes):
;   +00h QWORD fabric_addr   (virtual address in fabric space; 0 if EMPTY)
;   +08h QWORD shard_offset  (offset within source shard)
;   +10h DWORD shard_slot    (index into FabricShardTable)
;   +14h DWORD length        (bytes)
;   +18h DWORD state         (0=EMPTY, 1=LOADING, 2=RESIDENT, 3=EVICTING)
;   +1Ch DWORD pin_count     (active leases)
;
; Public:
;   FabricPageTableInit     (RCX=page_count, RDX=initial_cursor) -> 0 ok
;   FabricPageTableShutdown -> 0
;
; FabricPageAcquire / FabricPageRelease / FabricPageEvict live in
; fabric_physical.asm.
;
; No third-party dependencies. Uses Windows kernel32 APIs only.
; ============================================================================

option casemap:none

includelib kernel32.lib

EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC

PUBLIC FabricPageTableInit
PUBLIC FabricPageTableShutdown
PUBLIC g_page_table_base
PUBLIC g_page_capacity

PAGE_ENTRY_SHIFT   EQU 5
PAGE_MAX           EQU 65536
MEM_COMMIT_RESERVE EQU 3000h
MEM_RELEASE        EQU 8000h
PAGE_READWRITE     EQU 4

.data
ALIGN 8
g_page_table_base QWORD 0
g_page_cursor     QWORD 0
g_page_capacity   DWORD 0

.code

FabricPageTableInit PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog

    test ecx, ecx
    jz fpti_bad
    cmp ecx, PAGE_MAX
    ja fpti_bad
    cmp qword ptr g_page_table_base, 0
    jne fpti_bad

    mov dword ptr [rsp+20h], ecx
    mov qword ptr [rsp+28h], rdx

    mov edx, ecx
    shl edx, PAGE_ENTRY_SHIFT
    xor ecx, ecx
    mov r8d, MEM_COMMIT_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc                 ; fresh pages are zero-filled
    test rax, rax
    jz fpti_nomem

    mov qword ptr g_page_table_base, rax
    mov ecx, dword ptr [rsp+20h]
    mov dword ptr g_page_capacity, ecx
    mov rcx, qword ptr [rsp+28h]
    mov qword ptr g_page_cursor, rcx
    xor eax, eax
    jmp fpti_done

fpti_nomem:
    mov eax, 1
    jmp fpti_done
fpti_bad:
    mov eax, 2
fpti_done:
    add rsp, 38h
    ret
FabricPageTableInit ENDP

FabricPageTableShutdown PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    mov rcx, qword ptr g_page_table_base
    test rcx, rcx
    jz fpts_done
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov qword ptr g_page_table_base, 0
    mov dword ptr g_page_capacity, 0
    mov qword ptr g_page_cursor, 0
fpts_done:
    xor eax, eax
    add rsp, 28h
    ret
FabricPageTableShutdown ENDP

END

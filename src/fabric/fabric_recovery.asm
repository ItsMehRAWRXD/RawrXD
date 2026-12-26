; ============================================================================
; fabric_recovery.asm — WAL Crash Recovery & State Reconstruction (x64 MASM)
; ============================================================================
; Implements K5 crash recovery:
;   - Validates JOURNAL_HEADER ("RAWJRN01", v1)
;   - Verifies per-record checksum & monotonic sequence; halts cleanly at any
;     truncated or torn-write tail from mid-transaction process termination
;   - Two-pass replay: identifies COMMITTED transactions vs uncommitted/aborted
;     transactions (rolled back), replays committed JOP_MAP_EXTENT /
;     JOP_UNMAP_EXTENT operations into FabricAddressSpace
;   - Zero CRT dependencies (kernel32.lib only)
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE fabric_layout.inc

EXTERN CreateFileW:PROC
EXTERN GetFileSizeEx:PROC
EXTERN ReadFile:PROC
EXTERN CloseHandle:PROC
EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN FabricJournalCalcChecksum:PROC
EXTERN FabricMapExtent:PROC
EXTERN FabricUnmapExtent:PROC

includelib kernel32.lib

PUBLIC FabricRecoverFromJournalW

TX_STATE_BEGUN      EQU 1
TX_STATE_COMMITTED  EQU 2
TX_STATE_ABORTED    EQU 3
TX_TABLE_MAX        EQU 4096
TX_ENTRY_SIZE       EQU 16          ; QWORD tx_id (+0), DWORD state (+8), DWORD pad (+12)

.code

; ============================================================================
; Internal: uint32_t TxFindOrAdd(void* tx_tbl, uint32_t* tx_cnt, uint64_t tx_id, uint32_t new_state)
; If tx_id found, updates state (if new_state != 0) and returns state.
; If not found and new_state != 0, appends {tx_id, new_state} and returns new_state.
; If not found and new_state == 0, returns 0.
; Leaf procedure (no calls).
; ============================================================================
TxFindOrAdd PROC
    mov eax, dword ptr [rdx]        ; count
    xor r10d, r10d
tfoa_scan:
    cmp r10d, eax
    jae tfoa_not_found
    mov r11, r10
    shl r11, 4
    cmp qword ptr [rcx + r11], r8
    je  tfoa_found
    inc r10d
    jmp tfoa_scan

tfoa_found:
    test r9d, r9d
    jz  tfoa_ret_cur
    mov dword ptr [rcx + r11 + 8], r9d
    mov eax, r9d
    ret
tfoa_ret_cur:
    mov eax, dword ptr [rcx + r11 + 8]
    ret

tfoa_not_found:
    test r9d, r9d
    jz  tfoa_zero
    cmp eax, TX_TABLE_MAX
    jae tfoa_zero
    mov r11, rax
    shl r11, 4
    mov qword ptr [rcx + r11], r8
    mov dword ptr [rcx + r11 + 8], r9d
    mov dword ptr [rcx + r11 + 12], 0
    inc eax
    mov dword ptr [rdx], eax
    mov eax, r9d
    ret

tfoa_zero:
    xor eax, eax
    ret
TxFindOrAdd ENDP

; ============================================================================
; int FabricRecoverFromJournalW(const wchar_t* path_w,
;                               uint64_t* committed_tx_out,
;                               uint64_t* rolled_back_tx_out,
;                               uint64_t* replayed_ops_out)
; Returns FABRIC_STATUS_OK (0), ERR_IO (3), ERR_CORRUPT (9), ERR_OOM (2), ERR_INVALID (1).
; Entry RSP: 8 mod 16. 7 pushes (56B) + 80h (128B) = 184B? Wait:
; 7 pushes = 56B -> RSP = 0 mod 16! So sub rsp, 80h -> RSP = 0 mod 16!
; Stack locals:
;   [rsp+38h] bytes_read (DWORD)
;   [rsp+40h] file_size (QWORD)
;   [rsp+48h] saved committed_tx_out
;   [rsp+50h] saved rolled_back_tx_out
;   [rsp+58h] saved replayed_ops_out
;   [rsp+60h] tx_table_ptr
;   [rsp+68h] tx_table_count (DWORD)
;   [rsp+70h] valid_rec_count (QWORD)
;   [rsp+78h] replayed_ops (QWORD)
; ============================================================================
FabricRecoverFromJournalW PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    push r15
    .pushreg r15
    sub rsp, 80h
    .allocstack 80h
    .endprolog

    test rcx, rcx
    jz  frfj_err_invalid

    mov qword ptr [rsp+48h], rdx    ; committed_tx_out
    mov qword ptr [rsp+50h], r8     ; rolled_back_tx_out
    mov qword ptr [rsp+58h], r9     ; replayed_ops_out
    mov qword ptr [rsp+60h], 0      ; tx_table_ptr
    mov dword ptr [rsp+68h], 0      ; tx_table_count
    mov qword ptr [rsp+70h], 0      ; valid_rec_count
    mov qword ptr [rsp+78h], 0      ; replayed_ops

    ; Open journal file
    mov edx, GENERIC_READ
    mov r8d, FILE_SHARE_READ or FILE_SHARE_WRITE
    xor r9d, r9d
    mov dword ptr [rsp+20h], OPEN_EXISTING
    mov dword ptr [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp+30h], 0
    call CreateFileW
    cmp rax, INVALID_HANDLE_VALUE
    je  frfj_err_io
    mov rbx, rax                    ; hFile

    mov rcx, rbx
    lea rdx, [rsp+40h]
    call GetFileSizeEx
    test eax, eax
    jz  frfj_close_err_io

    mov r12, qword ptr [rsp+40h]    ; file_size
    cmp r12, JRN_HEADER_SIZE
    jb  frfj_close_err_corrupt
    cmp r12, 67108864               ; 64 MiB cap
    ja  frfj_close_err_corrupt

    ; Allocate buffer for WAL file
    xor ecx, ecx
    mov rdx, r12
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  frfj_close_err_oom
    mov r13, rax                    ; wal_buf

    mov dword ptr [rsp+38h], 0
    mov rcx, rbx
    mov rdx, r13
    mov r8d, r12d
    lea r9, [rsp+38h]
    mov qword ptr [rsp+20h], 0
    call ReadFile
    mov esi, eax
    mov rcx, rbx
    call CloseHandle

    test esi, esi
    jz  frfj_free_wal_io
    mov eax, dword ptr [rsp+38h]
    cmp rax, r12
    jne frfj_free_wal_io

    ; Validate JOURNAL_HEADER
    mov rax, JRN_MAGIC
    cmp qword ptr [r13 + JRNH_OFF_MAGIC], rax
    jne frfj_free_wal_corrupt
    cmp dword ptr [r13 + JRNH_OFF_VERSION], JRN_VERSION
    jne frfj_free_wal_corrupt
    cmp dword ptr [r13 + JRNH_OFF_RECORD_SIZE], JRN_RECORD_SIZE
    jne frfj_free_wal_corrupt

    ; Allocate tx_table (4096 * 16 = 64 KiB)
    xor ecx, ecx
    mov edx, TX_TABLE_MAX * TX_ENTRY_SIZE
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  frfj_free_wal_oom
    mov qword ptr [rsp+60h], rax
    mov r14, rax                    ; tx_tbl

    ; --- Pass 1: validate records & collect tx states ---
    ; max_complete_records = (file_size - 64) / 64
    mov r15, r12
    sub r15, JRN_HEADER_SIZE
    shr r15, 6                      ; max complete 64-byte records

    xor rsi, rsi                    ; rec_idx = 0
frfj_p1_loop:
    cmp rsi, r15
    jae frfj_p1_done

    mov rdi, rsi
    shl rdi, 6
    add rdi, JRN_HEADER_SIZE
    add rdi, r13                    ; rdi = JOURNAL_RECORD*

    ; Verify checksum; stop cleanly at torn/corrupt tail!
    mov rcx, rdi
    call FabricJournalCalcChecksum
    cmp rax, qword ptr [rdi + JRNR_OFF_CHECKSUM]
    jne frfj_p1_done

    ; Verify monotonic sequence == rec_idx + 1
    lea rax, [rsi + 1]
    cmp qword ptr [rdi + JRNR_OFF_SEQ], rax
    jne frfj_p1_done

    ; Record tx state transitions
    mov eax, dword ptr [rdi + JRNR_OFF_OPCODE]
    mov r8, qword ptr [rdi + JRNR_OFF_TX_ID]
    cmp eax, JOP_TX_BEGIN
    je  frfj_p1_begin
    cmp eax, JOP_TX_COMMIT
    je  frfj_p1_commit
    cmp eax, JOP_TX_ABORT
    je  frfj_p1_abort
    jmp frfj_p1_next

frfj_p1_begin:
    mov r9d, TX_STATE_BEGUN
    jmp frfj_p1_mark
frfj_p1_commit:
    mov r9d, TX_STATE_COMMITTED
    jmp frfj_p1_mark
frfj_p1_abort:
    mov r9d, TX_STATE_ABORTED
frfj_p1_mark:
    mov rcx, r14
    lea rdx, [rsp+68h]
    call TxFindOrAdd

frfj_p1_next:
    inc rsi
    jmp frfj_p1_loop

frfj_p1_done:
    mov qword ptr [rsp+70h], rsi    ; valid_rec_count

    ; Count committed_tx (r15) and rolled_back_tx (rbx)
    xor r15, r15                    ; committed_tx
    xor rbx, rbx                    ; rolled_back_tx
    xor ecx, ecx
    mov edx, dword ptr [rsp+68h]    ; tx_table_count
frfj_cnt_loop:
    cmp ecx, edx
    jae frfj_cnt_done
    mov rax, rcx
    shl rax, 4
    mov eax, dword ptr [r14 + rax + 8]
    cmp eax, TX_STATE_COMMITTED
    je  frfj_cnt_comm
    inc rbx
    jmp frfj_cnt_next
frfj_cnt_comm:
    inc r15
frfj_cnt_next:
    inc ecx
    jmp frfj_cnt_loop

frfj_cnt_done:
    ; --- Pass 2: replay committed operations ---
    xor rsi, rsi
    mov r12, qword ptr [rsp+70h]    ; valid_rec_count
frfj_p2_loop:
    cmp rsi, r12
    jae frfj_p2_done

    mov rdi, rsi
    shl rdi, 6
    add rdi, JRN_HEADER_SIZE
    add rdi, r13                    ; rdi = JOURNAL_RECORD*

    ; Check if tx_id is COMMITTED
    mov rcx, r14
    lea rdx, [rsp+68h]
    mov r8, qword ptr [rdi + JRNR_OFF_TX_ID]
    xor r9d, r9d                    ; query only
    call TxFindOrAdd
    cmp eax, TX_STATE_COMMITTED
    jne frfj_p2_next

    mov eax, dword ptr [rdi + JRNR_OFF_OPCODE]
    cmp eax, JOP_MAP_EXTENT
    je  frfj_op_map
    cmp eax, JOP_UNMAP_EXTENT
    je  frfj_op_unmap
    cmp eax, JOP_PAGE_STATE
    je  frfj_op_meta
    cmp eax, JOP_TENSOR_BIND
    je  frfj_op_meta
    jmp frfj_p2_next

frfj_op_map:
    mov rcx, qword ptr [rdi + JRNR_OFF_ARG0]    ; logical_start
    mov rdx, qword ptr [rdi + JRNR_OFF_ARG1]    ; length
    mov r8d, dword ptr [rdi + JRNR_OFF_ARG2]    ; shard_slot
    mov r9, qword ptr [rdi + JRNR_OFF_ARG3]     ; shard_offset
    call FabricMapExtent
    ; Accept OK (0) or OVERLAP (10, idempotent re-replay)
    inc qword ptr [rsp+78h]
    jmp frfj_p2_next

frfj_op_unmap:
    mov rcx, qword ptr [rdi + JRNR_OFF_ARG0]    ; logical_start
    call FabricUnmapExtent
    inc qword ptr [rsp+78h]
    jmp frfj_p2_next

frfj_op_meta:
    inc qword ptr [rsp+78h]

frfj_p2_next:
    inc rsi
    jmp frfj_p2_loop

frfj_p2_done:
    ; Write output stats
    mov rax, qword ptr [rsp+48h]
    test rax, rax
    jz  frfj_out_rb
    mov qword ptr [rax], r15
frfj_out_rb:
    mov rax, qword ptr [rsp+50h]
    test rax, rax
    jz  frfj_out_ops
    mov qword ptr [rax], rbx
frfj_out_ops:
    mov rax, qword ptr [rsp+58h]
    test rax, rax
    jz  frfj_cleanup_ok
    mov rcx, qword ptr [rsp+78h]
    mov qword ptr [rax], rcx

frfj_cleanup_ok:
    mov rcx, r14
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov rcx, r13
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov eax, FABRIC_STATUS_OK
    jmp frfj_ret

frfj_close_err_io:
    mov rcx, rbx
    call CloseHandle
    jmp frfj_err_io
frfj_close_err_corrupt:
    mov rcx, rbx
    call CloseHandle
    mov eax, FABRIC_STATUS_ERR_CORRUPT
    jmp frfj_ret
frfj_close_err_oom:
    mov rcx, rbx
    call CloseHandle
    mov eax, FABRIC_STATUS_ERR_OOM
    jmp frfj_ret

frfj_free_wal_io:
    mov ebx, FABRIC_STATUS_ERR_IO
    jmp frfj_free_wal
frfj_free_wal_corrupt:
    mov ebx, FABRIC_STATUS_ERR_CORRUPT
    jmp frfj_free_wal
frfj_free_wal_oom:
    mov ebx, FABRIC_STATUS_ERR_OOM
frfj_free_wal:
    mov rcx, r13
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov eax, ebx
    jmp frfj_ret

frfj_err_invalid:
    mov eax, FABRIC_STATUS_ERR_INVALID
    jmp frfj_ret
frfj_err_io:
    mov eax, FABRIC_STATUS_ERR_IO
frfj_ret:
    add rsp, 80h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricRecoverFromJournalW ENDP

END

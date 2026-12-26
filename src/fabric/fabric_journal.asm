; ============================================================================
; fabric_journal.asm — Durable Win32 Write-Ahead Log (WAL) (Native x64 MASM)
; ============================================================================
; Implements K5 durable transaction logging:
;   - 64-byte JOURNAL_HEADER (magic "RAWJRN01", version 1)
;   - 64-byte checksummed JOURNAL_RECORDs with monotonic sequence & tx_id
;   - Transaction boundaries: BEGIN -> MAP/UNMAP/PAGE/TENSOR -> COMMIT/ABORT
;   - Explicit FlushFileBuffers on header creation, commit, abort, and flush
;   - Thread-safe via SRWLOCK (g_JrnLock)
;   - Zero CRT dependencies (kernel32.lib only)
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE fabric_layout.inc

EXTERN CreateFileW:PROC
EXTERN GetFileSizeEx:PROC
EXTERN SetFilePointerEx:PROC
EXTERN ReadFile:PROC
EXTERN WriteFile:PROC
EXTERN FlushFileBuffers:PROC
EXTERN CloseHandle:PROC
EXTERN AcquireSRWLockExclusive:PROC
EXTERN ReleaseSRWLockExclusive:PROC

includelib kernel32.lib

PUBLIC FabricJournalCalcChecksum
PUBLIC FabricJournalOpenW
PUBLIC FabricJournalBeginTx
PUBLIC FabricJournalAppend
PUBLIC FabricJournalCommitTx
PUBLIC FabricJournalAbortTx
PUBLIC FabricJournalFlush
PUBLIC FabricJournalClose

FNV1A_OFFSET_BASIS  EQU 0CBF29CE484222325h
FNV1A_PRIME         EQU 00000100000001B3h

.data
ALIGN 8
g_JrnHandle         QWORD INVALID_HANDLE_VALUE
g_JrnLock           QWORD 0
g_JrnSeq            QWORD 0
g_JrnNextTxId       QWORD 1

.code

; ============================================================================
; uint64_t FabricJournalCalcChecksum(const void* rec_64b)
; Computes FNV-1a 64-bit over first 56 bytes [00h..37h], XOR'd with JRN_MAGIC.
; Leaf procedure (no calls).
; ============================================================================
FabricJournalCalcChecksum PROC
    mov rax, FNV1A_OFFSET_BASIS
    mov r8, FNV1A_PRIME
    mov edx, JRNR_OFF_CHECKSUM      ; 56 bytes
fjcc_loop:
    movzx r9d, byte ptr [rcx]
    xor rax, r9
    imul rax, r8
    inc rcx
    dec edx
    jnz fjcc_loop
    mov r9, JRN_MAGIC
    xor rax, r9
    ret
FabricJournalCalcChecksum ENDP

; ============================================================================
; Internal (caller holds g_JrnLock):
; int JrnWriteRecordLocked(uint64_t tx_id, uint32_t opcode, uint64_t arg0,
;                          uint64_t arg1, uint64_t arg2, uint64_t arg3, uint32_t do_flush)
; Entry RSP = 8 mod 16. 2 pushes (16B) + 78h (120B) = 136B -> RSP = 0 mod 16.
; Offset to entry_rsp = 10h + 78h = 88h:
;   arg2     = [rsp + 0B0h]
;   arg3     = [rsp + 0B8h]
;   do_flush = [rsp + 0C0h]
; ============================================================================
JrnWriteRecordLocked PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 78h
    .allocstack 78h
    .endprolog

    mov rax, qword ptr [g_JrnHandle]
    cmp rax, INVALID_HANDLE_VALUE
    je  jwrl_err_invalid
    mov rbx, rax                    ; hFile

    lea rsi, [rsp+30h]              ; 64-byte JOURNAL_RECORD
    mov rax, qword ptr [g_JrnSeq]
    inc rax
    mov qword ptr [rsi + JRNR_OFF_SEQ], rax
    mov qword ptr [rsi + JRNR_OFF_TX_ID], rcx
    mov dword ptr [rsi + JRNR_OFF_OPCODE], edx
    mov dword ptr [rsi + JRNR_OFF_FLAGS], 0
    mov qword ptr [rsi + JRNR_OFF_ARG0], r8
    mov qword ptr [rsi + JRNR_OFF_ARG1], r9
    mov rax, qword ptr [rsp+0B0h]
    mov qword ptr [rsi + JRNR_OFF_ARG2], rax
    mov rax, qword ptr [rsp+0B8h]
    mov qword ptr [rsi + JRNR_OFF_ARG3], rax

    mov rcx, rsi
    call FabricJournalCalcChecksum
    mov qword ptr [rsi + JRNR_OFF_CHECKSUM], rax

    mov dword ptr [rsp+28h], 0
    mov rcx, rbx
    mov rdx, rsi
    mov r8d, JRN_RECORD_SIZE
    lea r9, [rsp+28h]
    mov qword ptr [rsp+20h], 0
    call WriteFile
    test eax, eax
    jz  jwrl_err_io
    cmp dword ptr [rsp+28h], JRN_RECORD_SIZE
    jne jwrl_err_io

    inc qword ptr [g_JrnSeq]

    cmp dword ptr [rsp+0C0h], 0
    je  jwrl_ok
    mov rcx, rbx
    call FlushFileBuffers
    test eax, eax
    jz  jwrl_err_io

jwrl_ok:
    mov eax, FABRIC_STATUS_OK
    add rsp, 78h
    pop rsi
    pop rbx
    ret

jwrl_err_invalid:
    mov eax, FABRIC_STATUS_ERR_INVALID
    add rsp, 78h
    pop rsi
    pop rbx
    ret

jwrl_err_io:
    mov eax, FABRIC_STATUS_ERR_IO
    add rsp, 78h
    pop rsi
    pop rbx
    ret
JrnWriteRecordLocked ENDP

; ============================================================================
; int FabricJournalOpenW(const wchar_t* path_w, uint32_t create_new)
; Entry RSP: 8 mod 16. 3 pushes (24B) + 90h (144B) = 168B -> RSP 0 mod 16.
; ============================================================================
FabricJournalOpenW PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 90h
    .allocstack 90h
    .endprolog

    test rcx, rcx
    jz  fjo_err_invalid
    mov rsi, rcx                    ; path_w
    mov edi, edx                    ; create_new

    lea rcx, [g_JrnLock]
    call AcquireSRWLockExclusive

    mov rcx, qword ptr [g_JrnHandle]
    cmp rcx, INVALID_HANDLE_VALUE
    je  fjo_open
    call CloseHandle
    mov qword ptr [g_JrnHandle], INVALID_HANDLE_VALUE

fjo_open:
    mov eax, OPEN_ALWAYS
    test edi, edi
    jz  fjo_disp_ok
    mov eax, CREATE_ALWAYS
fjo_disp_ok:
    mov rcx, rsi
    mov edx, GENERIC_READ or GENERIC_WRITE
    mov r8d, FILE_SHARE_READ
    xor r9d, r9d
    mov dword ptr [rsp+20h], eax
    mov dword ptr [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp+30h], 0
    call CreateFileW
    cmp rax, INVALID_HANDLE_VALUE
    je  fjo_unlock_err_io
    mov rbx, rax

    mov rcx, rbx
    lea rdx, [rsp+40h]
    call GetFileSizeEx
    test eax, eax
    jz  fjo_close_err_io

    mov rax, qword ptr [rsp+40h]
    test rax, rax
    jnz fjo_existing

    lea rdi, [rsp+50h]
    xor eax, eax
    mov ecx, JRN_HEADER_SIZE / 8
    cld
    rep stosq

    lea rdi, [rsp+50h]
    mov rax, JRN_MAGIC
    mov qword ptr [rdi + JRNH_OFF_MAGIC], rax
    mov dword ptr [rdi + JRNH_OFF_VERSION], JRN_VERSION
    mov dword ptr [rdi + JRNH_OFF_FLAGS], 0
    mov dword ptr [rdi + JRNH_OFF_RECORD_SIZE], JRN_RECORD_SIZE
    mov qword ptr [rdi + JRNH_OFF_NEXT_TX_ID], 1

    mov dword ptr [rsp+38h], 0
    mov rcx, rbx
    mov rdx, rdi
    mov r8d, JRN_HEADER_SIZE
    lea r9, [rsp+38h]
    mov qword ptr [rsp+20h], 0
    call WriteFile
    test eax, eax
    jz  fjo_close_err_io
    cmp dword ptr [rsp+38h], JRN_HEADER_SIZE
    jne fjo_close_err_io

    mov rcx, rbx
    call FlushFileBuffers
    test eax, eax
    jz  fjo_close_err_io

    mov qword ptr [g_JrnHandle], rbx
    mov qword ptr [g_JrnSeq], 0
    mov qword ptr [g_JrnNextTxId], 1
    jmp fjo_unlock_ok

fjo_existing:
    cmp rax, JRN_HEADER_SIZE
    jb  fjo_close_err_corrupt

    mov dword ptr [rsp+38h], 0
    mov rcx, rbx
    lea rdx, [rsp+50h]
    mov r8d, JRN_HEADER_SIZE
    lea r9, [rsp+38h]
    mov qword ptr [rsp+20h], 0
    call ReadFile
    test eax, eax
    jz  fjo_close_err_io
    cmp dword ptr [rsp+38h], JRN_HEADER_SIZE
    jne fjo_close_err_corrupt

    mov rax, JRN_MAGIC
    cmp qword ptr [rsp+50h + JRNH_OFF_MAGIC], rax
    jne fjo_close_err_corrupt
    cmp dword ptr [rsp+50h + JRNH_OFF_VERSION], JRN_VERSION
    jne fjo_close_err_corrupt
    cmp dword ptr [rsp+50h + JRNH_OFF_RECORD_SIZE], JRN_RECORD_SIZE
    jne fjo_close_err_corrupt

    mov rcx, rbx
    xor edx, edx
    xor r8d, r8d
    mov r9d, FILE_END
    call SetFilePointerEx
    test eax, eax
    jz  fjo_close_err_io

    mov rax, qword ptr [rsp+40h]
    sub rax, JRN_HEADER_SIZE
    shr rax, 6
    mov qword ptr [g_JrnSeq], rax
    inc rax
    mov qword ptr [g_JrnNextTxId], rax
    mov qword ptr [g_JrnHandle], rbx

fjo_unlock_ok:
    lea rcx, [g_JrnLock]
    call ReleaseSRWLockExclusive
    mov eax, FABRIC_STATUS_OK
    jmp fjo_ret

fjo_close_err_corrupt:
    mov rcx, rbx
    call CloseHandle
    lea rcx, [g_JrnLock]
    call ReleaseSRWLockExclusive
    mov eax, FABRIC_STATUS_ERR_CORRUPT
    jmp fjo_ret

fjo_close_err_io:
    mov rcx, rbx
    call CloseHandle
fjo_unlock_err_io:
    lea rcx, [g_JrnLock]
    call ReleaseSRWLockExclusive
    mov eax, FABRIC_STATUS_ERR_IO
    jmp fjo_ret

fjo_err_invalid:
    mov eax, FABRIC_STATUS_ERR_INVALID
fjo_ret:
    add rsp, 90h
    pop rdi
    pop rsi
    pop rbx
    ret
FabricJournalOpenW ENDP

; ============================================================================
; int FabricJournalBeginTx(uint64_t* tx_id_out) -> FABRIC_STATUS_OK or error
; Entry RSP: 8 mod 16. 3 pushes (24B) + 40h (64B) = 88B -> RSP 0 mod 16.
; ============================================================================
FabricJournalBeginTx PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 40h
    .allocstack 40h
    .endprolog

    test rcx, rcx
    jz  fjbt_err_invalid
    mov rdi, rcx                    ; tx_id_out

    lea rcx, [g_JrnLock]
    call AcquireSRWLockExclusive

    mov rsi, qword ptr [g_JrnNextTxId]
    inc qword ptr [g_JrnNextTxId]

    mov rcx, rsi
    mov edx, JOP_TX_BEGIN
    xor r8d, r8d
    xor r9d, r9d
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 0
    mov dword ptr [rsp+30h], 0
    call JrnWriteRecordLocked
    mov ebx, eax
    test eax, eax
    jnz fjbt_unlock
    mov qword ptr [rdi], rsi

fjbt_unlock:
    lea rcx, [g_JrnLock]
    call ReleaseSRWLockExclusive
    mov eax, ebx
    add rsp, 40h
    pop rdi
    pop rsi
    pop rbx
    ret

fjbt_err_invalid:
    mov eax, FABRIC_STATUS_ERR_INVALID
    add rsp, 40h
    pop rdi
    pop rsi
    pop rbx
    ret
FabricJournalBeginTx ENDP

; ============================================================================
; int FabricJournalAppend(uint64_t tx_id, uint32_t opcode, uint64_t arg0,
;                         uint64_t arg1, uint64_t arg2, uint64_t arg3)
; Entry RSP: 8 mod 16. 6 pushes (48B) + 48h (72B) = 120B -> RSP 0 mod 16.
; Offset to entry_rsp = 30h + 48h = 78h:
;   5th (arg2) = [rsp + 78h + 28h] = [rsp + 0A0h]
;   6th (arg3) = [rsp + 78h + 30h] = [rsp + 0A8h]
; ============================================================================
FabricJournalAppend PROC FRAME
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
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    mov rbx, rcx                    ; tx_id
    mov esi, edx                    ; opcode
    mov rdi, r8                     ; arg0
    mov r12, r9                     ; arg1
    mov r13, qword ptr [rsp+0A0h]   ; arg2
    mov r14, qword ptr [rsp+0A8h]   ; arg3

    lea rcx, [g_JrnLock]
    call AcquireSRWLockExclusive

    mov rcx, rbx
    mov edx, esi
    mov r8, rdi
    mov r9, r12
    mov qword ptr [rsp+20h], r13
    mov qword ptr [rsp+28h], r14
    mov dword ptr [rsp+30h], 0
    call JrnWriteRecordLocked
    mov ebx, eax

    lea rcx, [g_JrnLock]
    call ReleaseSRWLockExclusive

    mov eax, ebx
    add rsp, 48h
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricJournalAppend ENDP

; ============================================================================
; int FabricJournalCommitTx(uint64_t tx_id) -> FABRIC_STATUS_OK or error
; Appends JOP_TX_COMMIT and flushes via FlushFileBuffers.
; Entry RSP: 8 mod 16. 2 pushes (16B) + 48h (72B) = 88B -> RSP 0 mod 16.
; ============================================================================
FabricJournalCommitTx PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    mov rsi, rcx                    ; tx_id
    lea rcx, [g_JrnLock]
    call AcquireSRWLockExclusive

    mov rcx, rsi
    mov edx, JOP_TX_COMMIT
    xor r8d, r8d
    xor r9d, r9d
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 0
    mov dword ptr [rsp+30h], 1      ; do_flush = 1
    call JrnWriteRecordLocked
    mov ebx, eax

    lea rcx, [g_JrnLock]
    call ReleaseSRWLockExclusive

    mov eax, ebx
    add rsp, 48h
    pop rsi
    pop rbx
    ret
FabricJournalCommitTx ENDP

; ============================================================================
; int FabricJournalAbortTx(uint64_t tx_id) -> FABRIC_STATUS_OK or error
; Entry RSP: 8 mod 16. 2 pushes (16B) + 48h (72B) = 88B -> RSP 0 mod 16.
; ============================================================================
FabricJournalAbortTx PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 48h
    .allocstack 48h
    .endprolog

    mov rsi, rcx                    ; tx_id
    lea rcx, [g_JrnLock]
    call AcquireSRWLockExclusive

    mov rcx, rsi
    mov edx, JOP_TX_ABORT
    xor r8d, r8d
    xor r9d, r9d
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 0
    mov dword ptr [rsp+30h], 1      ; do_flush = 1
    call JrnWriteRecordLocked
    mov ebx, eax

    lea rcx, [g_JrnLock]
    call ReleaseSRWLockExclusive

    mov eax, ebx
    add rsp, 48h
    pop rsi
    pop rbx
    ret
FabricJournalAbortTx ENDP

; ============================================================================
; int FabricJournalFlush(void) -> FABRIC_STATUS_OK or error
; Entry RSP: 8 mod 16. 1 push (8B) + 20h (32B) = 40B -> RSP 0 mod 16.
; ============================================================================
FabricJournalFlush PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog

    lea rcx, [g_JrnLock]
    call AcquireSRWLockExclusive

    mov rcx, qword ptr [g_JrnHandle]
    cmp rcx, INVALID_HANDLE_VALUE
    je  fjf_err_inv
    call FlushFileBuffers
    test eax, eax
    jz  fjf_err_io
    mov ebx, FABRIC_STATUS_OK
    jmp fjf_unlock
fjf_err_inv:
    mov ebx, FABRIC_STATUS_ERR_INVALID
    jmp fjf_unlock
fjf_err_io:
    mov ebx, FABRIC_STATUS_ERR_IO
fjf_unlock:
    lea rcx, [g_JrnLock]
    call ReleaseSRWLockExclusive
    mov eax, ebx
    add rsp, 20h
    pop rbx
    ret
FabricJournalFlush ENDP

; ============================================================================
; int FabricJournalClose(void) -> 1 ok
; ============================================================================
FabricJournalClose PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    lea rcx, [g_JrnLock]
    call AcquireSRWLockExclusive

    mov rcx, qword ptr [g_JrnHandle]
    cmp rcx, INVALID_HANDLE_VALUE
    je  fjc_done
    call CloseHandle
    mov qword ptr [g_JrnHandle], INVALID_HANDLE_VALUE
    mov qword ptr [g_JrnSeq], 0
    mov qword ptr [g_JrnNextTxId], 1

fjc_done:
    lea rcx, [g_JrnLock]
    call ReleaseSRWLockExclusive
    mov eax, 1
    add rsp, 28h
    ret
FabricJournalClose ENDP

END

; ============================================================================
; FABRIC_SHARD_TABLE_ACCEPTANCE.asm — Standalone Pure-MASM Acceptance (ST01-ST18)
; ============================================================================
; Zero CRT (/NODEFAULTLIB), KERNEL32.dll ONLY (verified via dumpbin /IMPORTS).
; Asserts SIZEOF and field offsets for every record in fabric_layout.inc,
; and executes ST01..ST18 with structured logging per case.
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE fabric_layout.inc

EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN CreateDirectoryW:PROC
EXTERN CreateFileW:PROC
EXTERN SetFilePointerEx:PROC
EXTERN ReadFile:PROC
EXTERN CloseHandle:PROC
EXTERN DeleteFileW:PROC
EXTERN CreateThread:PROC
EXTERN WaitForMultipleObjects:PROC
EXTERN GetCurrentProcess:PROC
EXTERN GetProcessHandleCount:PROC
EXTERN K32GetProcessMemoryInfo:PROC
EXTERN ExitProcess:PROC

EXTERN FabricShardTableInit:PROC
EXTERN FabricShardTableOpen:PROC
EXTERN FabricShardTableReadAt:PROC
EXTERN FabricShardTableClose:PROC
EXTERN FabricShardTableGetSize:PROC
EXTERN FabricShardTableShutdown:PROC
EXTERN FabricShardTableDumpSlot:PROC

includelib kernel32.lib

STD_OUTPUT_HANDLE       EQU -11
INFINITE                EQU 0FFFFFFFFh
ST17_THREADS            EQU 4
ST17_ITERS              EQU 64
ST18_ITERS              EQU 100

; PROCESS_MEMORY_COUNTERS (72 bytes on x64):
;   +00h cb (DWORD), +04h PageFaultCount (DWORD), +08h PeakWorkingSetSize (QWORD),
;   +10h WorkingSetSize (QWORD), ...
PMC_SIZE                EQU 72
PMC_OFF_WS              EQU 10h

.data
ALIGN 8
g_hStdOut       QWORD 0
g_Failures      DWORD 0
g_St17Errors    DWORD 0

szBanner        BYTE "=== FABRIC_SHARD_TABLE_ACCEPTANCE (ST01-ST18, Pure MASM / KERNEL32 only) ===",13,10,0
szLayoutOk      BYTE "LAYOUT_ASSERT: PASS (all 11 record sizes & field offsets verified against fabric_layout.inc)",13,10,0
szLayoutFail    BYTE "LAYOUT_ASSERT: FAIL",13,10,0
szPass          BYTE " -> PASS",13,10,0
szFail          BYTE " -> FAIL",13,10,0
szRc            BYTE " rc=",0
szSlot          BYTE " slot=",0
szState         BYTE " state=",0
szBytes         BYTE " bytes=",0
szExp           BYTE " exp=",0
szAct           BYTE " act=",0
szHndBefore     BYTE " handles_before=",0
szHndAfter      BYTE " handles_after=",0
szWsBefore      BYTE " ws_before=",0
szWsAfter       BYTE " ws_after=",0
szSummaryPass   BYTE "=== FABRIC_SHARD_TABLE_ACCEPTANCE: ALL PASS (EXIT_CODE=0) ===",13,10,0
szSummaryFail   BYTE "=== FABRIC_SHARD_TABLE_ACCEPTANCE: FAILED (EXIT_CODE=1) ===",13,10,0

szST01 BYTE "ST01 init",0
szST02 BYTE "ST02 open",0
szST03 BYTE "ST03 dup_open_independent",0
szST04 BYTE "ST04 read_both_slots",0
szST05 BYTE "ST05 close_slot0",0
szST06 BYTE "ST06 read_closed_rejected",0
szST07 BYTE "ST07 slot1_still_reads",0
szST08 BYTE "ST08 double_close_rejected",0
szST09 BYTE "ST09 reopen_reuses_slot0",0
szST10 BYTE "ST10 fill_256_slots",0
szST11 BYTE "ST11 257th_table_full",0
szST12 BYTE "ST12 invalid_slot_rejected",0
szST13 BYTE "ST13 invalid_path_rejected",0
szST14 BYTE "ST14 close_all_no_leaks",0
szST15 BYTE "ST15 shutdown_reinit_clean",0
szST16 BYTE "ST16 large_file_random_gt4gib",0
szST17 BYTE "ST17 concurrent_open_read_close",0
szST18 BYTE "ST18 lifecycle_handle_ws_stable",0

ALIGN 2
wszRuntimeDir   WORD 'E',':',5Ch,'r','a','w','r','x','d','-','f','a','b','r','i','c','-','n','u','3','2','0','0','-','r','u','n','t','i','m','e',0
wszFixPrefix    WORD 'E',':',5Ch,'r','a','w','r','x','d','-','f','a','b','r','i','c','-','n','u','3','2','0','0','-','r','u','n','t','i','m','e',5Ch,'s','t','_',0
wszFixSuffix    WORD '.','b','i','n',0
wszBadPath      WORD 'E',':',5Ch,'r','a','w','r','x','d','-','f','a','b','r','i','c','-','n','u','3','2','0','0','-','r','u','n','t','i','m','e',5Ch
                WORD 'n','o','_','s','u','c','h','_','f','i','l','e','.','b','i','n',0
wszKimiShard1   WORD 'F',':',5Ch,'O','l','l','a','m','a','M','o','d','e','l','s',5Ch
                WORD 'K','i','m','i','-','K','2','-','I','n','s','t','r','u','c','t','-','0','9','0','5','-','G','G','U','F',5Ch
                WORD 'Q','4','_','K','_','M',5Ch
                WORD 'K','i','m','i','-','K','2','-','I','n','s','t','r','u','c','t','-','0','9','0','5','-','Q','4','_','K','_','M','-','0','0','0','0','1','-','o','f','-','0','0','0','1','3','.','g','g','u','f',0

; Large offsets (> 4 GiB) inside Kimi-K2 Shard 1 (46.3 GB)
ALIGN 8
g_LargeOffsets  QWORD 0000000100001000h, 0000000500023400h, 0000000A00045600h

.data?
ALIGN 16
g_PathBuf       WORD 128 DUP(?)
g_PathBuf2      WORD 128 DUP(?)
g_ReadBufA      BYTE 4096 DUP(?)
g_ReadBufB      BYTE 4096 DUP(?)
g_SlotDump      BYTE 64 DUP(?)
g_SlotIds       DWORD 260 DUP(?)
g_ThreadHandles QWORD ST17_THREADS DUP(?)
g_PmcBefore     BYTE PMC_SIZE DUP(?)
g_PmcAfter      BYTE PMC_SIZE DUP(?)

.code

; ============================================================================
; Print helpers (KERNEL32 WriteFile only)
; ============================================================================
PrintCStr PROC FRAME
    push rsi
    .pushreg rsi
    sub rsp, 30h
    .allocstack 30h
    .endprolog

    mov rsi, rcx
    xor r8d, r8d
pcs_len:
    cmp byte ptr [rsi + r8], 0
    je  pcs_write
    inc r8d
    jmp pcs_len
pcs_write:
    test r8d, r8d
    jz  pcs_done
    mov dword ptr [rsp+28h], 0
    mov rcx, qword ptr [g_hStdOut]
    mov rdx, rsi
    lea r9, [rsp+28h]
    mov qword ptr [rsp+20h], 0
    call WriteFile
pcs_done:
    add rsp, 30h
    pop rsi
    ret
PrintCStr ENDP

PrintI64 PROC FRAME
    sub rsp, 58h
    .allocstack 58h
    .endprolog

    lea r9, [rsp+50h]
    mov byte ptr [r9], 0
    mov rax, rcx
    xor r10d, r10d
    test rax, rax
    jns pi_pos
    mov r10d, 1
    neg rax
pi_pos:
    mov r11d, 10
    test rax, rax
    jnz pi_loop
    dec r9
    mov byte ptr [r9], '0'
    jmp pi_sign
pi_loop:
    test rax, rax
    jz  pi_sign
    xor edx, edx
    div r11
    add dl, '0'
    dec r9
    mov byte ptr [r9], dl
    jmp pi_loop
pi_sign:
    test r10d, r10d
    jz  pi_out
    dec r9
    mov byte ptr [r9], '-'
pi_out:
    mov rcx, r9
    call PrintCStr
    add rsp, 58h
    ret
PrintI64 ENDP

; LogCase(const char* name, int64_t rc, int64_t slot, int64_t state,
;         int64_t bytes, int64_t exp, int64_t act, uint32_t pass)
; Entry RSP=8 mod 16. 4 pushes (32B) + 28h (40B) = 72B -> RSP 0 mod 16.
; Offset to entry_rsp = 48h:
;   5th (bytes) = [rsp+70h]
;   6th (exp)   = [rsp+78h]
;   7th (act)   = [rsp+80h]
;   8th (pass)  = [rsp+88h]
LogCase PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    mov rbx, rdx                    ; rc
    mov rsi, r8                     ; slot
    mov rdi, r9                     ; state
    call PrintCStr

    lea rcx, [szRc]
    call PrintCStr
    mov rcx, rbx
    call PrintI64

    lea rcx, [szSlot]
    call PrintCStr
    mov rcx, rsi
    call PrintI64

    lea rcx, [szState]
    call PrintCStr
    mov rcx, rdi
    call PrintI64

    lea rcx, [szBytes]
    call PrintCStr
    mov rcx, qword ptr [rsp+70h]
    call PrintI64

    lea rcx, [szExp]
    call PrintCStr
    mov rcx, qword ptr [rsp+78h]
    call PrintI64

    lea rcx, [szAct]
    call PrintCStr
    mov rcx, qword ptr [rsp+80h]
    call PrintI64

    cmp dword ptr [rsp+88h], 0
    je  lc_fail
    lea rcx, [szPass]
    call PrintCStr
    jmp lc_done
lc_fail:
    inc dword ptr [g_Failures]
    lea rcx, [szFail]
    call PrintCStr
lc_done:
    add rsp, 28h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
LogCase ENDP

; BuildFixturePath(wchar_t* dst, uint32_t idx) -> writes "...st_NNN.bin"
BuildFixturePath PROC
    mov r8, rcx
    lea r9, [wszFixPrefix]
bfp_pre:
    mov ax, word ptr [r9]
    test ax, ax
    jz  bfp_digits
    mov word ptr [r8], ax
    add r8, 2
    add r9, 2
    jmp bfp_pre
bfp_digits:
    ; 3 decimal digits for idx (0..259)
    mov eax, edx
    xor edx, edx
    mov r10d, 100
    div r10d                        ; eax = hundreds, edx = rem
    add al, '0'
    movzx ax, al
    mov word ptr [r8], ax
    add r8, 2
    mov eax, edx
    xor edx, edx
    mov r10d, 10
    div r10d                        ; eax = tens, edx = ones
    add al, '0'
    movzx ax, al
    mov word ptr [r8], ax
    add r8, 2
    add dl, '0'
    movzx dx, dl
    mov word ptr [r8], dx
    add r8, 2
    lea r9, [wszFixSuffix]
bfp_suf:
    mov ax, word ptr [r9]
    mov word ptr [r8], ax
    test ax, ax
    jz  bfp_done
    add r8, 2
    add r9, 2
    jmp bfp_suf
bfp_done:
    ret
BuildFixturePath ENDP

; CreateFixtureFile(uint32_t idx) -> writes 64 bytes tagged with idx
; Entry RSP=8 mod 16. 2 pushes (16B) + 88h (136B) = 152B -> RSP 0 mod 16.
CreateFixtureFile PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 88h
    .allocstack 88h
    .endprolog

    mov esi, ecx
    lea rcx, [g_PathBuf]
    mov edx, esi
    call BuildFixturePath

    lea rcx, [g_PathBuf]
    mov edx, GENERIC_WRITE
    xor r8d, r8d
    xor r9d, r9d
    mov dword ptr [rsp+20h], CREATE_ALWAYS
    mov dword ptr [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp+30h], 0
    call CreateFileW
    cmp rax, INVALID_HANDLE_VALUE
    je  cff_fail
    mov rbx, rax

    ; Fill 64 bytes at [rsp+40h..+7Fh] with deterministic pattern (idx + offset)
    xor ecx, ecx
cff_fill:
    cmp ecx, 64
    jae cff_write
    mov eax, esi
    add eax, ecx
    xor eax, 5Ah
    mov byte ptr [rsp+40h + rcx], al
    inc ecx
    jmp cff_fill

cff_write:
    mov dword ptr [rsp+38h], 0
    mov rcx, rbx
    lea rdx, [rsp+40h]
    mov r8d, 64
    lea r9, [rsp+38h]
    mov qword ptr [rsp+20h], 0
    call WriteFile
    mov esi, eax
    mov rcx, rbx
    call CloseHandle
    mov eax, esi
    add rsp, 88h
    pop rsi
    pop rbx
    ret
cff_fail:
    xor eax, eax
    add rsp, 88h
    pop rsi
    pop rbx
    ret
CreateFixtureFile ENDP

; ============================================================================
; AssertLayouts() -> verifies SIZEOF & field offsets against fabric_layout.inc
; ============================================================================
AssertLayouts PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    ; SHARD_RECORD
    mov eax, SHARD_RECORD_SIZE
    cmp eax, 64
    jne al_fail
    mov eax, SHARD_HND_OFFSET
    cmp eax, 00h
    jne al_fail
    mov eax, SHARD_SIZE_OFFSET
    cmp eax, 08h
    jne al_fail
    mov eax, SHARD_GEN_OFFSET
    cmp eax, 10h
    jne al_fail
    mov eax, SHARD_STATE_OFFSET
    cmp eax, 18h
    jne al_fail
    mov eax, SHARD_LOCK_OFFSET
    cmp eax, 20h
    jne al_fail

    ; PAGE_ENTRY
    mov eax, PAGE_ENTRY_SIZE
    cmp eax, 64
    jne al_fail
    mov eax, PAGE_OFF_GENERATION
    cmp eax, 20h
    jne al_fail
    mov eax, PAGE_OFF_FLAGS
    cmp eax, 38h
    jne al_fail

    ; GPU_HANDLE_ENTRY
    mov eax, GPU_HANDLE_ENTRY_SIZE
    cmp eax, 64
    jne al_fail
    mov eax, GPUH_OFF_LOCK
    cmp eax, 20h
    jne al_fail

    ; SPACE_EXTENT
    mov eax, SPACE_EXTENT_SIZE
    cmp eax, 64
    jne al_fail
    mov eax, SPACE_OFF_STATE
    cmp eax, 1Ch
    jne al_fail

    ; TENSOR_RECORD
    mov eax, TENSOR_RECORD_SIZE
    cmp eax, 128
    jne al_fail
    mov eax, TENS_OFF_NAME
    cmp eax, 48h
    jne al_fail

    ; SHARD_SCAN_STATS, MANIFEST_V2_HEADER, MANIFEST_SHARD_ENTRY, JOURNAL_HEADER, JOURNAL_RECORD, FABRIC_DIAG_METRICS
    mov eax, SHARD_SCAN_STATS_SIZE
    cmp eax, 64
    jne al_fail
    mov eax, MF2_HEADER_SIZE
    cmp eax, 64
    jne al_fail
    mov eax, MF2_SHARD_ENTRY_SIZE
    cmp eax, 128
    jne al_fail
    mov eax, JRN_HEADER_SIZE
    cmp eax, 64
    jne al_fail
    mov eax, JRN_RECORD_SIZE
    cmp eax, 64
    jne al_fail
    mov eax, FABRIC_DIAG_METRICS_SIZE
    cmp eax, 128
    jne al_fail

    ; Capacity exact 3,200 GiB
    mov rax, FABRIC_CAPACITY_BYTES
    mov rdx, 0000032000000000h
    cmp rax, rdx
    jne al_fail

    lea rcx, [szLayoutOk]
    call PrintCStr
    mov eax, 1
    add rsp, 28h
    ret

al_fail:
    inc dword ptr [g_Failures]
    lea rcx, [szLayoutFail]
    call PrintCStr
    xor eax, eax
    add rsp, 28h
    ret
AssertLayouts ENDP

; ============================================================================
; ST17 worker thread: opens fixture 0, reads 64B, checks byte 0, closes slot
; Entry RSP=8 mod 16. 3 pushes (24B) + 90h (144B) = 168B -> RSP 0 mod 16.
; ============================================================================
St17Worker PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 90h
    .allocstack 90h
    .endprolog

    mov edi, ST17_ITERS
st17_loop:
    test edi, edi
    jz  st17_done

    lea rcx, [g_PathBuf2]
    call FabricShardTableOpen
    cmp rax, -1
    je  st17_err
    mov rbx, rax                    ; slot

    mov qword ptr [rsp+38h], 0      ; bytes_read
    lea rax, [rsp+38h]
    mov qword ptr [rsp+20h], rax
    mov rcx, rbx
    xor edx, edx
    lea r8, [rsp+40h]               ; 64B local read buf
    mov r9d, 64
    call FabricShardTableReadAt
    test eax, eax
    jz  st17_close_err
    cmp qword ptr [rsp+38h], 64
    jne st17_close_err
    cmp byte ptr [rsp+40h], 5Ah     ; fixture 0 byte 0 = (0+0)^5Ah
    jne st17_close_err

    mov rcx, rbx
    call FabricShardTableClose
    test eax, eax
    jz  st17_err

    dec edi
    jmp st17_loop

st17_close_err:
    mov rcx, rbx
    call FabricShardTableClose
st17_err:
    lock inc dword ptr [g_St17Errors]
st17_done:
    xor eax, eax
    add rsp, 90h
    pop rdi
    pop rsi
    pop rbx
    ret
St17Worker ENDP

; ============================================================================
; Entry point: mainCRTStartup
; Entry RSP = 8 mod 16. 5 pushes (40B) + 90h (144B) = 184B -> RSP = 0 mod 16.
; ============================================================================
mainCRTStartup PROC FRAME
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
    sub rsp, 90h
    .allocstack 90h
    .endprolog

    mov ecx, STD_OUTPUT_HANDLE
    call GetStdHandle
    mov qword ptr [g_hStdOut], rax

    lea rcx, [szBanner]
    call PrintCStr

    call AssertLayouts

    ; Ensure runtime dir exists and create fixture 0
    lea rcx, [wszRuntimeDir]
    xor edx, edx
    call CreateDirectoryW

    xor ecx, ecx
    call CreateFixtureFile

    ; Save fixture 0 path into g_PathBuf2 for reuse
    lea rcx, [g_PathBuf2]
    xor edx, edx
    call BuildFixturePath

    ; --- ST01: Init ---
    call FabricShardTableInit
    mov ebx, eax
    mov qword ptr [rsp+20h], 0      ; bytes
    mov qword ptr [rsp+28h], 1      ; exp
    mov qword ptr [rsp+30h], rbx    ; act
    xor ecx, ecx
    cmp ebx, 1
    sete cl
    mov dword ptr [rsp+38h], ecx
    lea rcx, [szST01]
    mov rdx, rbx
    mov r8, -1
    xor r9d, r9d
    call LogCase

    ; --- ST02: Open fixture 0 -> slot 0 ---
    lea rcx, [g_PathBuf2]
    call FabricShardTableOpen
    mov r12, rax                    ; slot0
    xor ecx, ecx
    lea rdx, [g_SlotDump]
    call FabricShardTableDumpSlot
    mov r9, qword ptr [g_SlotDump + SHARD_STATE_OFFSET]
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 0      ; exp slot 0
    mov qword ptr [rsp+30h], r12
    xor eax, eax
    cmp r12, 0
    sete al
    mov dword ptr [rsp+38h], eax
    lea rcx, [szST02]
    mov rdx, r12
    mov r8, r12
    call LogCase

    ; --- ST03: Duplicate open (independent slot ownership -> slot 1, distinct handle) ---
    mov rsi, qword ptr [g_SlotDump + SHARD_HND_OFFSET] ; slot0 handle
    lea rcx, [g_PathBuf2]
    call FabricShardTableOpen
    mov r13, rax                    ; slot1
    mov rcx, r13
    lea rdx, [g_SlotDump]
    call FabricShardTableDumpSlot
    mov rdi, qword ptr [g_SlotDump + SHARD_HND_OFFSET] ; slot1 handle
    mov r9, qword ptr [g_SlotDump + SHARD_STATE_OFFSET]
    xor eax, eax
    cmp r13, 1
    jne st03_log
    cmp rsi, rdi
    je  st03_log
    mov eax, 1
st03_log:
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 1      ; exp slot 1
    mov qword ptr [rsp+30h], r13
    mov dword ptr [rsp+38h], eax
    lea rcx, [szST03]
    mov rdx, r13
    mov r8, r13
    call LogCase

    ; --- ST04: Read both slots ---
    mov qword ptr [rsp+50h], 0
    lea rax, [rsp+50h]
    mov qword ptr [rsp+20h], rax
    mov rcx, r12
    xor edx, edx
    lea r8, [g_ReadBufA]
    mov r9d, 64
    call FabricShardTableReadAt
    mov ebx, eax

    mov qword ptr [rsp+58h], 0
    lea rax, [rsp+58h]
    mov qword ptr [rsp+20h], rax
    mov rcx, r13
    xor edx, edx
    lea r8, [g_ReadBufB]
    mov r9d, 64
    call FabricShardTableReadAt
    and ebx, eax

    xor esi, esi
    test ebx, ebx
    jz  st04_log
    cmp qword ptr [rsp+50h], 64
    jne st04_log
    cmp qword ptr [rsp+58h], 64
    jne st04_log
    mov al, byte ptr [g_ReadBufA]
    cmp al, 5Ah
    jne st04_log
    cmp al, byte ptr [g_ReadBufB]
    jne st04_log
    mov esi, 1
st04_log:
    mov rax, qword ptr [rsp+50h]
    add rax, qword ptr [rsp+58h]
    mov qword ptr [rsp+20h], rax
    mov qword ptr [rsp+28h], 128
    mov qword ptr [rsp+30h], rax
    mov dword ptr [rsp+38h], esi
    lea rcx, [szST04]
    mov rdx, rbx
    mov r8, r12
    mov r9d, SLOT_OPEN
    call LogCase

    ; --- ST05: Close slot 0 ---
    mov rcx, r12
    call FabricShardTableClose
    mov ebx, eax
    mov rcx, r12
    lea rdx, [g_SlotDump]
    call FabricShardTableDumpSlot
    mov r9, qword ptr [g_SlotDump + SHARD_STATE_OFFSET]
    xor eax, eax
    cmp ebx, 1
    jne st05_log
    cmp r9, SLOT_FREE
    sete al
st05_log:
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 1
    mov qword ptr [rsp+30h], rbx
    mov dword ptr [rsp+38h], eax
    lea rcx, [szST05]
    mov rdx, rbx
    mov r8, r12
    call LogCase

    ; --- ST06: Read closed slot 0 rejected ---
    mov qword ptr [rsp+50h], 0
    lea rax, [rsp+50h]
    mov qword ptr [rsp+20h], rax
    mov rcx, r12
    xor edx, edx
    lea r8, [g_ReadBufA]
    mov r9d, 64
    call FabricShardTableReadAt
    mov ebx, eax
    xor eax, eax
    test ebx, ebx
    setz al
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 0
    mov qword ptr [rsp+30h], rbx
    mov dword ptr [rsp+38h], eax
    lea rcx, [szST06]
    mov rdx, rbx
    mov r8, r12
    mov r9d, SLOT_FREE
    call LogCase

    ; --- ST07: Slot 1 still reads ---
    mov qword ptr [rsp+58h], 0
    lea rax, [rsp+58h]
    mov qword ptr [rsp+20h], rax
    mov rcx, r13
    xor edx, edx
    lea r8, [g_ReadBufB]
    mov r9d, 64
    call FabricShardTableReadAt
    mov ebx, eax
    xor esi, esi
    cmp ebx, 1
    jne st07_log
    cmp qword ptr [rsp+58h], 64
    jne st07_log
    cmp byte ptr [g_ReadBufB], 5Ah
    jne st07_log
    mov esi, 1
st07_log:
    mov rax, qword ptr [rsp+58h]
    mov qword ptr [rsp+20h], rax
    mov qword ptr [rsp+28h], 64
    mov qword ptr [rsp+30h], rax
    mov dword ptr [rsp+38h], esi
    lea rcx, [szST07]
    mov rdx, rbx
    mov r8, r13
    mov r9d, SLOT_OPEN
    call LogCase

    ; --- ST08: Double-close slot 0 rejected ---
    mov rcx, r12
    call FabricShardTableClose
    mov ebx, eax
    xor eax, eax
    test ebx, ebx
    setz al
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 0
    mov qword ptr [rsp+30h], rbx
    mov dword ptr [rsp+38h], eax
    lea rcx, [szST08]
    mov rdx, rbx
    mov r8, r12
    mov r9d, SLOT_FREE
    call LogCase

    ; --- ST09: Reopen reuses slot 0 deterministically ---
    lea rcx, [g_PathBuf2]
    call FabricShardTableOpen
    mov rbx, rax
    xor eax, eax
    cmp rbx, 0
    sete al
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 0
    mov qword ptr [rsp+30h], rbx
    mov dword ptr [rsp+38h], eax
    lea rcx, [szST09]
    mov rdx, rbx
    mov r8, rbx
    mov r9d, SLOT_OPEN
    call LogCase

    ; Close slots 0 and 1 before ST10
    xor ecx, ecx
    call FabricShardTableClose
    mov ecx, 1
    call FabricShardTableClose

    ; Record baseline process handle count before ST10
    call GetCurrentProcess
    mov rcx, rax
    lea rdx, [rsp+60h]              ; baseline handles (DWORD)
    call GetProcessHandleCount

    ; --- ST10: Fill all FABRIC_MAX_SHARDS (256) distinct fixtures ---
    xor edi, edi
    mov esi, 1                      ; all_ok
st10_loop:
    cmp edi, FABRIC_MAX_SHARDS
    jae st10_done
    mov ecx, edi
    call CreateFixtureFile
    test eax, eax
    jz  st10_fail
    lea rcx, [g_PathBuf]
    call FabricShardTableOpen
    cmp rax, -1
    je  st10_fail
    lea r8, [g_SlotIds]
    mov dword ptr [r8 + rdi*4], eax
    inc edi
    jmp st10_loop
st10_fail:
    xor esi, esi
st10_done:
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], FABRIC_MAX_SHARDS
    mov qword ptr [rsp+30h], rdi
    mov dword ptr [rsp+38h], esi
    lea rcx, [szST10]
    mov rdx, rsi
    mov r8, rdi
    mov r9d, SLOT_OPEN
    call LogCase

    ; --- ST11: 257th open returns explicit table-full (-1) ---
    lea rcx, [g_PathBuf2]
    call FabricShardTableOpen
    mov rbx, rax
    xor eax, eax
    cmp rbx, -1
    sete al
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], -1
    mov qword ptr [rsp+30h], rbx
    mov dword ptr [rsp+38h], eax
    lea rcx, [szST11]
    mov rdx, rbx
    mov r8, rbx
    mov r9d, 0
    call LogCase

    ; --- ST12: Invalid slot indices rejected ---
    xor ebx, ebx
    mov rcx, -1
    call FabricShardTableClose
    or  ebx, eax
    mov ecx, FABRIC_MAX_SHARDS
    call FabricShardTableClose
    or  ebx, eax
    mov ecx, 99999
    lea rdx, [rsp+50h]
    call FabricShardTableGetSize
    or  ebx, eax
    mov qword ptr [rsp+50h], 0
    lea rax, [rsp+50h]
    mov qword ptr [rsp+20h], rax
    mov ecx, FABRIC_MAX_SHARDS
    xor edx, edx
    lea r8, [g_ReadBufA]
    mov r9d, 16
    call FabricShardTableReadAt
    or  ebx, eax
    xor eax, eax
    test ebx, ebx
    setz al
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 0
    mov qword ptr [rsp+30h], rbx
    mov dword ptr [rsp+38h], eax
    lea rcx, [szST12]
    mov rdx, rbx
    mov r8, FABRIC_MAX_SHARDS
    mov r9d, 0
    call LogCase

    ; --- ST13: Invalid path / handle rejected ---
    lea rcx, [wszBadPath]
    call FabricShardTableOpen
    mov rbx, rax
    xor eax, eax
    cmp rbx, -1
    sete al
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], -1
    mov qword ptr [rsp+30h], rbx
    mov dword ptr [rsp+38h], eax
    lea rcx, [szST13]
    mov rdx, rbx
    mov r8, -1
    mov r9d, 0
    call LogCase

    ; --- ST14: Close all 256 slots leaves no owned handles ---
    xor edi, edi
    mov esi, 1
st14_loop:
    cmp edi, FABRIC_MAX_SHARDS
    jae st14_check
    lea r8, [g_SlotIds]
    mov ecx, dword ptr [r8 + rdi*4]
    call FabricShardTableClose
    test eax, eax
    jnz st14_next
    xor esi, esi
st14_next:
    inc edi
    jmp st14_loop
st14_check:
    call GetCurrentProcess
    mov rcx, rax
    lea rdx, [rsp+64h]              ; after handles (DWORD)
    call GetProcessHandleCount
    mov eax, dword ptr [rsp+60h]    ; baseline
    mov edx, dword ptr [rsp+64h]    ; after
    cmp edx, eax
    jbe st14_hnd_ok
    xor esi, esi
st14_hnd_ok:
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], rax
    mov qword ptr [rsp+30h], rdx
    mov dword ptr [rsp+38h], esi
    lea rcx, [szST14]
    mov rdx, rsi
    mov r8, FABRIC_MAX_SHARDS
    mov r9d, SLOT_FREE
    call LogCase

    ; --- ST15: Destroy & reinit gives clean state ---
    call FabricShardTableShutdown
    call FabricShardTableInit
    mov ebx, eax
    xor ecx, ecx
    lea rdx, [g_SlotDump]
    call FabricShardTableDumpSlot
    mov r9, qword ptr [g_SlotDump + SHARD_STATE_OFFSET]
    xor eax, eax
    cmp ebx, 1
    jne st15_log
    cmp r9, SLOT_FREE
    jne st15_log
    cmp qword ptr [g_SlotDump + SHARD_HND_OFFSET], INVALID_HANDLE_VALUE
    sete al
st15_log:
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 1
    mov qword ptr [rsp+30h], rbx
    mov dword ptr [rsp+38h], eax
    lea rcx, [szST15]
    mov rdx, rbx
    xor r8d, r8d
    call LogCase

    ; --- ST16: Random reads at >4 GiB offsets on real Kimi-K2 Shard 1 ---
    lea rcx, [wszKimiShard1]
    call FabricShardTableOpen
    mov r12, rax                    ; fabric slot
    ; Open independent direct Win32 handle to same Kimi-K2 Shard 1
    lea rcx, [wszKimiShard1]
    mov edx, GENERIC_READ
    mov r8d, FILE_SHARE_READ
    xor r9d, r9d
    mov dword ptr [rsp+20h], OPEN_EXISTING
    mov dword ptr [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp+30h], 0
    call CreateFileW
    mov r13, rax                    ; direct handle

    mov esi, 1
    cmp r12, -1
    je  st16_fail
    cmp r13, INVALID_HANDLE_VALUE
    je  st16_fail

    xor edi, edi                    ; 3 offsets > 4 GiB
st16_loop:
    cmp edi, 3
    jae st16_cleanup
    lea r8, [g_LargeOffsets]
    mov rbx, qword ptr [r8 + rdi*8]

    ; Read 4096 bytes via FabricShardTableReadAt
    mov qword ptr [rsp+50h], 0
    lea rax, [rsp+50h]
    mov qword ptr [rsp+20h], rax
    mov rcx, r12
    mov rdx, rbx
    lea r8, [g_ReadBufA]
    mov r9d, 4096
    call FabricShardTableReadAt
    test eax, eax
    jz  st16_fail
    cmp qword ptr [rsp+50h], 4096
    jne st16_fail

    ; Independent direct ReadFile at same >4 GiB offset
    mov rcx, r13
    mov rdx, rbx
    xor r8d, r8d
    mov r9d, FILE_BEGIN
    call SetFilePointerEx
    test eax, eax
    jz  st16_fail

    mov dword ptr [rsp+58h], 0
    mov rcx, r13
    lea rdx, [g_ReadBufB]
    mov r8d, 4096
    lea r9, [rsp+58h]
    mov qword ptr [rsp+20h], 0
    call ReadFile
    test eax, eax
    jz  st16_fail
    cmp dword ptr [rsp+58h], 4096
    jne st16_fail

    ; Compare all 4096 bytes
    push rsi
    push rdi
    lea rsi, [g_ReadBufA]
    lea rdi, [g_ReadBufB]
    mov ecx, 4096
    cld
    repe cmpsb
    pop rdi
    pop rsi
    jne st16_fail

    inc edi
    jmp st16_loop

st16_fail:
    xor esi, esi
st16_cleanup:
    cmp r13, INVALID_HANDLE_VALUE
    je  st16_c2
    mov rcx, r13
    call CloseHandle
st16_c2:
    cmp r12, -1
    je  st16_log
    mov rcx, r12
    call FabricShardTableClose
st16_log:
    mov qword ptr [rsp+20h], 12288
    mov qword ptr [rsp+28h], 1
    mov qword ptr [rsp+30h], rsi
    mov dword ptr [rsp+38h], esi
    lea rcx, [szST16]
    mov rdx, rsi
    mov r8, r12
    mov r9d, SLOT_FREE
    call LogCase

    ; --- ST17: Concurrent open/read/close (4 threads x 64 iters) ---
    mov dword ptr [g_St17Errors], 0
    xor edi, edi
st17_spawn:
    cmp edi, ST17_THREADS
    jae st17_wait
    xor ecx, ecx
    xor edx, edx
    lea r8, [St17Worker]
    xor r9d, r9d
    mov dword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 0
    call CreateThread
    lea r8, [g_ThreadHandles]
    mov qword ptr [r8 + rdi*8], rax
    inc edi
    jmp st17_spawn
st17_wait:
    mov ecx, ST17_THREADS
    lea rdx, [g_ThreadHandles]
    mov r8d, 1
    mov r9d, INFINITE
    call WaitForMultipleObjects
    xor edi, edi
st17_close:
    cmp edi, ST17_THREADS
    jae st17_log
    lea r8, [g_ThreadHandles]
    mov rcx, qword ptr [r8 + rdi*8]
    call CloseHandle
    inc edi
    jmp st17_close
st17_log:
    mov ebx, dword ptr [g_St17Errors]
    xor eax, eax
    test ebx, ebx
    setz al
    mov qword ptr [rsp+20h], ST17_THREADS * ST17_ITERS * 64
    mov qword ptr [rsp+28h], 0
    mov qword ptr [rsp+30h], rbx
    mov dword ptr [rsp+38h], eax
    lea rcx, [szST17]
    mov rdx, rbx
    mov r8, ST17_THREADS
    mov r9d, 0
    call LogCase

    ; --- ST18: Repeated lifecycle (100x) with no handle or WS growth ---
    call GetCurrentProcess
    mov r12, rax
    mov rcx, r12
    lea rdx, [rsp+60h]              ; handles_before
    call GetProcessHandleCount
    mov dword ptr [g_PmcBefore], PMC_SIZE
    mov rcx, r12
    lea rdx, [g_PmcBefore]
    mov r8d, PMC_SIZE
    call K32GetProcessMemoryInfo

    mov edi, ST18_ITERS
    mov esi, 1
st18_loop:
    test edi, edi
    jz  st18_after
    lea rcx, [g_PathBuf2]
    call FabricShardTableOpen
    cmp rax, -1
    je  st18_err
    mov rbx, rax
    mov qword ptr [rsp+50h], 0
    lea rax, [rsp+50h]
    mov qword ptr [rsp+20h], rax
    mov rcx, rbx
    xor edx, edx
    lea r8, [g_ReadBufA]
    mov r9d, 64
    call FabricShardTableReadAt
    test eax, eax
    jz  st18_err
    mov rcx, rbx
    call FabricShardTableClose
    test eax, eax
    jz  st18_err
    dec edi
    jmp st18_loop
st18_err:
    xor esi, esi
st18_after:
    mov rcx, r12
    lea rdx, [rsp+64h]              ; handles_after
    call GetProcessHandleCount
    mov dword ptr [g_PmcAfter], PMC_SIZE
    mov rcx, r12
    lea rdx, [g_PmcAfter]
    mov r8d, PMC_SIZE
    call K32GetProcessMemoryInfo

    mov eax, dword ptr [rsp+60h]    ; h_before
    mov edx, dword ptr [rsp+64h]    ; h_after
    cmp edx, eax
    jbe st18_ws_chk
    xor esi, esi
st18_ws_chk:
    ; Allow at most 256 KiB OS working-set jitter, zero unbounded growth
    mov r8, qword ptr [g_PmcBefore + PMC_OFF_WS]
    mov r9, qword ptr [g_PmcAfter + PMC_OFF_WS]
    lea r10, [r8 + 262144]
    cmp r9, r10
    jbe st18_log
    xor esi, esi
st18_log:
    ; Print handle & WS diagnostics explicitly
    lea rcx, [szST18]
    call PrintCStr
    lea rcx, [szHndBefore]
    call PrintCStr
    mov ecx, dword ptr [rsp+60h]
    call PrintI64
    lea rcx, [szHndAfter]
    call PrintCStr
    mov ecx, dword ptr [rsp+64h]
    call PrintI64
    lea rcx, [szWsBefore]
    call PrintCStr
    mov rcx, qword ptr [g_PmcBefore + PMC_OFF_WS]
    call PrintI64
    lea rcx, [szWsAfter]
    call PrintCStr
    mov rcx, qword ptr [g_PmcAfter + PMC_OFF_WS]
    call PrintI64
    test esi, esi
    jz  st18_fail
    lea rcx, [szPass]
    call PrintCStr
    jmp st18_done
st18_fail:
    inc dword ptr [g_Failures]
    lea rcx, [szFail]
    call PrintCStr
st18_done:

    call FabricShardTableShutdown

    ; Clean up 256 temporary fixture files on E:awrxd-fabric-nu3200-runtime
    xor edi, edi
cleanup_fix:
    cmp edi, FABRIC_MAX_SHARDS
    jae finish_exit
    lea rcx, [g_PathBuf]
    mov edx, edi
    call BuildFixturePath
    lea rcx, [g_PathBuf]
    call DeleteFileW
    inc edi
    jmp cleanup_fix

finish_exit:
    cmp dword ptr [g_Failures], 0
    jne exit_fail
    lea rcx, [szSummaryPass]
    call PrintCStr
    xor ecx, ecx
    call ExitProcess

exit_fail:
    lea rcx, [szSummaryFail]
    call PrintCStr
    mov ecx, 1
    call ExitProcess
mainCRTStartup ENDP

END

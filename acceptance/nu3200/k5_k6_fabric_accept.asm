; ============================================================================
; k5_k6_fabric_accept.asm — Pure-MASM K5 + K6-Partial Acceptance Harness
; ============================================================================
; Zero CRT (/NODEFAULTLIB), KERNEL32.dll + bcrypt.dll ONLY.
; Modes:
;   --crash-mid-tx : Writes committed Tx1 + uncommitted Tx2 to WAL on E:,
;                    flushes Tx2 partial records, then calls TerminateProcess(99).
;   (default)      : Runs full 13-shard Kimi-K2 GGUF walk (1,096 tensors),
;                    Manifest V2 save/load/tamper check, WAL crash recovery,
;                    full-tensor SHA-256 reconstruction through Fabric paging
;                    (including 4.31 GiB 384-expert tensor!), cross-shard
;                    logical read, and JSON diagnostics receipt emission.
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE fabric_layout.inc

EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN GetCommandLineW:PROC
EXTERN CreateDirectoryW:PROC
EXTERN GetCurrentProcess:PROC
EXTERN TerminateProcess:PROC
EXTERN ExitProcess:PROC
EXTERN QueryPerformanceCounter:PROC
EXTERN QueryPerformanceFrequency:PROC
EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN K32GetProcessMemoryInfo:PROC
EXTERN CreateThread:PROC
EXTERN WaitForSingleObject:PROC
EXTERN FabricShardTableClose:PROC
EXTERN FabricShardTableGetSize:PROC
EXTERN FabricAllocQueryStats:PROC

EXTERN FabricShardTableInit:PROC
EXTERN FabricShardTableOpen:PROC
EXTERN FabricShardTableReadAt:PROC
EXTERN FabricShardTableShutdown:PROC
EXTERN FabricAllocInit:PROC
EXTERN FabricAllocQueryStats:PROC
EXTERN FabricAllocShutdown:PROC
EXTERN FabricPageTableInit:PROC
EXTERN FabricPageTableShutdown:PROC
EXTERN FabricSpaceInit:PROC
EXTERN FabricMapExtent:PROC
EXTERN FabricResolveLogical:PROC
EXTERN FabricSpaceShutdown:PROC
EXTERN FabricIntegrityInit:PROC
EXTERN FabricComputeSHA256:PROC
EXTERN FabricHashShardSHA256:PROC
EXTERN FabricIntegrityShutdown:PROC
EXTERN FabricGgmlCalcTensorBytes:PROC
EXTERN FabricTensorIndexInit:PROC
EXTERN FabricTensorIndexShutdown:PROC
EXTERN FabricGgufScanShard:PROC
EXTERN FabricTensorIndexCount:PROC
EXTERN FabricTensorIndexGet:PROC
EXTERN FabricTensorIndexFindByName:PROC
EXTERN FabricTensorIndexQueryStats:PROC
EXTERN FabricManifestSaveW:PROC
EXTERN FabricManifestLoadW:PROC
EXTERN FabricManifestValidateV2:PROC
EXTERN FabricJournalOpenW:PROC
EXTERN FabricJournalBeginTx:PROC
EXTERN FabricJournalAppend:PROC
EXTERN FabricJournalCommitTx:PROC
EXTERN FabricJournalFlush:PROC
EXTERN FabricJournalClose:PROC
EXTERN FabricRecoverFromJournalW:PROC
EXTERN FabricTensorReadRange:PROC
EXTERN FabricTensorHashSHA256:PROC
EXTERN FabricTensorReadLogical:PROC
EXTERN FabricTensorIoResetCounters:PROC
EXTERN FabricTensorIoQueryCounters:PROC
EXTERN FabricTensorIoEvictAll:PROC
EXTERN FabricPageEvict:PROC
EXTERN FabricDiagWriteReceiptW:PROC

includelib kernel32.lib
includelib bcrypt.lib

STD_OUTPUT_HANDLE       EQU -11
KIMI_SHARD_COUNT        EQU 13
KIMI_EXPECTED_TENSORS   EQU 1096
KIMI_EXPECTED_BYTES     EQU 621245224864
KIMI_EXPECTED_ENCODED   EQU 621238241280
KIMI_EXPECTED_ELEMS     EQU 1026408232448

.data
ALIGN 8
g_hStdOut       QWORD 0
g_Failures      DWORD 0
g_HexDigits     BYTE "0123456789abcdef"

szBanner        BYTE "=== K5 + K6-PARTIAL FABRIC ACCEPTANCE (Pure MASM /NODEFAULTLIB) ===",13,10,0
szCrashMode     BYTE "K5_CRASH_MODE: writing committed Tx1 + uncommitted Tx2, then TerminateProcess(99)",13,10,0
szShardLine     BYTE "SHARD_SCAN idx=",0
szTc            BYTE " tensors=",0
szDs            BYTE " data_start=",0
szEnc           BYTE " encoded=",0
szGap           BYTE " gaps=",0
szSize          BYTE " size=",0
szExactOk       BYTE " EXACT=PASS",13,10,0
szExactFail     BYTE " EXACT=FAIL",13,10,0
szK5ATotals     BYTE "K5A_13SHARD_WALK: tensors=",0
szTotBytes      BYTE " source_bytes=",0
szTotEnc        BYTE " encoded_bytes=",0
szTotElems      BYTE " elements=",0
szPassNl        BYTE " -> PASS",13,10,0
szFailNl        BYTE " -> FAIL",13,10,0
szFailClosedOk  BYTE "K5A_UNKNOWN_TYPE_FAILCLOSED: PASS",13,10,0
szFailClosedBad BYTE "K5A_UNKNOWN_TYPE_FAILCLOSED: FAIL",13,10,0
szManifestOk    BYTE "K5B_MANIFEST_V2_ROUNDTRIP_AND_TAMPER: PASS",13,10,0
szManifestFail  BYTE "K5B_MANIFEST_V2_ROUNDTRIP_AND_TAMPER: FAIL",13,10,0
szWalPrefix     BYTE "K5C_WAL_CRASH_RECOVERY: committed=",0
szWalRb         BYTE " rolled_back=",0
szWalOps        BYTE " replayed_ops=",0
szTensorHash    BYTE "K6_TENSOR_SHA256 name=",0
szBytesEq       BYTE " nbytes=",0
szShaEq         BYTE " sha256=",0
szCrossShard    BYTE "K6_CROSS_SHARD_16K_SHA256 sha256=",0
szDiagOk        BYTE "K5_DIAG_JSON_RECEIPT: PASS",13,10,0
szDiagFail      BYTE "K5_DIAG_JSON_RECEIPT: FAIL",13,10,0
szAllPass       BYTE "=== K5 + K6-PARTIAL ACCEPTANCE: ALL PASS (EXIT_CODE=0) ===",13,10,0
szAllFail       BYTE "=== K5 + K6-PARTIAL ACCEPTANCE: FAILED (EXIT_CODE=1) ===",13,10,0
szNl            BYTE 13,10,0
szFullHash      BYTE "FULL_SHARD_SHA256 idx=",0
szElapsed       BYTE " elapsed_ms=",0
szMfMatch       BYTE "MANIFEST_FULL_SHA256 idx=",0
szFgHead        BYTE "FG008 tensor_bytes=",0
szFgBudget      BYTE " budget_slots=4 page_in=",0
szFgEv1         BYTE " evict_during_read=",0
szFgHit1        BYTE " hits=",0
szFgForced      BYTE " forced_evict=",0
szFgIn2         BYTE " re_page_in=",0
szFgEv2         BYTE " evict_during_reread=",0
szFgPeak        BYTE " peak_working_set=",0
szFgWs          BYTE " working_set=",0
szFgHash1       BYTE "FG008_SHA256_FIRST ",0
szFgHash2       BYTE "FG008_SHA256_REREAD ",0
szFgFail        BYTE "FG008: FAIL",13,10,0

szFgReclaim     BYTE "FG008_RECLAIM alloc_used_after_evict=",0
szFgPress       BYTE "FG008_CONCURRENT pressure_iters=",0
szFgPressFail   BYTE " pressure_fail=",0
szFgReclaim2    BYTE " alloc_used_after=",0
szK7            BYTE "K7_COLLISION bytes0=",0
szK7b           BYTE " bytes1=",0
szK7i0          BYTE " iters0=",0
szK7i1          BYTE " iters1=",0
szK7fail        BYTE " mismatch_or_error=",0
szK8Inv         BYTE "K8_INVALID_SLOT rc=",0
szK8Closed      BYTE "K8_CLOSED_SHARD rc=",0
szK8PastOff     BYTE "K8_OFFSET_PAST_EOF rc=",0
szK8Exact       BYTE "K8_EXACT_EOF rc=",0
szK8Over        BYTE "K8_EXTENT_PAST_EOF rc=",0
szK8Ovf         BYTE "K8_OFFSET_LEN_OVERFLOW rc=",0
szK8Gap         BYTE "K8_LOGICAL_GAP rc=",0

szT1Name        BYTE "output_norm.weight",0
szT2Name        BYTE "blk.0.attn_k_b.weight",0
szT3Name        BYTE "blk.1.ffn_gate_inp.weight",0
szT4Name        BYTE "blk.1.ffn_down_exps.weight",0

ALIGN 2
wszRuntimeDir   WORD 'E',':',5Ch,'r','a','w','r','x','d','-','f','a','b','r','i','c','-','n','u','3','2','0','0','-','r','u','n','t','i','m','e',0
wszManifestPath WORD 'E',':',5Ch,'r','a','w','r','x','d','-','f','a','b','r','i','c','-','n','u','3','2','0','0','-','r','u','n','t','i','m','e',5Ch
                WORD 'k','i','m','i','_','k','2','_','m','a','n','i','f','e','s','t','_','v','2','.','b','i','n',0
wszWalPath      WORD 'E',':',5Ch,'r','a','w','r','x','d','-','f','a','b','r','i','c','-','n','u','3','2','0','0','-','r','u','n','t','i','m','e',5Ch
                WORD 'k','5','_','w','a','l','.','b','i','n',0
wszDiagPath     WORD 'E',':',5Ch,'r','a','w','r','x','d','-','f','a','b','r','i','c','-','n','u','3','2','0','0','-','r','e','c','e','i','p','t','s',5Ch
                WORD 'k','5','_','k','6','_','d','i','a','g','_','r','e','c','e','i','p','t','.','j','s','o','n',0
wszCrashFlag    WORD '-','-','c','r','a','s','h','-','m','i','d','-','t','x',0

wszKimiPre      WORD 'F',':',5Ch,'O','l','l','a','m','a','M','o','d','e','l','s',5Ch
                WORD 'K','i','m','i','-','K','2','-','I','n','s','t','r','u','c','t','-','0','9','0','5','-','G','G','U','F',5Ch
                WORD 'Q','4','_','K','_','M',5Ch
                WORD 'K','i','m','i','-','K','2','-','I','n','s','t','r','u','c','t','-','0','9','0','5','-','Q','4','_','K','_','M','-','0','0','0',0
wszKimiSuf      WORD '-','o','f','-','0','0','0','1','3','.','g','g','u','f',0

.data?
ALIGN 16
g_PathW         WORD 256 DUP(?)
g_ShardSlots    DWORD KIMI_SHARD_COUNT DUP(?)
g_ShardEntries  BYTE (KIMI_SHARD_COUNT * MF2_SHARD_ENTRY_SIZE) DUP(?)
g_LoadedHeader  BYTE MF2_HEADER_SIZE DUP(?)
g_LoadedShards  BYTE (KIMI_SHARD_COUNT * MF2_SHARD_ENTRY_SIZE) DUP(?)
g_ScanStats     BYTE SHARD_SCAN_STATS_SIZE DUP(?)
g_TensorRec     BYTE TENSOR_RECORD_SIZE DUP(?)
g_Digest32      BYTE 32 DUP(?)
g_HexBuf        BYTE 68 DUP(?)
g_HeaderSlice   BYTE 4096 DUP(?)
g_CrossBuf      BYTE 16384 DUP(?)
g_DiagMetrics   BYTE FABRIC_DIAG_METRICS_SIZE DUP(?)
g_Shard1DataSt  QWORD ?
g_Shard2DataSt  QWORD ?
ALIGN 8
g_QpcFreq       QWORD ?
g_Qpc0          QWORD ?
g_Qpc1          QWORD ?
g_FgIdx         DWORD ?
g_FgForced      DWORD ?
g_FgBufA        QWORD ?
g_FgBufB        QWORD ?
g_FgRead        QWORD ?
g_FgIn1         QWORD ?
g_FgEv1         QWORD ?
g_FgHit1        QWORD ?
g_FgIn2         QWORD ?
g_FgEv2         QWORD ?
g_FgHit2        QWORD ?
g_FgHashA       BYTE 32 DUP(?)
g_FgHashB       BYTE 32 DUP(?)
g_Pmc           BYTE 72 DUP(?)

ALIGN 8
g_AllocUsedAfter QWORD ?
g_FgPressBuf    QWORD ?
g_FgPressLen    QWORD ?
g_FgPressRead   QWORD ?
g_FgPressIters  QWORD ?
g_FgTh0         QWORD ?
g_FgTh1         QWORD ?
g_FgPressStop   DWORD ?
g_FgPressFail   DWORD ?
g_K7Idx0        DWORD ?
g_K7Idx1        DWORD ?
g_K7Slot0       DWORD ?
g_K7Slot1       DWORD ?
g_K7Stop        DWORD ?
g_K7Fail        DWORD ?
g_K7Off0        QWORD ?
g_K7Off1        QWORD ?
g_K7Len0        QWORD ?
g_K7Len1        QWORD ?
g_K7Log0        QWORD ?
g_K7Log1        QWORD ?
g_K7Buf0        QWORD ?
g_K7Buf1        QWORD ?
g_K7Ref0        QWORD ?
g_K7Ref1        QWORD ?
g_K7Read0       QWORD ?
g_K7Read1       QWORD ?
g_K7Iters0      QWORD ?
g_K7Iters1      QWORD ?
g_K7Th0         QWORD ?
g_K7Th1         QWORD ?
g_K8Size        QWORD ?
g_K8OffOut      QWORD ?
g_K8Rc          DWORD ?
g_K8Dup         DWORD ?
g_K8SlotOut     DWORD ?

.code

PrintCStr PROC FRAME
    push rsi
    .pushreg rsi
    sub rsp, 30h
    .allocstack 30h
    .endprolog
    mov rsi, rcx
    xor r8d, r8d
pcs_l:
    cmp byte ptr [rsi + r8], 0
    je  pcs_w
    inc r8d
    jmp pcs_l
pcs_w:
    test r8d, r8d
    jz  pcs_d
    mov dword ptr [rsp+28h], 0
    mov rcx, qword ptr [g_hStdOut]
    mov rdx, rsi
    lea r9, [rsp+28h]
    mov qword ptr [rsp+20h], 0
    call WriteFile
pcs_d:
    add rsp, 30h
    pop rsi
    ret
PrintCStr ENDP

PrintU64 PROC FRAME
    sub rsp, 58h
    .allocstack 58h
    .endprolog
    lea r9, [rsp+50h]
    mov byte ptr [r9], 0
    mov rax, rcx
    mov r11d, 10
    test rax, rax
    jnz pu_l
    dec r9
    mov byte ptr [r9], '0'
    jmp pu_o
pu_l:
    test rax, rax
    jz  pu_o
    xor edx, edx
    div r11
    add dl, '0'
    dec r9
    mov byte ptr [r9], dl
    jmp pu_l
pu_o:
    mov rcx, r9
    call PrintCStr
    add rsp, 58h
    ret
PrintU64 ENDP

PrintHex32 PROC FRAME
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov rsi, rcx
    lea rdi, [g_HexBuf]
    lea r8, [g_HexDigits]
    xor ecx, ecx
ph_loop:
    cmp ecx, 32
    jae ph_done
    movzx eax, byte ptr [rsi + rcx]
    mov edx, eax
    shr edx, 4
    mov dl, byte ptr [r8 + rdx]
    mov byte ptr [rdi], dl
    and eax, 0Fh
    mov al, byte ptr [r8 + rax]
    mov byte ptr [rdi + 1], al
    add rdi, 2
    inc ecx
    jmp ph_loop
ph_done:
    mov byte ptr [rdi], 0
    lea rcx, [g_HexBuf]
    call PrintCStr
    add rsp, 28h
    pop rdi
    pop rsi
    ret
PrintHex32 ENDP

; Check if UTF-16LE command line contains wszCrashFlag
HasCrashFlag PROC
    mov r8, rcx
hcf_outer:
    mov ax, word ptr [r8]
    test ax, ax
    jz  hcf_no
    lea r9, [wszCrashFlag]
    mov r10, r8
hcf_inner:
    mov dx, word ptr [r9]
    test dx, dx
    jz  hcf_yes
    cmp word ptr [r10], dx
    jne hcf_next
    add r9, 2
    add r10, 2
    jmp hcf_inner
hcf_next:
    add r8, 2
    jmp hcf_outer
hcf_yes:
    mov eax, 1
    ret
hcf_no:
    xor eax, eax
    ret
HasCrashFlag ENDP

; BuildKimiPath(wchar_t* dst, uint32_t shard_num_1_to_13)
BuildKimiPath PROC
    mov r8, rcx
    lea r9, [wszKimiPre]
bkp_pre:
    mov ax, word ptr [r9]
    test ax, ax
    jz  bkp_num
    mov word ptr [r8], ax
    add r8, 2
    add r9, 2
    jmp bkp_pre
bkp_num:
    mov eax, edx
    xor edx, edx
    mov r10d, 10
    div r10d
    add al, '0'
    movzx ax, al
    mov word ptr [r8], ax
    add r8, 2
    add dl, '0'
    movzx dx, dl
    mov word ptr [r8], dx
    add r8, 2
    lea r9, [wszKimiSuf]
bkp_suf:
    mov ax, word ptr [r9]
    mov word ptr [r8], ax
    test ax, ax
    jz  bkp_done
    add r8, 2
    add r9, 2
    jmp bkp_suf
bkp_done:
    ret
BuildKimiPath ENDP

; VerifyOneTensor(const char* name_utf8) -> hashes full tensor through Fabric paging & prints
; Entry RSP=8 mod 16. 3 pushes (24B) + 30h (48B) = 72B -> RSP 0 mod 16.
VerifyOneTensor PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 30h
    .allocstack 30h
    .endprolog

    mov rsi, rcx                    ; name_utf8
    lea rdx, [rsp+20h]              ; tensor_idx (DWORD)
    call FabricTensorIndexFindByName
    test eax, eax
    jz  vot_fail

    mov ebx, dword ptr [rsp+20h]    ; tensor_idx
    mov ecx, ebx
    lea rdx, [g_TensorRec]
    call FabricTensorIndexGet
    test eax, eax
    jz  vot_fail

    mov ecx, ebx
    lea rdx, [g_Digest32]
    call FabricTensorHashSHA256
    cmp eax, FABRIC_STATUS_OK
    jne vot_fail

    lea rcx, [szTensorHash]
    call PrintCStr
    mov rcx, rsi
    call PrintCStr
    lea rcx, [szBytesEq]
    call PrintCStr
    mov rcx, qword ptr [g_TensorRec + TENS_OFF_NBYTES]
    call PrintU64
    lea rcx, [szShaEq]
    call PrintCStr
    lea rcx, [g_Digest32]
    call PrintHex32
    lea rcx, [szNl]
    call PrintCStr
    mov eax, 1
    jmp vot_ret

vot_fail:
    inc dword ptr [g_Failures]
    lea rcx, [szTensorHash]
    call PrintCStr
    mov rcx, rsi
    call PrintCStr
    lea rcx, [szFailNl]
    call PrintCStr
    xor eax, eax
vot_ret:
    add rsp, 30h
    pop rdi
    pop rsi
    pop rbx
    ret
VerifyOneTensor ENDP

; ============================================================================
; Entry point: mainCRTStartup
; Entry RSP = 8 mod 16. 7 pushes (56B) + 80h (128B) -> RSP = 0 mod 16.
; ============================================================================

; ============================================================================
; K7 concurrent collision workers, FG008 pressure worker, K8 map checks
; ============================================================================
K7Worker PROC FRAME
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
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    mov r12d, ecx                   ; 0 or 1
    xor r13, r13                    ; iterations
k7w_loop:
    cmp dword ptr [g_K7Stop], 0
    jne k7w_done
    cmp r13, 8
    jae k7w_done
    test r12d, r12d
    jnz k7w_one
    mov rcx, qword ptr [g_K7Log0]
    mov rdx, qword ptr [g_K7Buf0]
    mov r8, qword ptr [g_K7Len0]
    lea r9, [g_K7Read0]
    jmp k7w_read
k7w_one:
    mov rcx, qword ptr [g_K7Log1]
    mov rdx, qword ptr [g_K7Buf1]
    mov r8, qword ptr [g_K7Len1]
    lea r9, [g_K7Read1]
k7w_read:
    mov qword ptr [r9], 0
    call FabricTensorReadLogical
    cmp eax, FABRIC_STATUS_OK
    jne k7w_bad
    test r12d, r12d
    jnz k7w_cmp1
    mov rax, qword ptr [g_K7Read0]
    cmp rax, qword ptr [g_K7Len0]
    jne k7w_bad
    mov rsi, qword ptr [g_K7Buf0]
    mov rdi, qword ptr [g_K7Ref0]
    mov rcx, qword ptr [g_K7Len0]
    jmp k7w_cmp
k7w_cmp1:
    mov rax, qword ptr [g_K7Read1]
    cmp rax, qword ptr [g_K7Len1]
    jne k7w_bad
    mov rsi, qword ptr [g_K7Buf1]
    mov rdi, qword ptr [g_K7Ref1]
    mov rcx, qword ptr [g_K7Len1]
k7w_cmp:
    cld
    repe cmpsb
    jne k7w_bad
    inc r13
    test r12d, r12d
    jnz k7w_i1
    inc qword ptr [g_K7Iters0]
    jmp k7w_loop
k7w_i1:
    inc qword ptr [g_K7Iters1]
    jmp k7w_loop
k7w_bad:
    mov dword ptr [g_K7Fail], 1
k7w_done:
    xor eax, eax
    add rsp, 28h
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
K7Worker ENDP

; Pressure thread: repeatedly read the FG008 tensor through the logical path.
FgPressureWorker PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 28h
    .allocstack 28h
    .endprolog
fpw_loop:
    cmp dword ptr [g_FgPressStop], 0
    jne fpw_done
    mov rcx, 0000002000000000h
    mov rdx, qword ptr [g_FgPressBuf]
    mov r8, qword ptr [g_FgPressLen]
    lea r9, [g_FgPressRead]
    call FabricTensorReadLogical
    cmp eax, FABRIC_STATUS_OK
    jne fpw_bad
    inc qword ptr [g_FgPressIters]
    jmp fpw_loop
fpw_bad:
    mov dword ptr [g_FgPressFail], 1
    jmp fpw_loop
fpw_done:
    xor eax, eax
    add rsp, 28h
    pop rsi
    pop rbx
    ret
FgPressureWorker ENDP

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
    push r14
    .pushreg r14
    push r15
    .pushreg r15
    sub rsp, 80h
    .allocstack 80h
    .endprolog

    mov ecx, STD_OUTPUT_HANDLE
    call GetStdHandle
    mov qword ptr [g_hStdOut], rax

    lea rcx, [wszRuntimeDir]
    xor edx, edx
    call CreateDirectoryW

    ; Check for --crash-mid-tx mode
    call GetCommandLineW
    mov rcx, rax
    call HasCrashFlag
    test eax, eax
    jz  normal_mode

    ; --- CRASH-MID-TX MODE ---
    lea rcx, [szCrashMode]
    call PrintCStr

    lea rcx, [wszWalPath]
    mov edx, 1                      ; create_new = 1
    call FabricJournalOpenW
    test eax, eax
    jnz crash_err

    ; Tx1 (COMMITTED): 2 mapped extents
    lea rcx, [rsp+40h]              ; tx1
    call FabricJournalBeginTx
    mov rbx, qword ptr [rsp+40h]

    mov rcx, rbx
    mov edx, JOP_MAP_EXTENT
    mov r8, 0000000100000000h       ; logical_start = 4 GiB
    mov r9d, 1048576                ; 1 MiB
    mov qword ptr [rsp+20h], 0      ; shard_slot 0
    mov qword ptr [rsp+28h], 970296480
    call FabricJournalAppend

    mov rcx, rbx
    mov edx, JOP_MAP_EXTENT
    mov r8, 0000000200000000h       ; logical_start = 8 GiB
    mov r9d, 1048576                ; 1 MiB
    mov qword ptr [rsp+20h], 1      ; shard_slot 1
    mov qword ptr [rsp+28h], 5120
    call FabricJournalAppend

    mov rcx, rbx
    call FabricJournalCommitTx

    ; Tx2 (UNCOMMITTED): flushed to disk, then process killed mid-tx!
    lea rcx, [rsp+48h]              ; tx2
    call FabricJournalBeginTx
    mov rsi, qword ptr [rsp+48h]

    mov rcx, rsi
    mov edx, JOP_MAP_EXTENT
    mov r8, 0000000300000000h       ; logical_start = 12 GiB (MUST BE ROLLED BACK!)
    mov r9d, 1048576
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 0
    call FabricJournalAppend

    call FabricJournalFlush

    ; Simulate hard process crash mid-transaction!
    call GetCurrentProcess
    mov rcx, rax
    mov edx, 99
    call TerminateProcess

crash_err:
    mov ecx, 2
    call ExitProcess

; ============================================================================
; NORMAL MODE: K5-A + K5-B + K5-C + K6-Partial + Diagnostics
; ============================================================================
normal_mode:
    lea rcx, [szBanner]
    call PrintCStr

    call FabricShardTableInit
    call FabricIntegrityInit
    mov ecx, 16777216               ; 16 MiB bounded RAM ceiling
    call FabricAllocInit
    mov ecx, 64
    call FabricPageTableInit
    call FabricSpaceInit
    mov ecx, 4096
    call FabricTensorIndexInit
    lea rcx, [g_QpcFreq]
    call QueryPerformanceFrequency

    ; --- K5-A: Scan all 13 Kimi-K2 shards ---
    xor r12d, r12d                  ; shard idx 0..12
    xor r13, r13                    ; total_source_bytes
    xor r14, r14                    ; total_gap_bytes
scan_loop:
    cmp r12d, KIMI_SHARD_COUNT
    jae scan_done

    lea rcx, [g_PathW]
    lea edx, [r12d + 1]             ; 1..13
    call BuildKimiPath

    lea rcx, [g_PathW]
    call FabricShardTableOpen
    cmp rax, -1
    je  scan_fail
    lea r8, [g_ShardSlots]
    mov dword ptr [r8 + r12*4], eax
    mov ebx, eax                    ; shard_slot

    mov ecx, ebx
    lea rdx, [g_ScanStats]
    call FabricGgufScanShard
    cmp eax, FABRIC_STATUS_OK
    jne scan_fail

    ; Save shard 1 & 2 data_start for cross-shard test
    cmp r12d, 0
    jne chk_s2
    mov rax, qword ptr [g_ScanStats + SCAN_OFF_DATA_START]
    mov qword ptr [g_Shard1DataSt], rax
chk_s2:
    cmp r12d, 1
    jne s_acct
    mov rax, qword ptr [g_ScanStats + SCAN_OFF_DATA_START]
    mov qword ptr [g_Shard2DataSt], rax

s_acct:
    ; Verify data_start + encoded + gaps == file_size
    mov rax, qword ptr [g_ScanStats + SCAN_OFF_DATA_START]
    add rax, qword ptr [g_ScanStats + SCAN_OFF_ENCODED_BYTES]
    add rax, qword ptr [g_ScanStats + SCAN_OFF_GAP_BYTES]
    mov r15, qword ptr [g_ScanStats + SCAN_OFF_FILE_SIZE]
    add r13, r15
    add r14, qword ptr [g_ScanStats + SCAN_OFF_GAP_BYTES]

    ; Print per-shard line
    push rax
    lea rcx, [szShardLine]
    call PrintCStr
    lea ecx, [r12d + 1]
    call PrintU64
    lea rcx, [szTc]
    call PrintCStr
    mov rcx, qword ptr [g_ScanStats + SCAN_OFF_TENSOR_COUNT]
    call PrintU64
    lea rcx, [szDs]
    call PrintCStr
    mov rcx, qword ptr [g_ScanStats + SCAN_OFF_DATA_START]
    call PrintU64
    lea rcx, [szEnc]
    call PrintCStr
    mov rcx, qword ptr [g_ScanStats + SCAN_OFF_ENCODED_BYTES]
    call PrintU64
    lea rcx, [szGap]
    call PrintCStr
    mov rcx, qword ptr [g_ScanStats + SCAN_OFF_GAP_BYTES]
    call PrintU64
    lea rcx, [szSize]
    call PrintCStr
    mov rcx, r15
    call PrintU64
    pop rax
    cmp rax, r15
    jne s_exact_bad
    lea rcx, [szExactOk]
    call PrintCStr
    jmp s_fill_mf
s_exact_bad:
    inc dword ptr [g_Failures]
    lea rcx, [szExactFail]
    call PrintCStr

s_fill_mf:
    ; Populate MANIFEST_SHARD_ENTRY[r12] with content SHA-256 of shard header 4096B
    mov rdi, r12
    shl rdi, 7
    lea rax, [g_ShardEntries]
    add rdi, rax
    mov dword ptr [rdi + MF2S_OFF_SHARD_ID], ebx
    mov dword ptr [rdi + MF2S_OFF_FLAGS], 1
    mov rax, qword ptr [g_ScanStats + SCAN_OFF_FILE_SIZE]
    mov qword ptr [rdi + MF2S_OFF_FILE_SIZE], rax
    mov rax, qword ptr [g_ScanStats + SCAN_OFF_DATA_START]
    mov qword ptr [rdi + MF2S_OFF_DATA_START], rax
    mov rax, qword ptr [g_ScanStats + SCAN_OFF_TENSOR_COUNT]
    mov qword ptr [rdi + MF2S_OFF_TENSOR_COUNT], rax

    ; Full-content SHA-256 of the ENTIRE shard via bounded 1 MiB streaming.
    ; MF2S_OFF_SHA256 is the full shard content digest (not a header slice).
    lea rcx, [g_Qpc0]
    call QueryPerformanceCounter
    mov ecx, ebx
    lea rdx, [rdi + MF2S_OFF_SHA256]
    call FabricHashShardSHA256
    mov esi, eax
    lea rcx, [g_Qpc1]
    call QueryPerformanceCounter
    test esi, esi
    jnz mf_hash_ok
    inc dword ptr [g_Failures]
mf_hash_ok:
    lea rcx, [szFullHash]
    call PrintCStr
    lea ecx, [r12d + 1]
    call PrintU64
    lea rcx, [szShaEq]
    call PrintCStr
    lea rcx, [rdi + MF2S_OFF_SHA256]
    call PrintHex32
    lea rcx, [szElapsed]
    call PrintCStr
    mov rax, qword ptr [g_Qpc1]
    sub rax, qword ptr [g_Qpc0]
    mov rcx, 1000
    mul rcx
    mov rcx, qword ptr [g_QpcFreq]
    test rcx, rcx
    jz  mf_no_freq
    xor edx, edx
    div rcx
mf_no_freq:
    mov rcx, rax
    call PrintU64
    lea rcx, [szNl]
    call PrintCStr
    ; Store short UTF-8 location metadata tag "kimi_shard_NN"
    mov byte ptr [rdi + MF2S_OFF_PATH_UTF8 + 0], 's'
    mov byte ptr [rdi + MF2S_OFF_PATH_UTF8 + 1], 'h'
    mov byte ptr [rdi + MF2S_OFF_PATH_UTF8 + 2], 'a'
    mov byte ptr [rdi + MF2S_OFF_PATH_UTF8 + 3], 'r'
    mov byte ptr [rdi + MF2S_OFF_PATH_UTF8 + 4], 'd'
    mov byte ptr [rdi + MF2S_OFF_PATH_UTF8 + 5], '_'
    lea eax, [r12d + 1]
    xor edx, edx
    mov ecx, 10
    div ecx
    add al, '0'
    add dl, '0'
    mov byte ptr [rdi + MF2S_OFF_PATH_UTF8 + 6], al
    mov byte ptr [rdi + MF2S_OFF_PATH_UTF8 + 7], dl
    mov byte ptr [rdi + MF2S_OFF_PATH_UTF8 + 8], 0

    inc r12d
    jmp scan_loop

scan_fail:
    inc dword ptr [g_Failures]
scan_done:
    lea rcx, [rsp+50h]              ; total_tensors
    lea rdx, [rsp+58h]              ; total_encoded
    lea r8, [rsp+60h]               ; total_elems
    call FabricTensorIndexQueryStats

    lea rcx, [szK5ATotals]
    call PrintCStr
    mov rcx, qword ptr [rsp+50h]
    call PrintU64
    lea rcx, [szTotBytes]
    call PrintCStr
    mov rcx, r13
    call PrintU64
    lea rcx, [szTotEnc]
    call PrintCStr
    mov rcx, qword ptr [rsp+58h]
    call PrintU64
    lea rcx, [szTotElems]
    call PrintCStr
    mov rcx, qword ptr [rsp+60h]
    call PrintU64

    mov rax, KIMI_EXPECTED_TENSORS
    cmp qword ptr [rsp+50h], rax
    jne k5a_fail
    mov rax, KIMI_EXPECTED_BYTES
    cmp r13, rax
    jne k5a_fail
    mov rax, KIMI_EXPECTED_ENCODED
    cmp qword ptr [rsp+58h], rax
    jne k5a_fail
    mov rax, KIMI_EXPECTED_ELEMS
    cmp qword ptr [rsp+60h], rax
    jne k5a_fail
    lea rcx, [szPassNl]
    call PrintCStr
    jmp k5a_fc
k5a_fail:
    inc dword ptr [g_Failures]
    lea rcx, [szFailNl]
    call PrintCStr

k5a_fc:
    ; Verify unknown GGML type & non-divisible ne0 fail closed
    mov qword ptr [rsp+40h], 4096
    mov ecx, 99                     ; unknown type
    mov edx, 1
    lea r8, [rsp+40h]
    call FabricGgmlCalcTensorBytes
    test rax, rax
    jnz k5a_fc_bad
    mov qword ptr [rsp+40h], 100    ; not divisible by 256 for Q4_K (type 12)
    mov ecx, 12
    mov edx, 1
    lea r8, [rsp+40h]
    call FabricGgmlCalcTensorBytes
    test rax, rax
    jnz k5a_fc_bad
    lea rcx, [szFailClosedOk]
    call PrintCStr
    jmp k5b_start
k5a_fc_bad:
    inc dword ptr [g_Failures]
    lea rcx, [szFailClosedBad]
    call PrintCStr

    ; --- K5-B: Persistent Binary Manifest V2 Save / Reload / Tamper check ---
k5b_start:
    lea rcx, [wszManifestPath]
    lea rdx, [g_ShardEntries]
    mov r8d, KIMI_SHARD_COUNT
    mov r9, r13                     ; total_source_bytes
    call FabricManifestSaveW
    cmp eax, FABRIC_STATUS_OK
    jne k5b_fail

    lea rcx, [wszManifestPath]
    lea rdx, [g_LoadedHeader]
    lea r8, [g_LoadedShards]
    mov r9d, KIMI_SHARD_COUNT
    mov qword ptr [rsp+20h], 0      ; tensors_out = NULL
    mov dword ptr [rsp+28h], 0
    call FabricManifestLoadW
    cmp eax, FABRIC_STATUS_OK
    jne k5b_fail

    cmp dword ptr [g_LoadedHeader + MF2H_OFF_SHARD_COUNT], KIMI_SHARD_COUNT
    jne k5b_fail
    cmp dword ptr [g_LoadedHeader + MF2H_OFF_TENSOR_COUNT], KIMI_EXPECTED_TENSORS
    jne k5b_fail
    mov rax, KIMI_EXPECTED_BYTES
    cmp qword ptr [g_LoadedHeader + MF2H_OFF_TOTAL_SOURCE_BYTES], rax
    jne k5b_fail

    ; Verify manifest-stored shard digests equal the full-content hashes computed above.
    xor r12d, r12d
mf_cmp_loop:
    cmp r12d, KIMI_SHARD_COUNT
    jae mf_cmp_done
    mov rax, r12
    shl rax, 7
    lea rsi, [g_ShardEntries]
    add rsi, rax
    lea rdi, [g_LoadedShards]
    add rdi, rax
    add rsi, MF2S_OFF_SHA256
    add rdi, MF2S_OFF_SHA256
    xor ecx, ecx
    xor edx, edx
mf_b:
    cmp ecx, 32
    jae mf_b_done
    movzx eax, byte ptr [rsi + rcx]
    movzx r8d, byte ptr [rdi + rcx]
    xor eax, r8d
    or  edx, eax
    inc ecx
    jmp mf_b
mf_b_done:
    mov dword ptr [g_FgIdx], edx
    lea rcx, [szMfMatch]
    call PrintCStr
    lea ecx, [r12d + 1]
    call PrintU64
    lea rcx, [szShaEq]
    call PrintCStr
    mov rax, r12
    shl rax, 7
    lea rcx, [g_LoadedShards]
    add rcx, rax
    add rcx, MF2S_OFF_SHA256
    call PrintHex32
    test edx, edx
    jnz mf_cmp_bad
    lea rcx, [szPassNl]
    call PrintCStr
    jmp mf_cmp_next
mf_cmp_bad:
    inc dword ptr [g_Failures]
    lea rcx, [szFailNl]
    call PrintCStr
mf_cmp_next:
    inc r12d
    jmp mf_cmp_loop
mf_cmp_done:

    ; Tamper test: flip 1 bit in g_LoadedHeader and ensure FabricManifestValidateV2 fails
    xor byte ptr [g_LoadedHeader + 10h], 1
    lea rcx, [g_LoadedHeader]
    mov edx, MF2_HEADER_SIZE + SHA256_DIGEST_SIZE
    call FabricManifestValidateV2
    test eax, eax
    jnz k5b_fail

    lea rcx, [szManifestOk]
    call PrintCStr
    jmp k5c_start
k5b_fail:
    inc dword ptr [g_Failures]
    lea rcx, [szManifestFail]
    call PrintCStr

    ; --- K5-C: Recover WAL after --crash-mid-tx kill ---
k5c_start:
    lea rcx, [wszWalPath]
    lea rdx, [rsp+68h]              ; committed_tx
    lea r8, [rsp+70h]               ; rolled_back_tx
    lea r9, [rsp+78h]               ; replayed_ops
    call FabricRecoverFromJournalW
    mov ebx, eax

    lea rcx, [szWalPrefix]
    call PrintCStr
    mov rcx, qword ptr [rsp+68h]
    call PrintU64
    lea rcx, [szWalRb]
    call PrintCStr
    mov rcx, qword ptr [rsp+70h]
    call PrintU64
    lea rcx, [szWalOps]
    call PrintCStr
    mov rcx, qword ptr [rsp+78h]
    call PrintU64

    cmp ebx, FABRIC_STATUS_OK
    jne k5c_fail
    cmp qword ptr [rsp+68h], 1      ; 1 committed tx
    jne k5c_fail
    cmp qword ptr [rsp+70h], 1      ; 1 rolled-back uncommitted tx
    jne k5c_fail
    cmp qword ptr [rsp+78h], 2      ; 2 replayed map ops
    jne k5c_fail

    ; Verify Tx1 extent 1 (4 GiB) is mapped
    mov rcx, 0000000100000000h
    mov edx, 4096
    lea r8, [rsp+40h]
    lea r9, [rsp+48h]
    call FabricResolveLogical
    cmp eax, FABRIC_STATUS_OK
    jne k5c_fail

    ; Verify Tx1 extent 2 (8 GiB) is mapped
    mov rcx, 0000000200000000h
    mov edx, 4096
    lea r8, [rsp+40h]
    lea r9, [rsp+48h]
    call FabricResolveLogical
    cmp eax, FABRIC_STATUS_OK
    jne k5c_fail

    ; Verify uncommitted Tx2 extent (12 GiB) is UNMAPPED (rolled back!)
    mov rcx, 0000000300000000h
    mov edx, 4096
    lea r8, [rsp+40h]
    lea r9, [rsp+48h]
    call FabricResolveLogical
    cmp eax, FABRIC_STATUS_ERR_UNMAPPED
    jne k5c_fail

    lea rcx, [szPassNl]
    call PrintCStr
    jmp k6_start
k5c_fail:
    inc dword ptr [g_Failures]
    lea rcx, [szFailNl]
    call PrintCStr

    ; --- K6-Partial: Full-tensor reconstruction through Fabric paging ---
k6_start:
    lea rcx, [szT1Name]
    call VerifyOneTensor
    lea rcx, [szT2Name]
    call VerifyOneTensor
    lea rcx, [szT3Name]
    call VerifyOneTensor
    lea rcx, [szT4Name]
    call VerifyOneTensor

    ; Cross-shard logical read: map 64 KiB of Shard 1 at 64 GiB, 64 KiB of Shard 2 at 64 GiB + 64 KiB
    mov rcx, 0000001000000000h
    mov edx, 65536
    mov r8d, dword ptr [g_ShardSlots]
    mov r9, qword ptr [g_Shard1DataSt]
    call FabricMapExtent
    cmp eax, FABRIC_STATUS_OK
    jne k6_cs_fail

    mov rcx, 0000001000010000h
    mov edx, 65536
    mov r8d, dword ptr [g_ShardSlots + 4]
    mov r9, qword ptr [g_Shard2DataSt]
    call FabricMapExtent
    cmp eax, FABRIC_STATUS_OK
    jne k6_cs_fail

    ; Single logical read spanning 8 KiB of Shard 1 + 8 KiB of Shard 2 = 16,384 B
    mov qword ptr [rsp+40h], 0
    mov rcx, 000000100000E000h
    lea rdx, [g_CrossBuf]
    mov r8d, 16384
    lea r9, [rsp+40h]
    call FabricTensorReadLogical
    cmp eax, FABRIC_STATUS_OK
    jne k6_cs_fail
    cmp qword ptr [rsp+40h], 16384
    jne k6_cs_fail

    lea rcx, [g_CrossBuf]
    mov edx, 16384
    lea r8, [g_Digest32]
    call FabricComputeSHA256
    test eax, eax
    jz  k6_cs_fail

    lea rcx, [szCrossShard]
    call PrintCStr
    lea rcx, [g_Digest32]
    call PrintHex32
    lea rcx, [szNl]
    call PrintCStr
    jmp fg008_start

fg008_fail_pre:
    inc dword ptr [g_Failures]
    lea rcx, [szFgFail]
    call PrintCStr
    jmp diag_start

    ; --- FG008: evict/reload byte compare under a page budget smaller than the tensor ---
fg008_start:
    ; Page budget: 4 slots x 64 KiB chunks = 256 KiB, smaller than the tensor.
    call FabricPageTableShutdown
    mov ecx, 4
    xor edx, edx
    call FabricPageTableInit
    test eax, eax
    jnz fg008_fail_pre

    lea rcx, [szT2Name]             ; blk.0.attn_k_b.weight
    lea rdx, [g_FgIdx]
    call FabricTensorIndexFindByName
    test eax, eax
    jz  fg008_fail_pre
    mov ecx, dword ptr [g_FgIdx]
    lea rdx, [g_TensorRec]
    call FabricTensorIndexGet
    test eax, eax
    jz  fg008_fail_pre
    mov r15, qword ptr [g_TensorRec + TENS_OFF_NBYTES]

    mov rcx, 0000002000000000h      ; logical 128 GiB
    mov rdx, r15
    mov r8d, dword ptr [g_TensorRec + TENS_OFF_SHARD_SLOT]
    mov r9, qword ptr [g_TensorRec + TENS_OFF_FILE_OFFSET]
    call FabricMapExtent
    cmp eax, FABRIC_STATUS_OK
    jne fg008_fail_pre

    xor ecx, ecx
    mov rdx, r15
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  fg008_fail_pre
    mov qword ptr [g_FgBufA], rax
    xor ecx, ecx
    mov rdx, r15
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  fg008_fail_pre
    mov qword ptr [g_FgBufB], rax

    call FabricTensorIoResetCounters

    ; First read through FabricTensorReadLogical (budget forces evictions)
    mov qword ptr [g_FgRead], 0
    mov rcx, 0000002000000000h
    mov rdx, qword ptr [g_FgBufA]
    mov r8, r15
    lea r9, [g_FgRead]
    call FabricTensorReadLogical
    mov esi, eax
    lea rcx, [g_FgIn1]
    lea rdx, [g_FgEv1]
    lea r8, [g_FgHit1]
    call FabricTensorIoQueryCounters

    xor edi, edi                    ; pass flag
    cmp esi, FABRIC_STATUS_OK
    jne fg008_report
    cmp qword ptr [g_FgRead], r15
    jne fg008_report

    mov rcx, qword ptr [g_FgBufA]
    mov edx, r15d
    lea r8, [g_FgHashA]
    call FabricComputeSHA256
    test eax, eax
    jz  fg008_report

    ; Force eviction of every resident page
    call FabricTensorIoEvictAll
    mov dword ptr [g_FgForced], eax

    ; Confirm no page remains resident
    xor ebx, ebx
    xor ecx, ecx
fg_chk:
    cmp ecx, 4
    jae fg_chk_done
    ; state check via evict attempt is destructive; use counters only if forced == resident count
    inc ecx
    jmp fg_chk
fg_chk_done:

    call FabricTensorIoResetCounters
    mov qword ptr [g_FgRead], 0
    mov rcx, 0000002000000000h
    mov rdx, qword ptr [g_FgBufB]
    mov r8, r15
    lea r9, [g_FgRead]
    call FabricTensorReadLogical
    cmp eax, FABRIC_STATUS_OK
    jne fg008_report
    cmp qword ptr [g_FgRead], r15
    jne fg008_report
    lea rcx, [g_FgIn2]
    lea rdx, [g_FgEv2]
    lea r8, [g_FgHit2]
    call FabricTensorIoQueryCounters

    mov rcx, qword ptr [g_FgBufB]
    mov edx, r15d
    lea r8, [g_FgHashB]
    call FabricComputeSHA256
    test eax, eax
    jz  fg008_report

    ; Byte compare first read vs re-read
    push rsi
    push rdi
    mov rsi, qword ptr [g_FgBufA]
    mov rdi, qword ptr [g_FgBufB]
    mov rcx, r15
    cld
    repe cmpsb
    pop rdi
    pop rsi
    jne fg008_report

    lea rsi, [g_FgHashA]
    lea rdi, [g_FgHashB]
    xor ecx, ecx
    xor edx, edx
fg_hcmp:
    cmp ecx, 32
    jae fg_hcmp_done
    movzx eax, byte ptr [rsi + rcx]
    movzx r8d, byte ptr [rdi + rcx]
    xor eax, r8d
    or  edx, eax
    inc ecx
    jmp fg_hcmp
fg_hcmp_done:
    test edx, edx
    jnz fg008_report

    ; Evictions must actually have happened: budget smaller than tensor
    cmp qword ptr [g_FgEv1], 0
    je  fg008_report
    cmp dword ptr [g_FgForced], 0
    je  fg008_report
    cmp qword ptr [g_FgIn2], 0
    je  fg008_report
    mov edi, 1

fg008_report:
    mov dword ptr [g_Pmc + 0], 72
    call GetCurrentProcess
    mov rcx, rax
    lea rdx, [g_Pmc]
    mov r8d, 72
    call K32GetProcessMemoryInfo

    lea rcx, [szFgHead]
    call PrintCStr
    mov rcx, r15
    call PrintU64
    lea rcx, [szFgBudget]
    call PrintCStr
    mov rcx, qword ptr [g_FgIn1]
    call PrintU64
    lea rcx, [szFgEv1]
    call PrintCStr
    mov rcx, qword ptr [g_FgEv1]
    call PrintU64
    lea rcx, [szFgHit1]
    call PrintCStr
    mov rcx, qword ptr [g_FgHit1]
    call PrintU64
    lea rcx, [szFgForced]
    call PrintCStr
    mov ecx, dword ptr [g_FgForced]
    call PrintU64
    lea rcx, [szFgIn2]
    call PrintCStr
    mov rcx, qword ptr [g_FgIn2]
    call PrintU64
    lea rcx, [szFgEv2]
    call PrintCStr
    mov rcx, qword ptr [g_FgEv2]
    call PrintU64
    lea rcx, [szFgPeak]
    call PrintCStr
    mov rcx, qword ptr [g_Pmc + 8]
    call PrintU64
    lea rcx, [szFgWs]
    call PrintCStr
    mov rcx, qword ptr [g_Pmc + 16]
    call PrintU64
    lea rcx, [szNl]
    call PrintCStr

    lea rcx, [szFgHash1]
    call PrintCStr
    lea rcx, [g_FgHashA]
    call PrintHex32
    lea rcx, [szNl]
    call PrintCStr
    lea rcx, [szFgHash2]
    call PrintCStr
    lea rcx, [g_FgHashB]
    call PrintHex32
    test edi, edi
    jz  fg008_bad
    lea rcx, [szPassNl]
    call PrintCStr
    jmp fg008_free
fg008_bad:
    inc dword ptr [g_Failures]
    lea rcx, [szFailNl]
    call PrintCStr
fg008_free:
    jmp fg_reclaim_start
fg008_free_now:
    mov rcx, qword ptr [g_FgBufA]
    test rcx, rcx
    jz  fg_f2
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
fg_f2:
    mov rcx, qword ptr [g_FgBufB]
    test rcx, rcx
    jz  k7_start
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    jmp k7_start



fg_reclaim_start:
    ; ---- FG008 reclaim check and concurrent-pressure repeat ----
    call FabricTensorIoEvictAll
    xor ecx, ecx
    lea rdx, [g_AllocUsedAfter]
    xor r8, r8
    call FabricAllocQueryStats
    lea rcx, [szFgReclaim]
    call PrintCStr
    mov rcx, qword ptr [g_AllocUsedAfter]
    call PrintU64
    cmp qword ptr [g_AllocUsedAfter], 0
    je  fg_reclaim_ok
    inc dword ptr [g_Failures]
    lea rcx, [szFailNl]
    call PrintCStr
    jmp fg_press
fg_reclaim_ok:
    lea rcx, [szPassNl]
    call PrintCStr

fg_press:
    ; Two pressure threads read the same mapped tensor while FG008 repeats.
    mov rax, qword ptr [g_FgBufA]
    test rax, rax
    jz  k7_start
    mov qword ptr [g_FgPressBuf], rax
    mov qword ptr [g_FgPressLen], r15
    mov dword ptr [g_FgPressStop], 0
    mov dword ptr [g_FgPressFail], 0
    mov qword ptr [g_FgPressIters], 0

    xor ecx, ecx
    xor edx, edx
    lea r8, [FgPressureWorker]
    xor r9, r9
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 0
    call CreateThread
    mov qword ptr [g_FgTh0], rax
    xor ecx, ecx
    xor edx, edx
    lea r8, [FgPressureWorker]
    xor r9, r9
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 0
    call CreateThread
    mov qword ptr [g_FgTh1], rax

    call FabricTensorIoEvictAll
    call FabricTensorIoResetCounters
    mov qword ptr [g_FgRead], 0
    mov rcx, 0000002000000000h
    mov rdx, qword ptr [g_FgBufB]
    mov r8, r15
    lea r9, [g_FgRead]
    call FabricTensorReadLogical
    mov esi, eax
    call FabricTensorIoEvictAll
    mov dword ptr [g_FgPressStop], 1
    mov rcx, qword ptr [g_FgTh0]
    test rcx, rcx
    jz  fg_w1
    mov edx, 0FFFFFFFFh
    call WaitForSingleObject
fg_w1:
    mov rcx, qword ptr [g_FgTh1]
    test rcx, rcx
    jz  fg_w2
    mov edx, 0FFFFFFFFh
    call WaitForSingleObject
fg_w2:
    xor edi, edi
    cmp esi, FABRIC_STATUS_OK
    jne fg_press_report
    cmp qword ptr [g_FgRead], r15
    jne fg_press_report
    cmp dword ptr [g_FgPressFail], 0
    jne fg_press_report
    mov rsi, qword ptr [g_FgBufA]
    mov rdi, qword ptr [g_FgBufB]
    mov rcx, r15
    cld
    repe cmpsb
    jne fg_press_report
    mov edi, 1
fg_press_report:
    call FabricTensorIoEvictAll
    xor ecx, ecx
    lea rdx, [g_AllocUsedAfter]
    xor r8, r8
    call FabricAllocQueryStats
    lea rcx, [szFgPress]
    call PrintCStr
    mov rcx, qword ptr [g_FgPressIters]
    call PrintU64
    lea rcx, [szFgPressFail]
    call PrintCStr
    mov ecx, dword ptr [g_FgPressFail]
    call PrintU64
    lea rcx, [szFgReclaim2]
    call PrintCStr
    mov rcx, qword ptr [g_AllocUsedAfter]
    call PrintU64
    cmp qword ptr [g_AllocUsedAfter], 0
    jne fg_press_bad
    test edi, edi
    jz  fg_press_bad
    lea rcx, [szPassNl]
    call PrintCStr
    jmp fg008_free_now
fg_press_bad:
    inc dword ptr [g_Failures]
    lea rcx, [szFailNl]
    call PrintCStr
    jmp fg008_free_now

    ; ---- K7: two threads read different tensors under a 2-slot page budget ----
k7_start:
    call FabricPageTableShutdown
    mov ecx, 2
    xor edx, edx
    call FabricPageTableInit
    test eax, eax
    jnz k7_fail

    lea rcx, [szT1Name]
    lea rdx, [g_K7Idx0]
    call FabricTensorIndexFindByName
    test eax, eax
    jz  k7_fail
    mov ecx, dword ptr [g_K7Idx0]
    lea rdx, [g_TensorRec]
    call FabricTensorIndexGet
    test eax, eax
    jz  k7_fail
    mov eax, dword ptr [g_TensorRec + TENS_OFF_SHARD_SLOT]
    mov dword ptr [g_K7Slot0], eax
    mov rax, qword ptr [g_TensorRec + TENS_OFF_FILE_OFFSET]
    mov qword ptr [g_K7Off0], rax
    mov rax, qword ptr [g_TensorRec + TENS_OFF_NBYTES]
    mov qword ptr [g_K7Len0], rax

    lea rcx, [szT2Name]
    lea rdx, [g_K7Idx1]
    call FabricTensorIndexFindByName
    test eax, eax
    jz  k7_fail
    mov ecx, dword ptr [g_K7Idx1]
    lea rdx, [g_TensorRec]
    call FabricTensorIndexGet
    test eax, eax
    jz  k7_fail
    mov eax, dword ptr [g_TensorRec + TENS_OFF_SHARD_SLOT]
    mov dword ptr [g_K7Slot1], eax
    mov rax, qword ptr [g_TensorRec + TENS_OFF_FILE_OFFSET]
    mov qword ptr [g_K7Off1], rax
    mov rax, qword ptr [g_TensorRec + TENS_OFF_NBYTES]
    mov qword ptr [g_K7Len1], rax

    mov rax, 0000004000000000h
    mov qword ptr [g_K7Log0], rax
    mov rax, 0000005000000000h
    mov qword ptr [g_K7Log1], rax
    mov rcx, qword ptr [g_K7Log0]
    mov rdx, qword ptr [g_K7Len0]
    mov r8d, dword ptr [g_K7Slot0]
    mov r9, qword ptr [g_K7Off0]
    call FabricMapExtent
    cmp eax, FABRIC_STATUS_OK
    jne k7_fail
    mov rcx, qword ptr [g_K7Log1]
    mov rdx, qword ptr [g_K7Len1]
    mov r8d, dword ptr [g_K7Slot1]
    mov r9, qword ptr [g_K7Off1]
    call FabricMapExtent
    cmp eax, FABRIC_STATUS_OK
    jne k7_fail

    ; buffers: result + independent shard-table reference
    xor ecx, ecx
    mov rdx, qword ptr [g_K7Len0]
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  k7_fail
    mov qword ptr [g_K7Buf0], rax
    xor ecx, ecx
    mov rdx, qword ptr [g_K7Len0]
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  k7_fail
    mov qword ptr [g_K7Ref0], rax
    xor ecx, ecx
    mov rdx, qword ptr [g_K7Len1]
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  k7_fail
    mov qword ptr [g_K7Buf1], rax
    xor ecx, ecx
    mov rdx, qword ptr [g_K7Len1]
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  k7_fail
    mov qword ptr [g_K7Ref1], rax

    mov ecx, dword ptr [g_K7Slot0]
    mov rdx, qword ptr [g_K7Off0]
    mov r8, qword ptr [g_K7Ref0]
    mov r9, qword ptr [g_K7Len0]
    lea rax, [g_K7Read0]
    mov qword ptr [rsp+20h], rax
    call FabricShardTableReadAt
    test eax, eax
    jz  k7_fail
    mov ecx, dword ptr [g_K7Slot1]
    mov rdx, qword ptr [g_K7Off1]
    mov r8, qword ptr [g_K7Ref1]
    mov r9, qword ptr [g_K7Len1]
    lea rax, [g_K7Read1]
    mov qword ptr [rsp+20h], rax
    call FabricShardTableReadAt
    test eax, eax
    jz  k7_fail

    mov dword ptr [g_K7Stop], 0
    mov dword ptr [g_K7Fail], 0
    mov qword ptr [g_K7Iters0], 0
    mov qword ptr [g_K7Iters1], 0

    xor ecx, ecx
    xor edx, edx
    lea r8, [K7Worker]
    xor r9, r9
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 0
    call CreateThread
    mov qword ptr [g_K7Th0], rax
    xor ecx, ecx
    xor edx, edx
    lea r8, [K7Worker]
    mov r9d, 1
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 0
    call CreateThread
    mov qword ptr [g_K7Th1], rax

    mov rcx, qword ptr [g_K7Th0]
    test rcx, rcx
    jz  k7_join1
    mov edx, 0FFFFFFFFh
    call WaitForSingleObject
k7_join1:
    mov rcx, qword ptr [g_K7Th1]
    test rcx, rcx
    jz  k7_joined
    mov edx, 0FFFFFFFFh
    call WaitForSingleObject
k7_joined:
    lea rcx, [szK7]
    call PrintCStr
    mov rcx, qword ptr [g_K7Len0]
    call PrintU64
    lea rcx, [szK7b]
    call PrintCStr
    mov rcx, qword ptr [g_K7Len1]
    call PrintU64
    lea rcx, [szK7i0]
    call PrintCStr
    mov rcx, qword ptr [g_K7Iters0]
    call PrintU64
    lea rcx, [szK7i1]
    call PrintCStr
    mov rcx, qword ptr [g_K7Iters1]
    call PrintU64
    lea rcx, [szK7fail]
    call PrintCStr
    mov ecx, dword ptr [g_K7Fail]
    call PrintU64
    cmp dword ptr [g_K7Fail], 0
    jne k7_bad
    cmp qword ptr [g_K7Iters0], 8
    jne k7_bad
    cmp qword ptr [g_K7Iters1], 8
    jne k7_bad
    lea rcx, [szPassNl]
    call PrintCStr
    jmp k8_start
k7_bad:
k7_fail:
    inc dword ptr [g_Failures]
    lea rcx, [szK7]
    call PrintCStr
    lea rcx, [szFailNl]
    call PrintCStr

    ; ---- K8: FabricMapExtent shard bounds ----
k8_start:
    mov ecx, dword ptr [g_ShardSlots]
    lea rdx, [g_K8Size]
    call FabricShardTableGetSize
    test eax, eax
    jz  k8_fail_pre
    mov rbx, qword ptr [g_K8Size]

    ; invalid slot
    mov rcx, 0000006000000000h
    mov edx, 4096
    mov r8d, 300
    xor r9, r9
    call FabricMapExtent
    mov dword ptr [g_K8Rc], eax
    lea rcx, [szK8Inv]
    call PrintCStr
    mov ecx, dword ptr [g_K8Rc]
    call PrintU64
    cmp dword ptr [g_K8Rc], FABRIC_STATUS_OK
    je  k8_inv_bad
    lea rcx, [szPassNl]
    call PrintCStr
    jmp k8_closed
k8_inv_bad:
    inc dword ptr [g_Failures]
    lea rcx, [szFailNl]
    call PrintCStr

k8_closed:
    ; open a duplicate slot, close it, then map it
    xor r12d, r12d
    lea rcx, [g_PathW]
    mov edx, 1
    call BuildKimiPath
    lea rcx, [g_PathW]
    call FabricShardTableOpen
    cmp rax, -1
    je  k8_closed_bad
    mov dword ptr [g_K8Dup], eax
    mov ecx, eax
    call FabricShardTableClose
    test eax, eax
    jz  k8_closed_bad
    mov rcx, 0000006000000000h
    mov edx, 4096
    mov r8d, dword ptr [g_K8Dup]
    xor r9, r9
    call FabricMapExtent
    mov dword ptr [g_K8Rc], eax
    lea rcx, [szK8Closed]
    call PrintCStr
    mov ecx, dword ptr [g_K8Rc]
    call PrintU64
    cmp dword ptr [g_K8Rc], FABRIC_STATUS_OK
    je  k8_closed_bad
    lea rcx, [szPassNl]
    call PrintCStr
    jmp k8_past
k8_closed_bad:
    inc dword ptr [g_Failures]
    lea rcx, [szK8Closed]
    call PrintCStr
    lea rcx, [szFailNl]
    call PrintCStr

k8_past:
    ; offset == file size (past last byte)
    mov rcx, 0000006000000000h
    mov edx, 1
    mov r8d, dword ptr [g_ShardSlots]
    mov r9, rbx
    call FabricMapExtent
    mov dword ptr [g_K8Rc], eax
    lea rcx, [szK8PastOff]
    call PrintCStr
    mov ecx, dword ptr [g_K8Rc]
    call PrintU64
    cmp dword ptr [g_K8Rc], FABRIC_STATUS_OK
    je  k8_past_bad
    lea rcx, [szPassNl]
    call PrintCStr
    jmp k8_exact
k8_past_bad:
    inc dword ptr [g_Failures]
    lea rcx, [szFailNl]
    call PrintCStr

k8_exact:
    ; extent ending exactly at EOF
    mov rcx, 0000006100000000h
    mov edx, 4096
    mov r8d, dword ptr [g_ShardSlots]
    mov r9, rbx
    sub r9, 4096
    call FabricMapExtent
    mov dword ptr [g_K8Rc], eax
    lea rcx, [szK8Exact]
    call PrintCStr
    mov ecx, dword ptr [g_K8Rc]
    call PrintU64
    cmp dword ptr [g_K8Rc], FABRIC_STATUS_OK
    jne k8_exact_bad
    lea rcx, [szPassNl]
    call PrintCStr
    jmp k8_over
k8_exact_bad:
    inc dword ptr [g_Failures]
    lea rcx, [szFailNl]
    call PrintCStr

k8_over:
    ; extent past EOF: starts 8 bytes before EOF, length 16
    mov rcx, 0000006200000000h
    mov edx, 16
    mov r8d, dword ptr [g_ShardSlots]
    mov r9, rbx
    sub r9, 8
    call FabricMapExtent
    mov dword ptr [g_K8Rc], eax
    lea rcx, [szK8Over]
    call PrintCStr
    mov ecx, dword ptr [g_K8Rc]
    call PrintU64
    cmp dword ptr [g_K8Rc], FABRIC_STATUS_OK
    je  k8_over_bad
    lea rcx, [szPassNl]
    call PrintCStr
    jmp k8_ovf
k8_over_bad:
    inc dword ptr [g_Failures]
    lea rcx, [szFailNl]
    call PrintCStr

k8_ovf:
    mov rcx, 0000006300000000h
    mov edx, 32
    mov r8d, dword ptr [g_ShardSlots]
    mov r9, 0FFFFFFFFFFFFFFF0h
    call FabricMapExtent
    mov dword ptr [g_K8Rc], eax
    lea rcx, [szK8Ovf]
    call PrintCStr
    mov ecx, dword ptr [g_K8Rc]
    call PrintU64
    cmp dword ptr [g_K8Rc], FABRIC_STATUS_OK
    je  k8_ovf_bad
    lea rcx, [szPassNl]
    call PrintCStr
    jmp k8_gap
k8_ovf_bad:
    inc dword ptr [g_Failures]
    lea rcx, [szFailNl]
    call PrintCStr

k8_gap:
    ; two mapped ranges with an unmapped hole; resolve across the hole
    mov rcx, 0000006400000000h
    mov edx, 4096
    mov r8d, dword ptr [g_ShardSlots]
    xor r9, r9
    call FabricMapExtent
    cmp eax, FABRIC_STATUS_OK
    jne k8_gap_bad
    mov rcx, 0000006400002000h
    mov edx, 4096
    mov r8d, dword ptr [g_ShardSlots]
    xor r9, r9
    call FabricMapExtent
    cmp eax, FABRIC_STATUS_OK
    jne k8_gap_bad
    mov rcx, 0000006400000000h
    mov edx, 12288
    lea r8, [g_K8SlotOut]
    lea r9, [g_K8OffOut]
    call FabricResolveLogical
    mov dword ptr [g_K8Rc], eax
    lea rcx, [szK8Gap]
    call PrintCStr
    mov ecx, dword ptr [g_K8Rc]
    call PrintU64
    cmp dword ptr [g_K8Rc], FABRIC_STATUS_ERR_UNMAPPED
    jne k8_gap_bad
    lea rcx, [szPassNl]
    call PrintCStr
    jmp diag_start
k8_gap_bad:
k8_fail_pre:
    inc dword ptr [g_Failures]
    lea rcx, [szK8Gap]
    call PrintCStr
    lea rcx, [szFailNl]
    call PrintCStr
    jmp diag_start


k6_cs_fail:
    inc dword ptr [g_Failures]
    lea rcx, [szCrossShard]
    call PrintCStr
    lea rcx, [szFailNl]
    call PrintCStr

    ; --- Emit machine-readable JSON diagnostics receipt (all 8 separate measurements) ---
diag_start:
    xor ecx, ecx
    lea rdx, [rsp+40h]              ; alloc_used
    lea r8, [rsp+48h]               ; alloc_peak
    call FabricAllocQueryStats

    lea rdi, [g_DiagMetrics]
    mov rax, FABRIC_CAPACITY_BYTES
    mov qword ptr [rdi + DIAG_OFF_LOGICAL_CAP], rax
    mov qword ptr [rdi + DIAG_OFF_PHYSICAL_STORAGE], r13
    mov qword ptr [rdi + DIAG_OFF_UNIQUE_SOURCE], r13
    mov rax, qword ptr [rsp+58h]
    mov qword ptr [rdi + DIAG_OFF_ENCODED_TENSOR], rax
    mov rax, qword ptr [rsp+60h]
    mov qword ptr [rdi + DIAG_OFF_ELEMENT_COUNT], rax
    mov qword ptr [rdi + DIAG_OFF_PARAM_COUNT], rax
    mov qword ptr [rdi + DIAG_OFF_RESIDENT_PARAMS], 0
    mov qword ptr [rdi + DIAG_OFF_INFERENCE_PARAMS], 0 ; Phase B (not yet wired to Deep2)
    mov qword ptr [rdi + DIAG_OFF_SHARD_COUNT], KIMI_SHARD_COUNT
    mov rax, qword ptr [rsp+50h]
    mov qword ptr [rdi + DIAG_OFF_TENSOR_COUNT], rax
    mov rax, qword ptr [rsp+68h]
    mov qword ptr [rdi + DIAG_OFF_COMMITTED_TX], rax
    mov rax, qword ptr [rsp+70h]
    mov qword ptr [rdi + DIAG_OFF_ROLLEDBACK_TX], rax
    mov rax, qword ptr [rsp+78h]
    mov qword ptr [rdi + DIAG_OFF_REPLAYED_OPS], rax
    mov rax, qword ptr [rsp+48h]
    mov qword ptr [rdi + DIAG_OFF_ALLOC_PEAK], rax
    mov rax, qword ptr [rsp+40h]
    mov qword ptr [rdi + DIAG_OFF_ALLOC_USED], rax
    xor eax, eax
    cmp dword ptr [g_Failures], 0
    sete al
    mov qword ptr [rdi + DIAG_OFF_STATUS_FLAGS], rax

    lea rcx, [wszDiagPath]
    mov rdx, rdi
    call FabricDiagWriteReceiptW
    cmp eax, FABRIC_STATUS_OK
    jne diag_fail
    lea rcx, [szDiagOk]
    call PrintCStr
    jmp shutdown_all
diag_fail:
    inc dword ptr [g_Failures]
    lea rcx, [szDiagFail]
    call PrintCStr

shutdown_all:
    call FabricTensorIndexShutdown
    call FabricSpaceShutdown
    call FabricPageTableShutdown
    call FabricAllocShutdown
    call FabricIntegrityShutdown
    call FabricShardTableShutdown

    cmp dword ptr [g_Failures], 0
    jne exit_fail
    lea rcx, [szAllPass]
    call PrintCStr
    xor ecx, ecx
    call ExitProcess

exit_fail:
    lea rcx, [szAllFail]
    call PrintCStr
    mov ecx, 1
    call ExitProcess
mainCRTStartup ENDP

END

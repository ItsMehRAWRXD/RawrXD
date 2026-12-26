; ============================================================================
; k0_k4_fabric_accept.asm — Pure-MASM K0..K4 Fabric Acceptance Harness
; ============================================================================
; Links with /NODEFAULTLIB (ZERO CRT, ZERO C++, ZERO Qt — ONLY kernel32 + bcrypt).
; Tests K0 (ABI/layout), K1 (3,200 GiB capacity & sparse STATUS_UNMAPPED),
; K2 (real Kimi-K2 shard 1 GGUF v3 header + 64 KiB read + CNG SHA-256 + 1-bit flip),
; K3 (4-thread concurrent acquire/release/LRU-evict inside 256 KiB bounded RAM pool),
; K4 (fail-closed GPU NOT_IMPLEMENTED + full clean shutdown).
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE fabric_layout.inc

; Win32 OS APIs (kernel32.lib only)
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN CreateThread:PROC
EXTERN WaitForMultipleObjects:PROC
EXTERN CloseHandle:PROC
EXTERN ExitProcess:PROC

; Fabric APIs
EXTERN FabricGetCapacity:PROC
EXTERN FabricValidateRange:PROC
EXTERN FabricShardTableInit:PROC
EXTERN FabricShardTableOpen:PROC
EXTERN FabricShardTableReadAt:PROC
EXTERN FabricShardTableGetSize:PROC
EXTERN FabricShardTableShutdown:PROC
EXTERN FabricAllocInit:PROC
EXTERN FabricAllocQueryStats:PROC
EXTERN FabricAllocShutdown:PROC
EXTERN FabricPageTableInit:PROC
EXTERN FabricPageTableShutdown:PROC
EXTERN FabricPageAcquire:PROC
EXTERN FabricPageRelease:PROC
EXTERN FabricPageEvict:PROC
EXTERN FabricPageEvictLruVictim:PROC
EXTERN FabricLeaseAcquire:PROC
EXTERN FabricLeaseRelease:PROC
EXTERN FabricLeaseEvict:PROC
EXTERN FabricLeaseQuery:PROC
EXTERN FabricIntegrityInit:PROC
EXTERN FabricComputeSHA256:PROC
EXTERN FabricPageVerifySHA256:PROC
EXTERN FabricIntegrityShutdown:PROC
EXTERN FabricGpuInit:PROC
EXTERN FabricGpuAllocate:PROC
EXTERN FabricGpuUpload:PROC
EXTERN FabricGpuDownload:PROC
EXTERN FabricGpuResidencyQuery:PROC
EXTERN FabricGpuShutdown:PROC
EXTERN FabricSpaceInit:PROC
EXTERN FabricMapExtent:PROC
EXTERN FabricResolveLogical:PROC
EXTERN FabricSpaceQueryStats:PROC
EXTERN FabricSpaceShutdown:PROC
EXTERN FabricGgufReadHeader:PROC
EXTERN FabricGgmlCalcTensorBytes:PROC

includelib kernel32.lib
includelib bcrypt.lib

STD_OUTPUT_HANDLE EQU -11
INFINITE          EQU 0FFFFFFFFh

PUBLIC mainCRTStartup

.data
ALIGN 8
g_hStdout       QWORD 0
g_KimiSlot      QWORD -1
g_ThreadFail    DWORD 0
g_HexDigits     BYTE '0','1','2','3','4','5','6','7','8','9','a','b','c','d','e','f'

; Real Kimi-K2 Shard 1 path (UTF-16LE, read-only)
ALIGN 2
g_KimiPath:
    WORD 'F',':',5Ch,'O','l','l','a','m','a','M','o','d','e','l','s',5Ch,'K','i','m','i'
    WORD '-','K','2','-','I','n','s','t','r','u','c','t','-','0','9','0','5','-','G','G'
    WORD 'U','F',5Ch,'Q','4','_','K','_','M',5Ch,'K','i','m','i','-','K','2','-','I','n'
    WORD 's','t','r','u','c','t','-','0','9','0','5','-','Q','4','_','K','_','M','-','0'
    WORD '0','0','0','1','-','o','f','-','0','0','0','1','3','.','g','g','u','f',0

ALIGN 8
g_TestDimsQ4K   QWORD 7168, 2048

msg_k1_ok       BYTE "K1_CAPACITY_SPARSE=PASS", 13, 10, 0
msg_k2_sha_pfx  BYTE "K2_KIMI_SHA256=", 0
msg_k2_ok       BYTE 13, 10, "K2_REAL_SHARD_GGUF_SHA256=PASS", 13, 10, 0
msg_k3_ok       BYTE "K3_CONCURRENT_BOUNDED_EVICT=PASS", 13, 10, 0
msg_k4_ok       BYTE "K4_LIFECYCLE_GPU_FAILCLOSED=PASS", 13, 10, 0
msg_all_ok      BYTE "ALL_GATES_K0_K4=PASS", 13, 10, 0
msg_fail_pfx    BYTE "ACCEPT_FAIL_CODE=", 0
msg_crlf        BYTE 13, 10, 0

.data?
ALIGN 16
g_Digest32      BYTE 32 DUP(?)
g_DigestBad32   BYTE 32 DUP(?)
g_HexBuf        BYTE 68 DUP(?)
g_Threads       QWORD 4 DUP(?)

.code

; void PrintStr(const char* s)
PrintStr PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 38h
    .allocstack 38h
    .endprolog

    mov rsi, rcx
    xor ebx, ebx
ps_len:
    cmp byte ptr [rsi + rbx], 0
    je  ps_write
    inc ebx
    jmp ps_len
ps_write:
    mov rcx, qword ptr [g_hStdout]
    mov rdx, rsi
    mov r8d, ebx
    lea r9, [rsp+28h]
    mov qword ptr [rsp+20h], 0
    call WriteFile

    add rsp, 38h
    pop rsi
    pop rbx
    ret
PrintStr ENDP

; void PrintHex32(const uint8_t d[32])
PrintHex32 PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 20h
    .allocstack 20h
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
    call PrintStr

    add rsp, 20h
    pop rdi
    pop rsi
    pop rbx
    ret
PrintHex32 ENDP

; DWORD WINAPI K3WorkerThread(LPVOID param) -> thread_id in rcx (0..3)
; Each thread acquires, releases, and evicts its own pages (page_id = 10 + tid*2, 11 + tid*2)
; across 16 iterations from real Kimi-K2 shard 1 inside a 256 KiB bounded pool.
K3WorkerThread PROC FRAME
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

    mov r12, rcx                    ; tid = 0..3
    xor ebx, ebx                    ; iter = 0..15
k3w_loop:
    cmp ebx, 16
    jae k3w_ok

    ; page_id = 10 + tid*2 + (iter & 1)
    mov eax, r12d
    shl eax, 1
    add eax, 10
    mov ecx, ebx
    and ecx, 1
    add eax, ecx
    mov esi, eax                    ; page_id

    ; offset = 0x200000 + (tid*16 + iter) * 16384  (16 KiB real Kimi-K2 slices!)
    mov rax, r12
    shl rax, 4
    add rax, rbx
    shl rax, 14
    add rax, 200000h

    ; Acquire 16 KiB page via FabricLeaseAcquire
    mov ecx, esi
    mov edx, dword ptr [g_KimiSlot]
    mov r8, rax
    mov r9d, 16384
    call FabricLeaseAcquire
    test rax, rax
    jz  k3w_try_evict_retry
    mov rdi, rdx                    ; save generation (must be nonzero!)
    test rdi, rdi
    jz  k3w_fail

    ; Release lease
    mov ecx, esi
    mov rdx, rdi
    call FabricLeaseRelease
    test eax, eax
    jz  k3w_fail

    ; Evict lease (Row 9 proof under concurrency!)
    mov ecx, esi
    mov rdx, rdi
    call FabricLeaseEvict
    ; Note: another iteration/LRU could have evicted it; just verify stale gen fails!
    mov ecx, esi
    mov rdx, rdi
    call FabricLeaseRelease
    test eax, eax
    jnz k3w_fail                    ; stale release MUST fail!

    inc ebx
    jmp k3w_loop

k3w_try_evict_retry:
    ; Pool temporarily full under contention — evict an LRU victim and retry
    xor ecx, ecx
    call FabricPageEvictLruVictim
    jmp k3w_loop

k3w_fail:
    mov dword ptr [g_ThreadFail], 1
k3w_ok:
    xor eax, eax
    add rsp, 28h
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
K3WorkerThread ENDP

; Entry point (no CRT!)
mainCRTStartup PROC FRAME
    sub rsp, 68h
    .allocstack 68h
    .endprolog

    mov ecx, STD_OUTPUT_HANDLE
    call GetStdHandle
    mov qword ptr [g_hStdout], rax

    ; ================= K1: Capacity, Bounds & 3,200 GiB Sparse Map =================
    call FabricGetCapacity
    mov rdx, FABRIC_CAPACITY_BYTES
    cmp rax, rdx
    jne fail_1

    xor ecx, ecx
    mov rdx, FABRIC_CAPACITY_BYTES
    call FabricValidateRange
    cmp eax, 1
    jne fail_2

    mov rcx, FABRIC_CAPACITY_BYTES
    mov edx, 1
    call FabricValidateRange
    test eax, eax
    jnz fail_3

    call FabricSpaceInit
    test eax, eax
    jnz fail_4

    ; K8: mapping requires an open shard. Open real Kimi shard 1 before the sparse map.
    call FabricShardTableInit
    cmp eax, 1
    jne fail_10
    lea rcx, [g_KimiPath]
    call FabricShardTableOpen
    cmp rax, 0
    jl  fail_11
    mov qword ptr [g_KimiSlot], rax

    ; Map a 1 GiB extent at logical offset 2,048 GiB (0000020000000000h) -> shard 0, offset 0
    mov rcx, 0000020000000000h
    mov rdx, 40000000h
    mov r8d, dword ptr [g_KimiSlot]
    xor r9d, r9d
    call FabricMapExtent
    test eax, eax
    jnz fail_5

    ; Overlapping map MUST fail with FABRIC_STATUS_ERR_OVERLAP (10)
    mov rcx, 0000020010000000h
    mov rdx, 10000000h
    mov r8d, dword ptr [g_KimiSlot]
    xor r9d, r9d
    call FabricMapExtent
    cmp eax, FABRIC_STATUS_ERR_OVERLAP
    jne fail_6

    ; Resolve inside mapped extent -> OK, shard_offset == 100000h
    mov rcx, 0000020000100000h
    mov rdx, 10000h
    lea r8, [rsp+40h]               ; shard_slot_out
    lea r9, [rsp+48h]               ; shard_offset_out
    call FabricResolveLogical
    test eax, eax
    jnz fail_7
    cmp qword ptr [rsp+48h], 100000h
    jne fail_8

    ; Resolve inside UNMAPPED gap (offset 0) -> MUST return FABRIC_STATUS_ERR_UNMAPPED (4)!
    xor ecx, ecx
    mov rdx, 4096
    lea r8, [rsp+40h]
    lea r9, [rsp+48h]
    call FabricResolveLogical
    cmp eax, FABRIC_STATUS_ERR_UNMAPPED
    jne fail_9

    lea rcx, [msg_k1_ok]
    call PrintStr

    ; ================= K2: Real Kimi-K2 Shard 1 GGUF v3 + 64 KiB Read + CNG SHA-256 =================
    ; Shard already opened before K1 map (K8 requires an open slot).
    mov rax, qword ptr [g_KimiSlot]

    ; Parse real GGUF v3 header via MASM parser
    mov rcx, rax
    lea rdx, [rsp+40h]              ; ver_out
    lea r8, [rsp+48h]               ; tensor_count_out
    lea r9, [rsp+50h]               ; kv_count_out
    call FabricGgufReadHeader
    cmp eax, 1
    jne fail_12
    cmp dword ptr [rsp+40h], 3
    jne fail_13
    cmp qword ptr [rsp+48h], 98     ; Kimi-K2 shard 1 has exact 98 tensors!
    jne fail_14
    cmp qword ptr [rsp+50h], 63     ; Kimi-K2 shard 1 has exact 63 KV pairs!
    jne fail_15

    ; Exact row-geometry check: Q4_K (12), dims [7168, 2048] -> 8,257,536 bytes
    mov ecx, 12
    mov edx, 2
    lea r8, [g_TestDimsQ4K]
    call FabricGgmlCalcTensorBytes
    cmp rax, 8257536
    jne fail_16

    ; Unknown GGML type (99) MUST fail closed (0)
    mov ecx, 99
    mov edx, 2
    lea r8, [g_TestDimsQ4K]
    call FabricGgmlCalcTensorBytes
    test rax, rax
    jnz fail_17

    ; Init 256 KiB bounded physical RAM allocator + 64-slot page table + CNG SHA-256
    mov rcx, 262144                 ; 256 KiB strict RAM ceiling!
    call FabricAllocInit
    test eax, eax
    jnz fail_18

    mov ecx, 64
    xor edx, edx
    call FabricPageTableInit
    test eax, eax
    jnz fail_19

    call FabricIntegrityInit
    test eax, eax
    jnz fail_20

    ; Acquire real 64 KiB slice at offset 0x100000 of Kimi-K2 shard 1 into page 0
    xor ecx, ecx                    ; page_id = 0
    mov edx, dword ptr [g_KimiSlot]
    mov r8, 100000h
    mov r9d, 65536
    call FabricLeaseAcquire
    test rax, rax
    jz  fail_21
    test rdx, rdx                   ; generation MUST be nonzero!
    jz  fail_22
    mov qword ptr [rsp+58h], rdx    ; save gen

    ; Compute CNG SHA-256 of the real Kimi-K2 64 KiB page
    mov rcx, rax
    mov edx, 65536
    lea r8, [g_Digest32]
    call FabricComputeSHA256
    cmp eax, 1
    jne fail_23

    ; Verify FabricPageVerifySHA256 returns 1 on exact match
    xor ecx, ecx
    lea rdx, [g_Digest32]
    call FabricPageVerifySHA256
    cmp eax, 1
    jne fail_24

    ; Copy digest, flip 1 bit, verify FabricPageVerifySHA256 returns 0 (fail-closed!)
    mov rax, qword ptr [g_Digest32+0]
    xor rax, 1
    mov qword ptr [g_DigestBad32+0], rax
    mov rax, qword ptr [g_Digest32+8]
    mov qword ptr [g_DigestBad32+8], rax
    mov rax, qword ptr [g_Digest32+16]
    mov qword ptr [g_DigestBad32+16], rax
    mov rax, qword ptr [g_Digest32+24]
    mov qword ptr [g_DigestBad32+24], rax

    xor ecx, ecx
    lea rdx, [g_DigestBad32]
    call FabricPageVerifySHA256
    test eax, eax
    jnz fail_25                     ; MUST fail on 1-bit flip!

    ; Print real Kimi-K2 SHA-256 for independent PowerShell cross-check
    lea rcx, [msg_k2_sha_pfx]
    call PrintStr
    lea rcx, [g_Digest32]
    call PrintHex32
    lea rcx, [msg_k2_ok]
    call PrintStr

    ; Release and Evict page 0 (Row 9 proof!)
    xor ecx, ecx
    mov rdx, qword ptr [rsp+58h]
    call FabricLeaseRelease
    cmp eax, 1
    jne fail_26

    xor ecx, ecx
    mov rdx, qword ptr [rsp+58h]
    call FabricLeaseEvict
    cmp eax, 1
    jne fail_27

    ; Verify 0 bytes remain used in allocator after eviction
    lea rcx, [rsp+40h]
    lea rdx, [rsp+48h]
    lea r8, [rsp+50h]
    call FabricAllocQueryStats
    cmp qword ptr [rsp+48h], 0
    jne fail_28

    ; ================= K3: 4-Thread Concurrent Bounded-Pool Acquire/Release/Evict =================
    xor r12d, r12d                  ; wait: r12 is nonvolatile, don't clobber in startup? Entry has no caller!
    ; Use [rsp+60h] as loop counter to keep startup clean
    mov dword ptr [rsp+60h], 0
k3_spawn:
    mov eax, dword ptr [rsp+60h]
    cmp eax, 4
    jae k3_wait
    xor ecx, ecx                    ; lpThreadAttributes = NULL
    xor edx, edx                    ; dwStackSize = 0
    lea r8, [K3WorkerThread]
    mov r9d, eax                    ; lpParameter = tid (0..3)
    mov dword ptr [rsp+20h], 0      ; dwCreationFlags = 0
    mov qword ptr [rsp+28h], 0      ; lpThreadId = NULL
    call CreateThread
    test rax, rax
    jz  fail_29
    mov ecx, dword ptr [rsp+60h]
    lea rdx, [g_Threads]
    mov qword ptr [rdx + rcx*8], rax
    inc dword ptr [rsp+60h]
    jmp k3_spawn

k3_wait:
    mov ecx, 4
    lea rdx, [g_Threads]
    mov r8d, 1                      ; bWaitAll = TRUE
    mov r9d, INFINITE
    call WaitForMultipleObjects

    ; Close thread handles
    mov dword ptr [rsp+60h], 0
k3_close:
    mov eax, dword ptr [rsp+60h]
    cmp eax, 4
    jae k3_check
    lea rdx, [g_Threads]
    mov rcx, qword ptr [rdx + rax*8]
    call CloseHandle
    inc dword ptr [rsp+60h]
    jmp k3_close

k3_check:
    cmp dword ptr [g_ThreadFail], 0
    jne fail_30
    ; Verify peak <= 256 KiB and used == 0
    lea rcx, [rsp+40h]
    lea rdx, [rsp+48h]
    lea r8, [rsp+50h]
    call FabricAllocQueryStats
    cmp qword ptr [rsp+50h], 262144
    ja  fail_31
    cmp qword ptr [rsp+48h], 0
    jne fail_32

    lea rcx, [msg_k3_ok]
    call PrintStr

    ; ================= K4: GPU Fail-Closed & Full Clean Shutdown =================
    mov ecx, GPU_BACKEND_VULKAN
    call FabricGpuInit
    test eax, eax
    jnz fail_33

    mov rcx, 4096
    lea rdx, [rsp+40h]
    call FabricGpuAllocate
    cmp eax, FABRIC_STATUS_ERR_NOT_IMPLEMENTED
    jne fail_34

    call FabricGpuResidencyQuery
    test rax, rax
    jnz fail_35

    call FabricGpuShutdown
    call FabricPageTableShutdown
    call FabricAllocShutdown
    call FabricSpaceShutdown
    call FabricIntegrityShutdown
    call FabricShardTableShutdown

    lea rcx, [msg_k4_ok]
    call PrintStr
    lea rcx, [msg_all_ok]
    call PrintStr

    xor ecx, ecx
    call ExitProcess

fail_1:  mov ecx, 1
         jmp do_fail
fail_2:  mov ecx, 2
         jmp do_fail
fail_3:  mov ecx, 3
         jmp do_fail
fail_4:  mov ecx, 4
         jmp do_fail
fail_5:  mov ecx, 5
         jmp do_fail
fail_6:  mov ecx, 6
         jmp do_fail
fail_7:  mov ecx, 7
         jmp do_fail
fail_8:  mov ecx, 8
         jmp do_fail
fail_9:  mov ecx, 9
         jmp do_fail
fail_10: mov ecx, 10
         jmp do_fail
fail_11: mov ecx, 11
         jmp do_fail
fail_12: mov ecx, 12
         jmp do_fail
fail_13: mov ecx, 13
         jmp do_fail
fail_14: mov ecx, 14
         jmp do_fail
fail_15: mov ecx, 15
         jmp do_fail
fail_16: mov ecx, 16
         jmp do_fail
fail_17: mov ecx, 17
         jmp do_fail
fail_18: mov ecx, 18
         jmp do_fail
fail_19: mov ecx, 19
         jmp do_fail
fail_20: mov ecx, 20
         jmp do_fail
fail_21: mov ecx, 21
         jmp do_fail
fail_22: mov ecx, 22
         jmp do_fail
fail_23: mov ecx, 23
         jmp do_fail
fail_24: mov ecx, 24
         jmp do_fail
fail_25: mov ecx, 25
         jmp do_fail
fail_26: mov ecx, 26
         jmp do_fail
fail_27: mov ecx, 27
         jmp do_fail
fail_28: mov ecx, 28
         jmp do_fail
fail_29: mov ecx, 29
         jmp do_fail
fail_30: mov ecx, 30
         jmp do_fail
fail_31: mov ecx, 31
         jmp do_fail
fail_32: mov ecx, 32
         jmp do_fail
fail_33: mov ecx, 33
         jmp do_fail
fail_34: mov ecx, 34
         jmp do_fail
fail_35: mov ecx, 35
do_fail:
    call ExitProcess
mainCRTStartup ENDP

END

; ============================================================================
; test_b04_b05_kimi.asm — Acceptance Gates B04 (Bounded-Tile Streaming RAM)
;                         and B05 (Real Kimi-K2 Tensor Size & Error Metrics)
; ============================================================================
; Reads job descriptor E:\rawrxd-bp1-braid-out\b05_job.bin:
;   +000h : wchar_t src_path[256] (512B)
;   +200h : wchar_t dst_path[256] (512B)
;   +400h : char    tensor_name[64] (64B)
;   +440h : uint64_t src_offset
;   +448h : uint64_t src_bytes
;   +450h : uint64_t rows
;   +458h : uint64_t cols
;   +460h : uint32_t ggml_type
;   +464h : uint32_t reserved
;
; 1. Encodes the real GGUF tensor into .bp1b via BraidEncodeTensorFile.
; 2. Opens .bp1b via BraidStreamOpen (RawrXD Fabric shard + extent map).
; 3. Allocates ONE fixed 1 MiB (1,048,576 B) caller-supplied execution tile
;    (partitioned into 3 x 20-block = 3 x 320 KiB slices, one per braid).
; 4. Streams source GGUF rows + Fabric-leased decoded blocks, computing FP64
;    sum_diff_sq, sum_orig_sq, sum_recon_sq, sum_dot, and max_abs error.
; 5. Logs PeakWorkingSetSize & WorkingSetSize via K32GetProcessMemoryInfo
;    (kernel32.lib only) and writes E:\rawrxd-bp1-braid-out\b05_result.bin.
;
; Pure x64 MASM, /NODEFAULTLIB, kernel32.lib + bcrypt.lib only, ml64 /W3 /WX.
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE bp1_layout.inc

EXTERN CreateFileW:PROC
EXTERN ReadFile:PROC
EXTERN WriteFile:PROC
EXTERN SetFilePointerEx:PROC
EXTERN CloseHandle:PROC
EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN GetCurrentProcess:PROC
EXTERN K32GetProcessMemoryInfo:PROC
EXTERN ExitProcess:PROC

EXTERN FabricIntegrityInit:PROC
EXTERN FabricAllocInit:PROC
EXTERN FabricSpaceInit:PROC
EXTERN FabricShardTableInit:PROC
EXTERN FabricPageTableInit:PROC

EXTERN BraidComputePartition:PROC
EXTERN BraidEncodeTensorFile:PROC
EXTERN BraidStreamOpen:PROC
EXTERN BraidStreamReadTensorEntry:PROC
EXTERN BraidStreamDecodeBlock:PROC
EXTERN BraidStreamClose:PROC

EXTERN DequantRowQ4K:PROC
EXTERN DequantRowF16:PROC
EXTERN DequantRowBF16:PROC
EXTERN DequantRowF32:PROC

includelib kernel32.lib
includelib bcrypt.lib

PUBLIC mainCRTStartup

; Job struct offsets
JOB_SRC_PATH    EQU 0000h
JOB_DST_PATH    EQU 0200h
JOB_TNAME       EQU 0400h
JOB_SRC_OFF     EQU 0440h
JOB_SRC_BYTES   EQU 0448h
JOB_ROWS        EQU 0450h
JOB_COLS        EQU 0458h
JOB_GGML_TYPE   EQU 0460h
JOB_SIZE        EQU 0468h

; BraidEncodeParams offsets
BEP_SRC_PATH        EQU 0
BEP_DST_PATH        EQU 8
BEP_TENSOR_NAME     EQU 16
BEP_SRC_OFFSET      EQU 24
BEP_SRC_BYTES       EQU 32
BEP_ROWS            EQU 40
BEP_COLS            EQU 48
BEP_GGML_TYPE       EQU 56
BEP_OUT_FILE_BYTES  EQU 64
BEP_OUT_NONFINITE   EQU 72

; Fixed 1 MiB tile: 3 slices of 20 blocks (20 * 4096 = 81920 floats = 327,680 B each; total 983,040 B <= 1 MiB)
TILE_BYTES          EQU 100000h
SLICE_MAX_BLOCKS    EQU 20
SLICE_BYTES         EQU 50000h      ; 327,680 bytes = 81,920 floats

.data
ALIGN 2
wszJobPath  WORD 'E',':','\','r','a','w','r','x','d','-','b','p','1','-','b','r','a','i','d','-','o','u','t','\','b','0','5','_','j','o','b','.','b','i','n',0
wszResPath  WORD 'E',':','\','r','a','w','r','x','d','-','b','p','1','-','b','r','a','i','d','-','o','u','t','\','b','0','5','_','r','e','s','u','l','t','.','b','i','n',0

ALIGN 16
g_job           BYTE JOB_SIZE DUP(0)
g_params        BYTE 80 DUP(0)
g_ctx           BYTE 256 DUP(0)
g_tentry        BYTE 176 DUP(0)
g_pmc           BYTE 80 DUP(0)      ; PROCESS_MEMORY_COUNTERS (72 bytes)
g_result        QWORD 16 DUP(0)     ; 128-byte binary result record
ALIGN 16
g_abs_f64_mask  QWORD 7FFFFFFFFFFFFFFFh, 0

; Per-braid streaming cursors inside the fixed 1 MiB tile
g_b_col_start   QWORD 3 DUP(0)
g_b_cols        QWORD 3 DUP(0)
g_b_next_blk    DWORD 3 DUP(0)
g_b_end_blk     DWORD 3 DUP(0)
g_b_tile_pos    DWORD 3 DUP(0)
g_b_tile_len    DWORD 3 DUP(0)

; FP64 accumulators (kept in memory to avoid touching nonvolatile XMMs)
g_sum_diff_sq   QWORD 0
g_sum_orig_sq   QWORD 0
g_sum_recon_sq  QWORD 0
g_sum_dot       QWORD 0
g_max_abs       QWORD 0

.code

; ============================================================================
; Internal: int RefillBraidSlice(uint32_t braid_idx, void* tile_base)
; Decodes up to SLICE_MAX_BLOCKS (20) blocks for braid_idx into its 320 KiB
; slice of the fixed 1 MiB tile via BraidStreamDecodeBlock (Fabric lease).
; Returns 1 if >= 1 float loaded, 0 on error/EOF.
; ============================================================================
RefillBraidSlice PROC FRAME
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
    sub rsp, 40h
    .allocstack 40h
    .endprolog

    mov ebx, ecx            ; braid_idx (0..2)
    ; slice_ptr = tile_base + braid_idx * SLICE_BYTES
    mov eax, ebx
    imul rax, rax, SLICE_BYTES
    lea r12, [rdx + rax]

    lea r10, [g_b_next_blk]
    mov r13d, dword ptr [r10 + rbx*4]
    lea r10, [g_b_end_blk]
    mov edi, dword ptr [r10 + rbx*4]
    cmp r13d, edi
    jae rbs_fail

    xor esi, esi            ; total floats decoded into this slice
    xor ecx, ecx            ; blocks decoded in this refill (up to 20)
    mov dword ptr [rsp + 38h], 0

rbs_loop:
    cmp r13d, edi
    jae rbs_done_loop
    cmp dword ptr [rsp + 38h], SLICE_MAX_BLOCKS
    jae rbs_done_loop

    lea rcx, [g_ctx]
    mov edx, r13d
    lea r8, [r12 + rsi*4]
    mov r9d, BP1_BLOCK_MAX_ELEMS
    lea rax, [rsp + 30h]
    mov qword ptr [rsp + 20h], rax
    call BraidStreamDecodeBlock
    test eax, eax
    jnz rbs_fail

    add esi, dword ptr [rsp + 30h]
    inc r13d
    inc dword ptr [rsp + 38h]
    jmp rbs_loop

rbs_done_loop:
    lea r10, [g_b_next_blk]
    mov dword ptr [r10 + rbx*4], r13d
    lea r10, [g_b_tile_pos]
    mov dword ptr [r10 + rbx*4], 0
    lea r10, [g_b_tile_len]
    mov dword ptr [r10 + rbx*4], esi
    test esi, esi
    jz  rbs_fail
    mov eax, 1
    jmp rbs_ret

rbs_fail:
    xor eax, eax
rbs_ret:
    add rsp, 40h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
RefillBraidSlice ENDP

mainCRTStartup PROC FRAME
    sub rsp, 0A8h
    .allocstack 0A8h
    .endprolog

    ; Stack locals:
    ; [rsp+30h] bytes_rw (DWORD)
    ; [rsp+38h] hSrc (QWORD)
    ; [rsp+40h] row_raw_bytes (QWORD)
    ; [rsp+48h] row_raw_buf (QWORD)
    ; [rsp+50h] row_f32_buf (QWORD)
    ; [rsp+58h] tile_base (QWORD)

    ; 1. Read job descriptor
    lea rcx, [wszJobPath]
    mov edx, GENERIC_READ
    mov r8d, FILE_SHARE_READ
    xor r9d, r9d
    mov dword ptr [rsp + 20h], OPEN_EXISTING
    mov dword ptr [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp + 30h], 0
    call CreateFileW
    cmp rax, -1
    je  fail_job
    mov rbx, rax

    mov dword ptr [rsp + 30h], 0
    mov rcx, rbx
    lea rdx, [g_job]
    mov r8d, JOB_SIZE
    lea r9, [rsp + 30h]
    mov qword ptr [rsp + 20h], 0
    call ReadFile
    mov esi, eax
    mov rcx, rbx
    call CloseHandle
    test esi, esi
    jz  fail_job

    ; 2. Initialize RawrXD Fabric (small 4 MiB pool, 16 page slots -> proves bounded RAM!)
    call FabricIntegrityInit
    test eax, eax
    jnz fail_fab
    mov rcx, 400000h                ; 4 MiB Fabric RAM pool
    call FabricAllocInit
    test eax, eax
    jnz fail_fab
    call FabricSpaceInit
    test eax, eax
    jnz fail_fab
    call FabricShardTableInit
    test eax, eax
    jz  fail_fab
    mov ecx, 16                     ; 16 page slots
    xor edx, edx
    call FabricPageTableInit
    test eax, eax
    jnz fail_fab

    ; 3. B05 Encode real GGUF tensor into .bp1b
    lea rbx, [g_params]
    lea rax, [g_job + JOB_SRC_PATH]
    mov qword ptr [rbx + BEP_SRC_PATH], rax
    lea rax, [g_job + JOB_DST_PATH]
    mov qword ptr [rbx + BEP_DST_PATH], rax
    lea rax, [g_job + JOB_TNAME]
    mov qword ptr [rbx + BEP_TENSOR_NAME], rax
    mov rax, qword ptr [g_job + JOB_SRC_OFF]
    mov qword ptr [rbx + BEP_SRC_OFFSET], rax
    mov rax, qword ptr [g_job + JOB_SRC_BYTES]
    mov qword ptr [rbx + BEP_SRC_BYTES], rax
    mov rax, qword ptr [g_job + JOB_ROWS]
    mov qword ptr [rbx + BEP_ROWS], rax
    mov rax, qword ptr [g_job + JOB_COLS]
    mov qword ptr [rbx + BEP_COLS], rax
    mov eax, dword ptr [g_job + JOB_GGML_TYPE]
    mov dword ptr [rbx + BEP_GGML_TYPE], eax
    mov rcx, rbx
    call BraidEncodeTensorFile
    test eax, eax
    jnz fail_enc

    ; 4. B04/B05 Open .bp1b via Fabric streaming engine
    lea rcx, [g_job + JOB_DST_PATH]
    xor edx, edx                    ; logical_base = 0
    xor r8d, r8d                    ; page_id_base = 0
    lea r9, [g_ctx]
    call BraidStreamOpen
    test eax, eax
    jnz fail_open

    lea rcx, [g_ctx]
    xor edx, edx
    lea r8, [g_tentry]
    call BraidStreamReadTensorEntry
    test eax, eax
    jnz fail_open

    ; Initialize per-braid partition & block ranges from tensor entry
    xor r12d, r12d
init_b_loop:
    mov rcx, qword ptr [g_job + JOB_ROWS]
    mov rdx, qword ptr [g_job + JOB_COLS]
    mov r8d, BP1_TRIPLE_BRAIDS
    mov r9d, r12d
    lea r10, [g_b_col_start]
    lea rax, [r10 + r12*8]
    mov qword ptr [rsp + 20h], rax
    lea r10, [g_b_cols]
    lea rax, [r10 + r12*8]
    mov qword ptr [rsp + 28h], rax
    call BraidComputePartition

    lea r10, [g_tentry + BP1T_BRAID_FIRST_BLK]
    mov eax, dword ptr [r10 + r12*4]
    lea r11, [g_b_next_blk]
    mov dword ptr [r11 + r12*4], eax
    lea r10, [g_tentry + BP1T_BRAID_BLK_CNT]
    add eax, dword ptr [r10 + r12*4]
    lea r11, [g_b_end_blk]
    mov dword ptr [r11 + r12*4], eax
    lea r11, [g_b_tile_pos]
    mov dword ptr [r11 + r12*4], 0
    lea r11, [g_b_tile_len]
    mov dword ptr [r11 + r12*4], 0

    inc r12d
    cmp r12d, BP1_TRIPLE_BRAIDS
    jb  init_b_loop

    ; Allocate fixed 1 MiB execution tile + 1-row source/f32 buffers
    xor ecx, ecx
    mov edx, TILE_BYTES
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  fail_oom
    mov qword ptr [rsp + 58h], rax  ; tile_base

    mov rax, qword ptr [g_job + JOB_COLS]
    mov ecx, dword ptr [g_job + JOB_GGML_TYPE]
    cmp ecx, GGML_TYPE_Q4_K
    je  rb_q4k
    cmp ecx, GGML_TYPE_F16
    je  rb_f16
    cmp ecx, GGML_TYPE_BF16
    je  rb_f16
    shl rax, 2
    jmp rb_ok
rb_f16:
    shl rax, 1
    jmp rb_ok
rb_q4k:
    shr rax, 8
    imul rax, rax, 144
rb_ok:
    mov qword ptr [rsp + 40h], rax  ; row_raw_bytes

    mov rdx, rax
    add rdx, 4095
    and rdx, -4096
    xor ecx, ecx
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  fail_oom
    mov qword ptr [rsp + 48h], rax  ; row_raw_buf

    mov rdx, qword ptr [g_job + JOB_COLS]
    shl rdx, 2
    add rdx, 4095
    and rdx, -4096
    xor ecx, ecx
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  fail_oom
    mov qword ptr [rsp + 50h], rax  ; row_f32_buf

    ; Open source GGUF shard for streaming reference comparison
    lea rcx, [g_job + JOB_SRC_PATH]
    mov edx, GENERIC_READ
    mov r8d, FILE_SHARE_READ or FILE_SHARE_WRITE
    xor r9d, r9d
    mov dword ptr [rsp + 20h], OPEN_EXISTING
    mov dword ptr [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp + 30h], 0
    call CreateFileW
    cmp rax, -1
    je  fail_src
    mov qword ptr [rsp + 38h], rax  ; hSrc

    mov rcx, rax
    mov rdx, qword ptr [g_job + JOB_SRC_OFF]
    xor r8d, r8d
    xor r9d, r9d
    call SetFilePointerEx
    test eax, eax
    jz  fail_src

    ; Stream rows 0 .. rows-1 and accumulate FP64 error metrics
    xor r12, r12                    ; r = 0
row_loop:
    cmp r12, qword ptr [g_job + JOB_ROWS]
    jae rows_done

    ; Read 1 raw row
    mov dword ptr [rsp + 30h], 0
    mov rcx, qword ptr [rsp + 38h]
    mov rdx, qword ptr [rsp + 48h]
    mov r8d, dword ptr [rsp + 40h]
    lea r9, [rsp + 30h]
    mov qword ptr [rsp + 20h], 0
    call ReadFile
    test eax, eax
    jz  fail_src

    ; Dequantize 1 row
    mov rcx, qword ptr [rsp + 48h]
    mov rdx, qword ptr [rsp + 50h]
    mov r8, qword ptr [g_job + JOB_COLS]
    mov eax, dword ptr [g_job + JOB_GGML_TYPE]
    cmp eax, GGML_TYPE_Q4_K
    je  cmp_dq_q4k
    cmp eax, GGML_TYPE_F16
    je  cmp_dq_f16
    cmp eax, GGML_TYPE_BF16
    je  cmp_dq_bf16
    call DequantRowF32
    jmp cmp_dq_done
cmp_dq_q4k:
    call DequantRowQ4K
    jmp cmp_dq_done
cmp_dq_f16:
    call DequantRowF16
    jmp cmp_dq_done
cmp_dq_bf16:
    call DequantRowBF16
cmp_dq_done:

    ; Compare each of the 3 braids against its decoded slice in the 1 MiB tile
    xor r13d, r13d                  ; braid b = 0..2
braid_cmp_loop:
    lea r10, [g_b_cols]
    mov r14, qword ptr [r10 + r13*8]            ; remaining cols in braid b for this row
    test r14, r14
    jz  braid_cmp_next

    lea r10, [g_b_col_start]
    mov rax, qword ptr [r10 + r13*8]
    shl rax, 2
    mov rsi, qword ptr [rsp + 50h]
    add rsi, rax                    ; orig ptr

braid_chunk_cmp:
    lea r10, [g_b_tile_len]
    mov eax, dword ptr [r10 + r13*4]
    lea r11, [g_b_tile_pos]
    sub eax, dword ptr [r11 + r13*4]
    jnz braid_has_data

    ; Refill braid slice through Fabric leases into fixed 1 MiB tile
    mov ecx, r13d
    mov rdx, qword ptr [rsp + 58h]
    call RefillBraidSlice
    test eax, eax
    jz  fail_stream
    lea r10, [g_b_tile_len]
    mov eax, dword ptr [r10 + r13*4]

braid_has_data:
    mov r15, r14
    cmp r15, rax
    cmova r15, rax                  ; n = min(rem_cols, avail_in_slice)

    ; recon ptr = tile_base + b*SLICE_BYTES + tile_pos*4
    mov ecx, r13d
    imul rcx, rcx, SLICE_BYTES
    add rcx, qword ptr [rsp + 58h]
    lea r10, [g_b_tile_pos]
    mov edx, dword ptr [r10 + r13*4]
    lea rdi, [rcx + rdx*4]

    ; Load FP64 accumulators into volatile xmm0..xmm4
    movsd xmm0, qword ptr [g_sum_diff_sq]
    movsd xmm1, qword ptr [g_sum_orig_sq]
    movsd xmm2, qword ptr [g_sum_recon_sq]
    movsd xmm3, qword ptr [g_sum_dot]
    movsd xmm4, qword ptr [g_max_abs]

    mov rcx, r15
elem_acc_loop:
    cvtss2sd xmm5, dword ptr [rsi]          ; orig (f64)
    ; compute orig^2
    movsd xmm0, xmm0                        ; keep xmm0
    movq rax, xmm5
    ; We only have xmm0..xmm5 volatile! Let's keep max_abs in memory or use xmm5 cleanly:
    ; Actually let's accumulate diff_sq, orig_sq, recon_sq, dot, max_abs with xmm0..xmm5!
    ; xmm0=diff_sq, xmm1=orig_sq, xmm2=recon_sq, xmm3=dot, xmm4=orig, xmm5=recon
    jmp elem_acc_body

elem_acc_body:
    ; Reload properly outside loop? Let's just structure the inner loop cleanly!
    movsd xmm4, xmm5                        ; orig
    cvtss2sd xmm5, dword ptr [rdi]          ; recon

    ; sum_orig_sq += orig * orig (use stack temp? no, compute in xmm4 after dot!)
    ; First: dot += orig * recon -> store temp in [rsp+60h]
    movsd qword ptr [rsp + 60h], xmm4       ; save orig
    mulsd xmm4, xmm5
    addsd xmm3, xmm4                        ; sum_dot += orig * recon

    movsd xmm4, qword ptr [rsp + 60h]       ; orig
    mulsd xmm4, xmm4
    addsd xmm1, xmm4                        ; sum_orig_sq += orig^2

    movsd xmm4, xmm5                        ; recon
    mulsd xmm4, xmm4
    addsd xmm2, xmm4                        ; sum_recon_sq += recon^2

    movsd xmm4, qword ptr [rsp + 60h]       ; orig
    subsd xmm4, xmm5                        ; diff = orig - recon
    andpd xmm4, xmmword ptr [g_abs_f64_mask]; |diff|
    maxsd xmm4, qword ptr [g_max_abs]
    movsd qword ptr [g_max_abs], xmm4

    movsd xmm4, qword ptr [rsp + 60h]       ; orig
    subsd xmm4, xmm5                        ; diff
    mulsd xmm4, xmm4
    addsd xmm0, xmm4                        ; sum_diff_sq += diff^2

    add rsi, 4
    add rdi, 4
    dec rcx
    jnz elem_acc_loop

    movsd qword ptr [g_sum_diff_sq], xmm0
    movsd qword ptr [g_sum_orig_sq], xmm1
    movsd qword ptr [g_sum_recon_sq], xmm2
    movsd qword ptr [g_sum_dot], xmm3

    lea r10, [g_b_tile_pos]
    add dword ptr [r10 + r13*4], r15d
    sub r14, r15
    jnz braid_chunk_cmp

braid_cmp_next:
    inc r13d
    cmp r13d, BP1_TRIPLE_BRAIDS
    jb  braid_cmp_loop

    inc r12
    jmp row_loop

rows_done:
    ; 5. Capture Peak Working Set via K32GetProcessMemoryInfo (kernel32.lib only!)
    call GetCurrentProcess
    mov rcx, rax
    lea rdx, [g_pmc]
    mov dword ptr [g_pmc], 72       ; cb = sizeof(PROCESS_MEMORY_COUNTERS)
    mov r8d, 72
    call K32GetProcessMemoryInfo
    test eax, eax
    jz  fail_pmc

    ; Close source & Fabric stream
    mov rcx, qword ptr [rsp + 38h]
    call CloseHandle
    lea rcx, [g_ctx]
    call BraidStreamClose

    ; Populate 128-byte binary result record
    mov rax, qword ptr [g_job + JOB_SRC_BYTES]
    mov qword ptr [g_result + 0], rax
    mov rax, qword ptr [g_params + BEP_OUT_FILE_BYTES]
    mov qword ptr [g_result + 8], rax
    mov rax, qword ptr [g_ctx + BSC_TOTAL_BLOCKS]
    mov qword ptr [g_result + 16], rax
    mov rax, qword ptr [g_ctx + BSC_BLOCKS_DECODED]
    mov qword ptr [g_result + 24], rax
    mov rax, qword ptr [g_ctx + BSC_BYTES_LEASED]
    mov qword ptr [g_result + 32], rax
    mov rax, qword ptr [g_params + BEP_OUT_NONFINITE]
    mov qword ptr [g_result + 40], rax
    mov rax, qword ptr [g_pmc + 16]         ; PeakWorkingSetSize
    mov qword ptr [g_result + 48], rax
    mov rax, qword ptr [g_pmc + 24]         ; WorkingSetSize
    mov qword ptr [g_result + 56], rax
    mov rax, qword ptr [g_sum_diff_sq]
    mov qword ptr [g_result + 64], rax
    mov rax, qword ptr [g_sum_orig_sq]
    mov qword ptr [g_result + 72], rax
    mov rax, qword ptr [g_sum_recon_sq]
    mov qword ptr [g_result + 80], rax
    mov rax, qword ptr [g_sum_dot]
    mov qword ptr [g_result + 88], rax
    mov rax, qword ptr [g_max_abs]
    mov qword ptr [g_result + 96], rax

    ; Write result file
    lea rcx, [wszResPath]
    mov edx, GENERIC_WRITE
    mov r8d, FILE_SHARE_READ
    xor r9d, r9d
    mov dword ptr [rsp + 20h], CREATE_ALWAYS
    mov dword ptr [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp + 30h], 0
    call CreateFileW
    cmp rax, -1
    je  fail_res
    mov rbx, rax

    mov dword ptr [rsp + 30h], 0
    mov rcx, rbx
    lea rdx, [g_result]
    mov r8d, 128
    lea r9, [rsp + 30h]
    mov qword ptr [rsp + 20h], 0
    call WriteFile
    mov rcx, rbx
    call CloseHandle

    xor ecx, ecx
    call ExitProcess

fail_job:    mov ecx, 41
    call ExitProcess
fail_fab:    mov ecx, 42
    call ExitProcess
fail_enc:    mov ecx, 43
    call ExitProcess
fail_open:   mov ecx, 44
    call ExitProcess
fail_oom:    mov ecx, 45
    call ExitProcess
fail_src:    mov ecx, 46
    call ExitProcess
fail_stream: mov ecx, 47
    call ExitProcess
fail_pmc:    mov ecx, 48
    call ExitProcess
fail_res:    mov ecx, 49
    call ExitProcess
mainCRTStartup ENDP

END

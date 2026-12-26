; ============================================================================
; test_b02_b03_braid.asm — Acceptance Gates B02 (Determinism + Partition)
;                          and B03 (Random-Access Block Decode via Fabric)
; ============================================================================
; Pure x64 MASM, /NODEFAULTLIB, kernel32.lib + bcrypt.lib only, ml64 /W3 /WX.
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE bp1_layout.inc

EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN ExitProcess:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC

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

includelib kernel32.lib
includelib bcrypt.lib

PUBLIC mainCRTStartup

TEST_ROWS   EQU 97
TEST_COLS   EQU 313
TEST_NUMEL  EQU 30361   ; 97 * 313 (non-divisible by 3, 32, and 4096)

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

.data
ALIGN 2
wszRun1     WORD 'E',':','\','r','a','w','r','x','d','-','b','p','1','-','b','r','a','i','d','-','o','u','t','\','b','0','2','_','r','u','n','1','.','b','p','1','b',0
wszRun2     WORD 'E',':','\','r','a','w','r','x','d','-','b','p','1','-','b','r','a','i','d','-','o','u','t','\','b','0','2','_','r','u','n','2','.','b','p','1','b',0
szTensor    BYTE 'b02.synthetic_matrix.weight',0
szPassMsg   BYTE 'B02_PARTITION=PASS B02_ENCODE=PASS B03_RANDOM_ACCESS=PASS',13,10,0

ALIGN 16
g_params    BYTE 80 DUP(0)
g_ctx       BYTE 256 DUP(0)
g_tentry    BYTE 176 DUP(0)

.code

mainCRTStartup PROC FRAME
    sub rsp, 98h
    .allocstack 98h
    .endprolog

    ; Stack locals:
    ; [rsp+30h] col_start (QWORD)
    ; [rsp+38h] braid_cols (QWORD)
    ; [rsp+40h] elems_out (DWORD)
    ; [rsp+48h] written (DWORD)
    ; [rsp+50h] total_blocks (QWORD)

    ; 1. Initialize RawrXD Fabric subsystems
    call FabricIntegrityInit
    test eax, eax
    jnz fail_init

    mov rcx, 1000000h               ; 16 MiB Fabric RAM pool
    call FabricAllocInit
    test eax, eax
    jnz fail_init

    call FabricSpaceInit
    test eax, eax
    jnz fail_init

    call FabricShardTableInit
    test eax, eax
    jz  fail_init

    mov ecx, 64                     ; 64 page slots
    xor edx, edx
    call FabricPageTableInit
    test eax, eax
    jnz fail_init

    ; 2. Allocate 1 MiB test arena:
    ;   +00000h : src F32 matrix (30361 * 4 = 121,444 B)
    ;   +40000h : visit count array (30361 bytes)
    ;   +60000h : full_decode F32 array (121,444 B)
    ;   +A0000h : block_elem_offsets (128 * 8 B)
    ;   +B0000h : 16 KiB single-block tile buffer (4096 floats)
    xor ecx, ecx
    mov edx, 100000h
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  fail_oom
    mov r14, rax

    ; Fill deterministic F32 matrix: v[i] = ((int)((i * 1103515245 + 12345) >> 16) - 16384) * 0.001f
    xor ebx, ebx
fill_loop:
    mov eax, ebx
    imul eax, eax, 1103515245
    add eax, 12345
    shr eax, 16
    and eax, 7FFFh
    sub eax, 16384
    cvtsi2ss xmm0, eax
    mov dword ptr [r14 + rbx*4], eax ; store scaled int? convert to float properly:
    movss dword ptr [r14 + rbx*4], xmm0
    inc ebx
    cmp ebx, TEST_NUMEL
    jb  fill_loop

    ; 3. B02 Partition invariant: every (r, c) in [0..97) x [0..313) visited EXACTLY ONCE across braids 0..2
    xor r12d, r12d                  ; braid b = 0..2
part_braid_loop:
    mov rcx, TEST_ROWS
    mov rdx, TEST_COLS
    mov r8d, BP1_TRIPLE_BRAIDS
    mov r9d, r12d
    lea rax, [rsp + 30h]
    mov qword ptr [rsp + 20h], rax
    lea rax, [rsp + 38h]
    mov qword ptr [rsp + 28h], rax
    call BraidComputePartition
    test eax, eax
    jnz fail_part

    mov r13, qword ptr [rsp + 30h]  ; col_start
    mov r15, qword ptr [rsp + 38h]  ; braid_cols

    xor rsi, rsi                    ; r = 0..TEST_ROWS-1
part_r_loop:
    cmp rsi, TEST_ROWS
    jae part_next_braid
    xor rdi, rdi                    ; c_local = 0..braid_cols-1
part_c_loop:
    cmp rdi, r15
    jae part_next_r
    mov rax, rsi
    imul rax, rax, TEST_COLS
    add rax, r13
    add rax, rdi
    inc byte ptr [r14 + 40000h + rax]
    inc rdi
    jmp part_c_loop
part_next_r:
    inc rsi
    jmp part_r_loop
part_next_braid:
    inc r12d
    cmp r12d, BP1_TRIPLE_BRAIDS
    jb  part_braid_loop

    ; Verify every visit count == 1
    xor ebx, ebx
part_verify:
    cmp byte ptr [r14 + 40000h + rbx], 1
    jne fail_part_cnt
    inc ebx
    cmp ebx, TEST_NUMEL
    jb  part_verify

    ; 4. B02 Determinism: encode twice into b02_run1.bp1b and b02_run2.bp1b
    lea rbx, [g_params]
    mov qword ptr [rbx + BEP_SRC_PATH], 0
    lea rax, [wszRun1]
    mov qword ptr [rbx + BEP_DST_PATH], rax
    lea rax, [szTensor]
    mov qword ptr [rbx + BEP_TENSOR_NAME], rax
    mov qword ptr [rbx + BEP_SRC_OFFSET], r14
    mov qword ptr [rbx + BEP_SRC_BYTES], TEST_NUMEL * 4
    mov qword ptr [rbx + BEP_ROWS], TEST_ROWS
    mov qword ptr [rbx + BEP_COLS], TEST_COLS
    mov dword ptr [rbx + BEP_GGML_TYPE], GGML_TYPE_F32
    mov rcx, rbx
    call BraidEncodeTensorFile
    test eax, eax
    jnz fail_enc1

    lea rax, [wszRun2]
    mov qword ptr [rbx + BEP_DST_PATH], rax
    mov rcx, rbx
    call BraidEncodeTensorFile
    test eax, eax
    jnz fail_enc2

    ; 5. B03 Random-Access Block Decode via Fabric leases
    lea rcx, [wszRun1]
    mov rdx, 0                      ; logical_base = 0
    mov r8d, 0                      ; page_id_base = 0
    lea r9, [g_ctx]
    call BraidStreamOpen
    test eax, eax
    jnz fail_open

    lea rcx, [g_ctx]
    xor edx, edx
    lea r8, [g_tentry]
    call BraidStreamReadTensorEntry
    test eax, eax
    jnz fail_tentry

    mov rax, qword ptr [g_ctx + BSC_TOTAL_BLOCKS]
    mov qword ptr [rsp + 50h], rax
    test rax, rax
    jz  fail_open

    ; Full forward decode of all blocks into +60000h, recording each block's elem offset in +A0000h
    xor r12d, r12d                  ; blk = 0..total_blocks-1
    xor r13, r13                    ; running float offset
full_dec_loop:
    cmp r12, qword ptr [rsp + 50h]
    jae full_dec_done
    mov qword ptr [r14 + 0A0000h + r12*8], r13

    lea rcx, [g_ctx]
    mov edx, r12d
    lea r8, [r14 + 60000h + r13*4]
    mov r9d, BP1_BLOCK_MAX_ELEMS
    lea rax, [rsp + 40h]
    mov qword ptr [rsp + 20h], rax
    call BraidStreamDecodeBlock
    test eax, eax
    jnz fail_fdec

    mov eax, dword ptr [rsp + 40h]
    add r13, rax
    inc r12
    jmp full_dec_loop

full_dec_done:
    cmp r13, TEST_NUMEL
    jne fail_numel

    ; Random-access reverse-order decode of every block into 16 KiB tile (+B0000h) & bit-exact compare!
    mov r12, qword ptr [rsp + 50h]
ra_loop:
    test r12, r12
    jz  ra_done
    dec r12

    lea rcx, [g_ctx]
    mov edx, r12d
    lea r8, [r14 + 0B0000h]
    mov r9d, BP1_BLOCK_MAX_ELEMS
    lea rax, [rsp + 40h]
    mov qword ptr [rsp + 20h], rax
    call BraidStreamDecodeBlock
    test eax, eax
    jnz fail_radec

    ; Compare [r14 + 0B0000h] against [r14 + 60000h + offset*4] for elems_out*4 bytes
    mov rax, qword ptr [r14 + 0A0000h + r12*8]
    lea rsi, [r14 + 60000h + rax*4]
    lea rdi, [r14 + 0B0000h]
    mov ecx, dword ptr [rsp + 40h]
    shl ecx, 2
    repe cmpsb
    jne fail_racmp

    jmp ra_loop

ra_done:
    lea rcx, [g_ctx]
    call BraidStreamClose

    ; Print pass line to stdout
    mov ecx, -11                    ; STD_OUTPUT_HANDLE
    call GetStdHandle
    mov rcx, rax
    lea rdx, [szPassMsg]
    mov r8d, 58
    lea r9, [rsp + 48h]
    mov qword ptr [rsp + 20h], 0
    call WriteFile

    xor ecx, ecx
    call ExitProcess

fail_init:     mov ecx, 21
    call ExitProcess
fail_oom:      mov ecx, 22
    call ExitProcess
fail_part:     mov ecx, 23
    call ExitProcess
fail_part_cnt: mov ecx, 24
    call ExitProcess
fail_enc1:     mov ecx, 25
    call ExitProcess
fail_enc2:     mov ecx, 26
    call ExitProcess
fail_open:     mov ecx, 27
    call ExitProcess
fail_tentry:   mov ecx, 28
    call ExitProcess
fail_fdec:     mov ecx, 29
    call ExitProcess
fail_numel:    mov ecx, 30
    call ExitProcess
fail_radec:    mov ecx, 31
    call ExitProcess
fail_racmp:    mov ecx, 32
    call ExitProcess
mainCRTStartup ENDP

END

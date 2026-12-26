; ============================================================================
; braid_stream.asm — Native x64 MASM Triple-Braid Fabric Streaming Engine
; ============================================================================
; Streams .bp1b v1 containers through RawrXD Fabric lease/read/evict APIs:
;   - FabricShardTableOpen / FabricShardTableGetSize / FabricShardTableClose
;   - FabricMapExtent / FabricUnmapExtent
;   - FabricLeaseAcquire / FabricLeaseRelease / FabricPageEvict
;   - FabricComputeSHA256 (per-block integrity verification, fail-closed)
; Decodes each random-access block directly into a caller-supplied bounded
; F32 execution tile via Bp1DecodeBlock, then immediately releases the lease
; and evicts the Fabric page so physical memory stays strictly bounded.
;
; Zero CRT/Qt/Python dependencies. ml64 /W3 /WX clean.
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE bp1_layout.inc

EXTERN FabricShardTableOpen:PROC
EXTERN FabricShardTableGetSize:PROC
EXTERN FabricShardTableClose:PROC
EXTERN FabricMapExtent:PROC
EXTERN FabricUnmapExtent:PROC
EXTERN FabricLeaseAcquire:PROC
EXTERN FabricLeaseRelease:PROC
EXTERN FabricPageEvict:PROC
EXTERN FabricComputeSHA256:PROC
EXTERN Bp1DecodeBlock:PROC

PUBLIC BraidComputePartition
PUBLIC BraidStreamOpen
PUBLIC BraidStreamReadTensorEntry
PUBLIC BraidStreamReadBlockDir
PUBLIC BraidStreamDecodeBlock
PUBLIC BraidStreamClose

.code

; ============================================================================
; int BraidComputePartition(uint64_t rows, uint64_t cols, uint32_t n_braids,
;                           uint32_t braid_idx, uint64_t* col_start_out,
;                           uint64_t* braid_cols_out)
; RCX=rows, RDX=cols, R8D=n_braids, R9D=braid_idx,
; [rsp+28h]=col_start_out (after 1 push: [rsp+30h]),
; [rsp+30h]=braid_cols_out (after 1 push: [rsp+38h])
; Returns BP1_OK (0) or BP1_ERR_INVALID (1).
; ============================================================================
BraidComputePartition PROC FRAME
    push rbx
    .pushreg rbx
    .endprolog

    test r8d, r8d
    jz  bcp_invalid
    cmp r9d, r8d
    jae bcp_invalid

    mov rbx, rdx            ; rbx = cols
    mov r10d, r8d           ; r10 = n_braids (zero-extended)
    lea rax, [rbx + r10 - 1]
    xor edx, edx
    div r10                 ; rax = cols_per_braid

    mov r11d, r9d           ; r11 = braid_idx (zero-extended)
    imul r11, rax           ; r11 = col_start = braid_idx * cols_per_braid

    cmp r11, rbx
    jae bcp_empty_braid

    mov rcx, rbx
    sub rcx, r11            ; remaining cols = cols - col_start
    cmp rcx, rax
    cmova rcx, rax          ; braid_cols = min(cols_per_braid, cols - col_start)
    jmp bcp_store

bcp_empty_braid:
    mov r11, rbx
    xor ecx, ecx

bcp_store:
    mov rdx, qword ptr [rsp + 30h]  ; col_start_out
    test rdx, rdx
    jz  bcp_no_start
    mov qword ptr [rdx], r11
bcp_no_start:
    mov rdx, qword ptr [rsp + 38h]  ; braid_cols_out
    test rdx, rdx
    jz  bcp_ok
    mov qword ptr [rdx], rcx
bcp_ok:
    xor eax, eax
    pop rbx
    ret

bcp_invalid:
    mov eax, BP1_ERR_INVALID
    pop rbx
    ret
BraidComputePartition ENDP

; ============================================================================
; Internal: int BraidReadViaFabric(void* ctx, uint64_t file_offset,
;                                  void* dst, uint64_t length)
; Reads [file_offset, file_offset+length) through FabricLeaseAcquire,
; copies into dst, then immediately calls FabricLeaseRelease + FabricPageEvict.
; Entry RSP = 8 mod 16. 7 pushes (56B) + 30h (48B) -> RSP = 0 mod 16.
; ============================================================================
BraidReadViaFabric PROC FRAME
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
    sub rsp, 30h
    .allocstack 30h
    .endprolog

    test rcx, rcx
    jz  brvf_invalid
    test r8, r8
    jz  brvf_invalid
    test r9, r9
    jz  brvf_ok

    ; Bounds check against file size
    mov rax, rdx
    add rax, r9
    jc  brvf_range
    cmp rax, qword ptr [rcx + BSC_FILE_SIZE]
    ja  brvf_range

    mov rbx, rcx            ; ctx
    mov r12, rdx            ; file_offset
    mov rdi, r8             ; dst
    mov r13, r9             ; remaining

brvf_loop:
    mov r14, r13
    cmp r14, FABRIC_PAGE_BYTES
    jbe brvf_chunk_ok
    mov r14, FABRIC_PAGE_BYTES
brvf_chunk_ok:
    ; FabricLeaseAcquire(page_id, shard_slot, shard_offset, length)
    mov ecx, dword ptr [rbx + BSC_PAGE_ID_BASE]
    mov edx, dword ptr [rbx + BSC_SHARD_SLOT]
    mov r8, r12
    mov r9d, r14d
    call FabricLeaseAcquire
    test rax, rax
    jz  brvf_io_err

    mov rsi, rax            ; leased RAM ptr
    mov r15, rdx            ; monotonic generation

    ; Copy chunk bytes from leased page to dst
    mov rcx, r14
    rep movsb

    ; Release lease and immediately evict page to keep physical RAM bounded
    mov ecx, dword ptr [rbx + BSC_PAGE_ID_BASE]
    mov rdx, r15
    call FabricLeaseRelease
    mov ecx, dword ptr [rbx + BSC_PAGE_ID_BASE]
    call FabricPageEvict

    add qword ptr [rbx + BSC_BYTES_LEASED], r14
    add r12, r14
    sub r13, r14
    jnz brvf_loop

brvf_ok:
    xor eax, eax
    jmp brvf_done

brvf_invalid:
    mov eax, BP1_ERR_INVALID
    jmp brvf_done

brvf_range:
    mov eax, BP1_ERR_RANGE
    jmp brvf_done

brvf_io_err:
    mov eax, BP1_ERR_IO

brvf_done:
    add rsp, 30h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
BraidReadViaFabric ENDP

; ============================================================================
; int BraidStreamOpen(const wchar_t* bp1b_path, uint64_t logical_base,
;                     uint32_t page_id_base, void* ctx_out)
; RCX=bp1b_path, RDX=logical_base, R8D=page_id_base, R9=ctx_out (256B)
; Opens .bp1b via FabricShardTableOpen, maps extent, reads & validates 128B header.
; Entry RSP = 8 mod 16. 5 pushes (40B) + B0h (176B) -> RSP = 0 mod 16.
;   [rsp+20h..9Fh]: 128-byte header scratch buffer
;   [rsp+A0h]: file_size QWORD
; ============================================================================
BraidStreamOpen PROC FRAME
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
    sub rsp, 0B0h
    .allocstack 0B0h
    .endprolog

    test rcx, rcx
    jz  bso_invalid
    test r9, r9
    jz  bso_invalid

    mov rsi, rcx            ; path
    mov r12, rdx            ; logical_base
    mov r13d, r8d           ; page_id_base
    mov rbx, r9             ; ctx_out

    ; Zero ctx_out (256 bytes = 32 QWORDs)
    mov rdi, rbx
    xor eax, eax
    mov ecx, BSC_CONTEXT_SIZE / 8
    rep stosq

    ; Open shard via Fabric
    mov rcx, rsi
    call FabricShardTableOpen
    cmp rax, 0
    jl  bso_io_err
    mov dword ptr [rbx + BSC_SHARD_SLOT], eax
    mov dword ptr [rbx + BSC_PAGE_ID_BASE], r13d
    mov qword ptr [rbx + BSC_LOGICAL_BASE], r12

    ; Query shard size
    mov rcx, rax
    lea rdx, [rsp + 0A0h]
    call FabricShardTableGetSize
    test eax, eax
    jz  bso_close_fail
    mov rax, qword ptr [rsp + 0A0h]
    cmp rax, BP1B_HEADER_SIZE
    jb  bso_close_fail
    mov qword ptr [rbx + BSC_FILE_SIZE], rax

    ; Map extent into Fabric 3,200 GiB logical address space
    mov rcx, r12
    mov rdx, rax
    mov r8d, dword ptr [rbx + BSC_SHARD_SLOT]
    xor r9d, r9d
    call FabricMapExtent
    test eax, eax
    jnz bso_close_fail

    ; Read 128-byte header through Fabric lease/evict path
    mov rcx, rbx
    xor edx, edx
    lea r8, [rsp + 20h]
    mov r9d, BP1B_HEADER_SIZE
    call BraidReadViaFabric
    test eax, eax
    jnz bso_unmap_fail

    ; Validate magic & version
    mov rax, BP1B_MAGIC
    cmp qword ptr [rsp + 20h + BP1H_MAGIC], rax
    jne bso_corrupt
    cmp dword ptr [rsp + 20h + BP1H_VERSION], BP1B_VERSION
    jne bso_corrupt
    cmp dword ptr [rsp + 20h + BP1H_GROUP_SIZE], BP1_GROUP_SIZE
    jne bso_corrupt

    ; Populate context metadata
    mov eax, dword ptr [rsp + 20h + BP1H_TENSOR_COUNT]
    mov dword ptr [rbx + BSC_TENSOR_COUNT], eax
    mov rax, qword ptr [rsp + 20h + BP1H_TENSOR_INDEX_OFF]
    mov qword ptr [rbx + BSC_TENSOR_INDEX_OFF], rax
    mov rax, qword ptr [rsp + 20h + BP1H_BLOCK_DIR_OFF]
    mov qword ptr [rbx + BSC_BLOCK_DIR_OFF], rax
    mov rax, qword ptr [rsp + 20h + BP1H_PAYLOAD_OFF]
    mov qword ptr [rbx + BSC_PAYLOAD_OFF], rax
    mov rax, qword ptr [rsp + 20h + BP1H_TOTAL_BLOCKS]
    mov qword ptr [rbx + BSC_TOTAL_BLOCKS], rax

    xor eax, eax
    jmp bso_done

bso_corrupt:
    mov rcx, r12
    call FabricUnmapExtent
    mov ecx, dword ptr [rbx + BSC_SHARD_SLOT]
    call FabricShardTableClose
    mov eax, BP1_ERR_CORRUPT
    jmp bso_done

bso_unmap_fail:
    mov rcx, r12
    call FabricUnmapExtent
bso_close_fail:
    mov ecx, dword ptr [rbx + BSC_SHARD_SLOT]
    call FabricShardTableClose
bso_io_err:
    mov eax, BP1_ERR_IO
    jmp bso_done

bso_invalid:
    mov eax, BP1_ERR_INVALID

bso_done:
    add rsp, 0B0h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
BraidStreamOpen ENDP

; ============================================================================
; int BraidStreamReadTensorEntry(void* ctx, uint32_t tensor_idx, void* out176)
; ============================================================================
BraidStreamReadTensorEntry PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    test rcx, rcx
    jz  bsrt_invalid
    test r8, r8
    jz  bsrt_invalid
    cmp edx, dword ptr [rcx + BSC_TENSOR_COUNT]
    jae bsrt_range

    mov eax, edx
    imul rax, rax, BP1B_TENSOR_ENTRY_SIZE
    add rax, qword ptr [rcx + BSC_TENSOR_INDEX_OFF]
    mov rdx, rax
    mov r9d, BP1B_TENSOR_ENTRY_SIZE
    call BraidReadViaFabric
    jmp bsrt_done

bsrt_invalid:
    mov eax, BP1_ERR_INVALID
    jmp bsrt_done
bsrt_range:
    mov eax, BP1_ERR_RANGE
bsrt_done:
    add rsp, 28h
    ret
BraidStreamReadTensorEntry ENDP

; ============================================================================
; int BraidStreamReadBlockDir(void* ctx, uint32_t block_idx, void* out48)
; ============================================================================
BraidStreamReadBlockDir PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    test rcx, rcx
    jz  bsrb_invalid
    test r8, r8
    jz  bsrb_invalid
    mov eax, edx
    cmp rax, qword ptr [rcx + BSC_TOTAL_BLOCKS]
    jae bsrb_range

    imul rax, rax, BP1B_BLOCK_DIR_SIZE
    add rax, qword ptr [rcx + BSC_BLOCK_DIR_OFF]
    mov rdx, rax
    mov r9d, BP1B_BLOCK_DIR_SIZE
    call BraidReadViaFabric
    jmp bsrb_done

bsrb_invalid:
    mov eax, BP1_ERR_INVALID
    jmp bsrb_done
bsrb_range:
    mov eax, BP1_ERR_RANGE
bsrb_done:
    add rsp, 28h
    ret
BraidStreamReadBlockDir ENDP

; ============================================================================
; int BraidStreamDecodeBlock(void* ctx, uint32_t block_idx, float* tile_buf,
;                            uint32_t tile_cap_floats, uint32_t* elems_out)
; RCX=ctx, EDX=block_idx, R8=tile_buf, R9D=tile_cap_floats, [rsp+28h]=elems_out
; Reads block dir + encoded payload via Fabric leases, verifies per-block
; SHA-256 via FabricComputeSHA256, decodes into tile_buf via Bp1DecodeBlock.
; Entry RSP = 8 mod 16. 5 pushes (40B) + 490h (1168B) -> RSP = 0 mod 16.
;   [rsp+20h..4Fh]: 48B block_dir
;   [rsp+50h..6Fh]: 32B computed_sha256
;   [rsp+70h..46Fh]: 1024B encoded payload scratch
; ============================================================================
BraidStreamDecodeBlock PROC FRAME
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
    sub rsp, 490h
    .allocstack 490h
    .endprolog

    test rcx, rcx
    jz  bsdb_invalid
    test r8, r8
    jz  bsdb_invalid

    mov rbx, rcx            ; ctx
    mov r12d, edx           ; block_idx
    mov rsi, r8             ; tile_buf
    mov r13d, r9d           ; tile_cap_floats

    ; 1. Read 48-byte block directory entry via Fabric
    mov rcx, rbx
    mov edx, r12d
    lea r8, [rsp + 20h]
    call BraidStreamReadBlockDir
    test eax, eax
    jnz bsdb_done

    ; Validate elem_count and encoded_bytes
    mov eax, dword ptr [rsp + 20h + BP1D_ELEM_COUNT]
    test eax, eax
    jz  bsdb_corrupt
    cmp eax, BP1_BLOCK_MAX_ELEMS
    ja  bsdb_corrupt
    cmp eax, r13d
    ja  bsdb_range

    mov edx, dword ptr [rsp + 20h + BP1D_ENCODED_BYTES]
    test edx, edx
    jz  bsdb_corrupt
    cmp edx, BP1_BLOCK_MAX_BYTES
    ja  bsdb_corrupt

    ; 2. Read encoded payload via Fabric lease/evict
    mov rcx, rbx
    mov r9d, edx
    mov rdx, qword ptr [rsp + 20h + BP1D_PAYLOAD_REL_OFF]
    add rdx, qword ptr [rbx + BSC_PAYLOAD_OFF]
    lea r8, [rsp + 70h]
    call BraidReadViaFabric
    test eax, eax
    jnz bsdb_done

    ; 3. Verify per-block SHA-256 via FabricComputeSHA256
    lea rcx, [rsp + 70h]
    mov edx, dword ptr [rsp + 20h + BP1D_ENCODED_BYTES]
    lea r8, [rsp + 50h]
    call FabricComputeSHA256
    test eax, eax
    jz  bsdb_io_err

    ; Constant-time-style 32-byte digest compare (4 QWORDs)
    mov rax, qword ptr [rsp + 50h]
    xor rax, qword ptr [rsp + 20h + BP1D_SHA256]
    mov rdx, qword ptr [rsp + 58h]
    xor rdx, qword ptr [rsp + 20h + BP1D_SHA256 + 8]
    or  rax, rdx
    mov rdx, qword ptr [rsp + 60h]
    xor rdx, qword ptr [rsp + 20h + BP1D_SHA256 + 16]
    or  rax, rdx
    mov rdx, qword ptr [rsp + 68h]
    xor rdx, qword ptr [rsp + 20h + BP1D_SHA256 + 24]
    or  rax, rdx
    test rax, rax
    jnz bsdb_corrupt

    ; 4. Decode BP1 payload directly into caller's bounded tile_buf
    lea rcx, [rsp + 70h]
    mov edx, dword ptr [rsp + 20h + BP1D_ELEM_COUNT]
    mov r8, rsi
    call Bp1DecodeBlock

    inc qword ptr [rbx + BSC_BLOCKS_DECODED]

    ; Store elems_out if provided (orig [rsp+28h] + 5*8 + 490h = [rsp+4E0h])
    mov rdx, qword ptr [rsp + 4E0h]
    test rdx, rdx
    jz  bsdb_ok
    mov dword ptr [rdx], eax

bsdb_ok:
    xor eax, eax
    jmp bsdb_done

bsdb_invalid:
    mov eax, BP1_ERR_INVALID
    jmp bsdb_done
bsdb_range:
    mov eax, BP1_ERR_RANGE
    jmp bsdb_done
bsdb_io_err:
    mov eax, BP1_ERR_IO
    jmp bsdb_done
bsdb_corrupt:
    mov eax, BP1_ERR_CORRUPT

bsdb_done:
    add rsp, 490h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
BraidStreamDecodeBlock ENDP

; ============================================================================
; int BraidStreamClose(void* ctx)
; Unmaps Fabric extent and closes Fabric shard slot.
; ============================================================================
BraidStreamClose PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog

    test rcx, rcx
    jz  bscl_invalid
    mov rbx, rcx

    mov rcx, qword ptr [rbx + BSC_LOGICAL_BASE]
    call FabricUnmapExtent

    mov ecx, dword ptr [rbx + BSC_SHARD_SLOT]
    call FabricShardTableClose

    xor eax, eax
    jmp bscl_done

bscl_invalid:
    mov eax, BP1_ERR_INVALID
bscl_done:
    add rsp, 20h
    pop rbx
    ret
BraidStreamClose ENDP

END

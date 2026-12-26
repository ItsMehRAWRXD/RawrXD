; ============================================================================
; fabric_tensor_io.asm — Whole-Tensor & Cross-Boundary Fabric I/O (x64 MASM)
; ============================================================================
; Implements K6 tensor reconstruction through real Fabric paging:
;   - FabricTensorReadRange: reads arbitrary [offset, offset+len) of an
;     indexed tensor in 64 KiB chunks via FabricPageAcquire/Release/Evict
;   - FabricTensorHashSHA256: streams an ENTIRE tensor (including multi-GiB
;     expert tensors) through Fabric pages into CNG streaming SHA-256
;   - FabricTensorReadLogical: reads across the 3,200 GiB logical address
;     space, seamlessly crossing both page boundaries and shard boundaries
;   - Zero CRT dependencies (kernel32.lib + bcrypt.lib via fabric_integrity)
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE fabric_layout.inc

EXTERN FabricTensorIndexGet:PROC
EXTERN FabricResolveLogical:PROC
EXTERN FabricPageAcquire:PROC
EXTERN FabricPageRelease:PROC
EXTERN FabricPageEvict:PROC
EXTERN FabricSha256Begin:PROC
EXTERN FabricSha256Update:PROC
EXTERN FabricSha256Finish:PROC
EXTERN FabricSha256Abort:PROC

includelib kernel32.lib

PUBLIC FabricTensorReadRange
PUBLIC FabricTensorHashSHA256
PUBLIC FabricTensorReadLogical

.code

; ============================================================================
; int FabricTensorReadRange(uint32_t tensor_idx, uint64_t tensor_offset,
;                           void* dst_buf, uint64_t length, uint64_t* bytes_read_out)
; Returns FABRIC_STATUS_OK (0) or error code.
;
; Stack layout:
; Entry RSP = 8 mod 16. 7 pushes (56B = 38h) -> RSP = 0 mod 16.
; sub rsp, 0D0h -> RSP = 0 mod 16. Total frame = 38h + 0D0h = 108h.
; 5th arg (bytes_read_out) at [entry_rsp + 28h] = [rsp + 130h].
;   [rsp+00h..+1Fh] shadow space
;   [rsp+20h..+9Fh] 128-byte TENSOR_RECORD copy
;   [rsp+A0h..+A7h] total_read (QWORD)
;   [rsp+A8h..+AFh] chunk_idx (QWORD)
;   [rsp+B0h..+B7h] saved tensor_offset + abs_base (cur_file_off)
;   [rsp+B8h..+BFh] saved shard_slot (DWORD)
; ============================================================================
FabricTensorReadRange PROC FRAME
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
    sub rsp, 0D0h
    .allocstack 0D0h
    .endprolog

    mov r12, rdx                    ; tensor_offset
    mov r13, r8                     ; dst_buf
    mov r14, r9                     ; length
    mov qword ptr [rsp+0A0h], 0     ; total_read = 0
    mov qword ptr [rsp+0A8h], 0     ; chunk_idx = 0

    test r14, r14
    jz  ftrr_zero_ok
    test r13, r13
    jz  ftrr_err_invalid

    ; Fetch TENSOR_RECORD into [rsp+20h..+9Fh]
    lea rdx, [rsp+20h]
    call FabricTensorIndexGet
    test eax, eax
    jz  ftrr_err_invalid

    ; Bounds check: tensor_offset + length <= nbytes
    mov rax, r12
    add rax, r14
    jc  ftrr_err_invalid
    cmp rax, qword ptr [rsp+20h + TENS_OFF_NBYTES]
    ja  ftrr_err_invalid

    ; cur_file_off = rec.file_offset + tensor_offset
    mov r15, qword ptr [rsp+20h + TENS_OFF_FILE_OFFSET]
    add r15, r12
    jc  ftrr_err_invalid
    mov eax, dword ptr [rsp+20h + TENS_OFF_SHARD_SLOT]
    mov dword ptr [rsp+0B8h], eax

ftrr_loop:
    test r14, r14
    jz  ftrr_ok

    ; chunk_len = min(remaining, FABRIC_TENSOR_IO_CHUNK)
    mov rbx, FABRIC_TENSOR_IO_CHUNK
    cmp r14, rbx
    jae ftrr_chunk_ok
    mov rbx, r14
ftrr_chunk_ok:

    ; page_id = (chunk_idx & 7)
    mov rax, qword ptr [rsp+0A8h]
    and eax, 7
    mov edi, eax                    ; page_id

    ; FabricPageAcquire(page_id, shard_slot, cur_file_off, chunk_len)
    mov ecx, edi
    mov edx, dword ptr [rsp+0B8h]
    mov r8, r15
    mov r9d, ebx
    call FabricPageAcquire
    test rax, rax
    jz  ftrr_err_io

    ; Copy chunk_len bytes from page ptr (rax) to dst_buf (r13)
    mov rsi, rax
    push rdi
    mov rdi, r13
    mov rcx, rbx
    cld
    rep movsb
    pop rdi

    ; Release & evict page to maintain bounded RAM
    mov ecx, edi
    call FabricPageRelease
    mov ecx, edi
    call FabricPageEvict

    add r13, rbx
    add r15, rbx
    sub r14, rbx
    add qword ptr [rsp+0A0h], rbx
    inc qword ptr [rsp+0A8h]
    jmp ftrr_loop

ftrr_zero_ok:
ftrr_ok:
    mov rax, qword ptr [rsp+130h]   ; 5th arg: bytes_read_out
    test rax, rax
    jz  ftrr_ret_ok
    mov rcx, qword ptr [rsp+0A0h]
    mov qword ptr [rax], rcx
ftrr_ret_ok:
    mov eax, FABRIC_STATUS_OK
    jmp ftrr_ret

ftrr_err_invalid:
    mov eax, FABRIC_STATUS_ERR_INVALID
    jmp ftrr_ret
ftrr_err_io:
    mov eax, FABRIC_STATUS_ERR_IO
ftrr_ret:
    add rsp, 0D0h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricTensorReadRange ENDP

; ============================================================================
; int FabricTensorHashSHA256(uint32_t tensor_idx, uint8_t digest_out[32])
; Streams the ENTIRE tensor through FabricPageAcquire/Release/Evict into
; CNG streaming SHA-256. Works for multi-GiB tensors in 64 KiB of RAM.
; Returns FABRIC_STATUS_OK (0) or error code.
;
; Entry RSP = 8 mod 16. 7 pushes (56B) + 0C0h (192B) -> RSP = 0 mod 16.
;   [rsp+20h..+9Fh] 128-byte TENSOR_RECORD
;   [rsp+A0h..+A7h] hHash
;   [rsp+A8h..+AFh] chunk_idx
;   [rsp+B0h..+B7h] saved digest_out
;   [rsp+B8h..+BFh] shard_slot (DWORD)
; ============================================================================
FabricTensorHashSHA256 PROC FRAME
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
    sub rsp, 0C0h
    .allocstack 0C0h
    .endprolog

    test rdx, rdx
    jz  fth_err_invalid
    mov qword ptr [rsp+0B0h], rdx   ; digest_out
    mov qword ptr [rsp+0A0h], 0     ; hHash
    mov qword ptr [rsp+0A8h], 0     ; chunk_idx

    ; Fetch TENSOR_RECORD
    lea rdx, [rsp+20h]
    call FabricTensorIndexGet
    test eax, eax
    jz  fth_err_invalid

    mov r14, qword ptr [rsp+20h + TENS_OFF_NBYTES]
    mov r15, qword ptr [rsp+20h + TENS_OFF_FILE_OFFSET]
    mov eax, dword ptr [rsp+20h + TENS_OFF_SHARD_SLOT]
    mov dword ptr [rsp+0B8h], eax

    lea rcx, [rsp+0A0h]
    call FabricSha256Begin
    test eax, eax
    jz  fth_err_io
    mov r12, qword ptr [rsp+0A0h]   ; hHash

fth_loop:
    test r14, r14
    jz  fth_finish

    mov rbx, FABRIC_TENSOR_IO_CHUNK
    cmp r14, rbx
    jae fth_chunk_ok
    mov rbx, r14
fth_chunk_ok:

    mov rax, qword ptr [rsp+0A8h]
    and eax, 7
    mov edi, eax                    ; page_id

    mov ecx, edi
    mov edx, dword ptr [rsp+0B8h]
    mov r8, r15
    mov r9d, ebx
    call FabricPageAcquire
    test rax, rax
    jz  fth_abort_io
    mov rsi, rax                    ; page_ptr

    mov rcx, r12                    ; hHash
    mov rdx, rsi                    ; page_ptr
    mov r8d, ebx                    ; chunk_len
    call FabricSha256Update
    mov r13d, eax                   ; save update ok

    mov ecx, edi
    call FabricPageRelease
    mov ecx, edi
    call FabricPageEvict

    test r13d, r13d
    jz  fth_abort_io

    add r15, rbx
    sub r14, rbx
    inc qword ptr [rsp+0A8h]
    jmp fth_loop

fth_finish:
    mov rcx, r12
    mov rdx, qword ptr [rsp+0B0h]
    call FabricSha256Finish
    test eax, eax
    jz  fth_err_io

    mov eax, FABRIC_STATUS_OK
    jmp fth_ret

fth_abort_io:
    mov rcx, r12
    call FabricSha256Abort
fth_err_io:
    mov eax, FABRIC_STATUS_ERR_IO
    jmp fth_ret
fth_err_invalid:
    mov eax, FABRIC_STATUS_ERR_INVALID
fth_ret:
    add rsp, 0C0h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricTensorHashSHA256 ENDP

; ============================================================================
; int FabricTensorReadLogical(uint64_t logical_offset, void* dst_buf,
;                             uint64_t length, uint64_t* bytes_read_out)
; Reads across the 3,200 GiB logical address space through Fabric paging,
; automatically splitting at page and shard/extent boundaries.
; Returns FABRIC_STATUS_OK (0), ERR_UNMAPPED (4), ERR_INVALID (1), or ERR_IO (3).
;
; Entry RSP = 8 mod 16. 7 pushes (56B) + 60h (96B) -> RSP = 0 mod 16.
;   [rsp+20h] shard_slot (DWORD)
;   [rsp+28h] shard_offset (QWORD)
;   [rsp+30h] total_read (QWORD)
;   [rsp+38h] chunk_idx (QWORD)
;   [rsp+40h] saved bytes_read_out (QWORD)
; ============================================================================
FabricTensorReadLogical PROC FRAME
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
    sub rsp, 60h
    .allocstack 60h
    .endprolog

    mov r12, rcx                    ; cur_logical
    mov r13, rdx                    ; dst_buf
    mov r14, r8                     ; remaining
    mov qword ptr [rsp+40h], r9     ; bytes_read_out
    mov qword ptr [rsp+30h], 0      ; total_read
    mov qword ptr [rsp+38h], 0      ; chunk_idx

    test r14, r14
    jz  ftrl_ok
    test r13, r13
    jz  ftrl_err_invalid

    ; Bounds check against 3,200 GiB capacity
    mov rax, r12
    add rax, r14
    jc  ftrl_err_invalid
    mov rcx, FABRIC_CAPACITY_BYTES
    cmp rax, rcx
    ja  ftrl_err_invalid

ftrl_loop:
    test r14, r14
    jz  ftrl_ok

    mov rbx, FABRIC_TENSOR_IO_CHUNK
    cmp r14, rbx
    jae ftrl_resolve
    mov rbx, r14

ftrl_resolve:
    ; Resolve [cur_logical, cur_logical + step) -> (shard_slot, shard_offset)
    mov rcx, r12
    mov rdx, rbx
    lea r8, [rsp+20h]
    lea r9, [rsp+28h]
    call FabricResolveLogical
    cmp eax, FABRIC_STATUS_OK
    je  ftrl_acquire

    cmp eax, FABRIC_STATUS_ERR_UNMAPPED
    jne ftrl_ret_err

    ; Span may cross an extent/shard boundary; halve step down to 1 to find boundary
    cmp rbx, 1
    jbe ftrl_err_unmapped
    shr rbx, 1
    jmp ftrl_resolve

ftrl_acquire:
    mov rax, qword ptr [rsp+38h]
    and eax, 7
    mov edi, eax                    ; page_id

    mov ecx, edi
    mov edx, dword ptr [rsp+20h]    ; shard_slot
    mov r8, qword ptr [rsp+28h]     ; shard_offset
    mov r9d, ebx                    ; step
    call FabricPageAcquire
    test rax, rax
    jz  ftrl_err_io

    mov rsi, rax
    push rdi
    mov rdi, r13
    mov rcx, rbx
    cld
    rep movsb
    pop rdi

    mov ecx, edi
    call FabricPageRelease
    mov ecx, edi
    call FabricPageEvict

    add r12, rbx
    add r13, rbx
    sub r14, rbx
    add qword ptr [rsp+30h], rbx
    inc qword ptr [rsp+38h]
    jmp ftrl_loop

ftrl_ok:
    mov rax, qword ptr [rsp+40h]
    test rax, rax
    jz  ftrl_ret_ok
    mov rcx, qword ptr [rsp+30h]
    mov qword ptr [rax], rcx
ftrl_ret_ok:
    mov eax, FABRIC_STATUS_OK
    jmp ftrl_ret

ftrl_err_invalid:
    mov eax, FABRIC_STATUS_ERR_INVALID
    jmp ftrl_ret
ftrl_err_unmapped:
    mov eax, FABRIC_STATUS_ERR_UNMAPPED
    jmp ftrl_ret
ftrl_err_io:
    mov eax, FABRIC_STATUS_ERR_IO
    jmp ftrl_ret
ftrl_ret_err:
ftrl_ret:
    add rsp, 60h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricTensorReadLogical ENDP

END

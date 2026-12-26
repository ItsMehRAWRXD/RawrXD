; ============================================================================
; fabric_manifest.asm — Persistent Binary Manifest V1/V2 (Native x64 MASM)
; ============================================================================
; Preserves V1 in-memory validator (FabricManifestValidate, FabricManifestGetTensor)
; and adds V2 persistent binary manifest save/load with:
;   - Content SHA-256 shard identity (path kept only as location metadata)
;   - Full tensor directory persistence (128-byte TENSOR_RECORDs)
;   - Trailing 32-byte CNG SHA-256 manifest integrity digest (tamper-evident)
;   - FlushFileBuffers durability before close
;   - Zero CRT dependencies (kernel32.lib + bcrypt.lib via fabric_integrity)
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE fabric_constants.inc
INCLUDE fabric_layout.inc

EXTERN CreateFileW:PROC
EXTERN GetFileSizeEx:PROC
EXTERN ReadFile:PROC
EXTERN WriteFile:PROC
EXTERN FlushFileBuffers:PROC
EXTERN CloseHandle:PROC
EXTERN VirtualAlloc:PROC
EXTERN VirtualFree:PROC
EXTERN FabricComputeSHA256:PROC
EXTERN FabricTensorIndexGet:PROC
EXTERN FabricTensorIndexQueryStats:PROC

includelib kernel32.lib

PUBLIC FabricManifestValidate
PUBLIC FabricManifestGetTensor
PUBLIC FabricManifestValidateV2
PUBLIC FabricManifestSaveW
PUBLIC FabricManifestLoadW

; V1 Constants (preserved)
MF_MAGIC            EQU 3130424146574152h ; "RAWFAB01" little-endian
MF_VERSION          EQU 1
MF_HEADER_SIZE      EQU 64
MF_RECORD_SIZE      EQU 64
MF_HASH_SIZE        EQU 32
MF_MAX_TENSORS      EQU 1000000

MFH_MAGIC           EQU 0
MFH_VERSION         EQU 8
MFH_HEADER_SIZE     EQU 12
MFH_RECORD_SIZE     EQU 16
MFH_TENSOR_COUNT    EQU 20
MFH_CAPACITY        EQU 24
MFH_RECORDS_OFFSET  EQU 32
MFH_MANIFEST_BYTES  EQU 40

MFT_ID              EQU 0
MFT_LOGICAL_OFFSET  EQU 8
MFT_LENGTH          EQU 16
MFT_SHARD_ID        EQU 24
MFT_DTYPE           EQU 28
MFT_SHARD_OFFSET    EQU 32
MFT_FLAGS           EQU 40
MFT_HASH_OFFSET     EQU 48
MFT_HASH_LENGTH     EQU 56

.code

; ============================================================================
; V1: FabricManifestValidate(const void* base, uint64_t bytes) -> 1 valid, 0 invalid
; ============================================================================
FabricManifestValidate PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    mov rbx, rcx
    mov rsi, rdx

    test rbx, rbx
    jz mfv_fail
    cmp rsi, MF_HEADER_SIZE
    jb mfv_fail

    mov rax, qword ptr [rbx+MFH_MAGIC]
    mov rdx, MF_MAGIC
    cmp rax, rdx
    jne mfv_fail
    cmp dword ptr [rbx+MFH_VERSION], MF_VERSION
    jne mfv_fail
    cmp dword ptr [rbx+MFH_HEADER_SIZE], MF_HEADER_SIZE
    jne mfv_fail
    cmp dword ptr [rbx+MFH_RECORD_SIZE], MF_RECORD_SIZE
    jne mfv_fail

    mov eax, dword ptr [rbx+MFH_TENSOR_COUNT]
    test eax, eax
    jz mfv_fail
    cmp eax, MF_MAX_TENSORS
    ja mfv_fail
    mov edi, eax

    mov rax, qword ptr [rbx+MFH_CAPACITY]
    test rax, rax
    jz mfv_fail
    mov rdx, FABRIC_CAPACITY
    cmp rax, rdx
    ja mfv_fail

    mov rax, qword ptr [rbx+MFH_MANIFEST_BYTES]
    cmp rax, MF_HEADER_SIZE
    jb mfv_fail
    cmp rax, rsi
    ja mfv_fail
    mov qword ptr [rsp+20h], rax

    mov rax, qword ptr [rbx+MFH_RECORDS_OFFSET]
    cmp rax, MF_HEADER_SIZE
    jb mfv_fail

    mov ecx, edi
    imul rcx, MF_RECORD_SIZE
    jo mfv_fail
    mov r8, rax
    add r8, rcx
    jc mfv_fail
    cmp r8, qword ptr [rsp+20h]
    ja mfv_fail

    xor esi, esi
    mov rax, qword ptr [rbx+MFH_RECORDS_OFFSET]
    add rax, rbx
    jc mfv_fail
    mov qword ptr [rsp+18h], rax

mfv_loop:
    cmp esi, edi
    jae mfv_success

    mov rax, qword ptr [rsp+18h]
    mov rcx, rsi
    imul rcx, MF_RECORD_SIZE
    add rax, rcx
    jc mfv_fail
    mov rdx, rax

    cmp qword ptr [rdx+MFT_ID], 0
    je mfv_fail
    mov rax, qword ptr [rdx+MFT_LENGTH]
    test rax, rax
    jz mfv_fail
    mov rcx, qword ptr [rdx+MFT_LOGICAL_OFFSET]
    mov r8, FABRIC_CAPACITY
    cmp rcx, r8
    ja mfv_fail
    sub r8, rcx
    cmp rax, r8
    ja mfv_fail

    mov eax, dword ptr [rdx+MFT_HASH_LENGTH]
    test eax, eax
    jz mfv_next
    cmp eax, MF_HASH_SIZE
    jne mfv_fail
    mov rcx, qword ptr [rdx+MFT_HASH_OFFSET]
    mov r8, qword ptr [rsp+20h]
    cmp rcx, r8
    ja mfv_fail
    sub r8, rcx
    cmp rax, r8
    ja mfv_fail

mfv_next:
    inc esi
    jmp mfv_loop

mfv_success:
    mov eax, 1
    jmp mfv_exit
mfv_fail:
    xor eax, eax
mfv_exit:
    add rsp, 28h
    pop rdi
    pop rsi
    pop rbx
    ret
FabricManifestValidate ENDP

; ============================================================================
; V1: FabricManifestGetTensor(const void* base, uint64_t idx, void* out64) -> 1 ok, 0 fail
; ============================================================================
FabricManifestGetTensor PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    mov rbx, rcx
    test rbx, rbx
    jz mgt_fail
    test r8, r8
    jz mgt_fail
    mov eax, dword ptr [rbx+MFH_TENSOR_COUNT]
    cmp rdx, rax
    jae mgt_fail

    mov rax, qword ptr [rbx+MFH_RECORDS_OFFSET]
    add rax, rbx
    jc mgt_fail
    mov rcx, rdx
    imul rcx, MF_RECORD_SIZE
    add rax, rcx
    jc mgt_fail

    mov rdx, rax
    mov rcx, r8
    mov r9d, 8
mgt_copy:
    mov rax, qword ptr [rdx]
    mov qword ptr [rcx], rax
    add rdx, 8
    add rcx, 8
    dec r9d
    jnz mgt_copy

    mov eax, 1
    jmp mgt_exit
mgt_fail:
    xor eax, eax
mgt_exit:
    add rsp, 28h
    pop rbx
    ret
FabricManifestGetTensor ENDP

; ============================================================================
; V2: int FabricManifestValidateV2(const void* buf, uint64_t buf_len) -> 1 valid, 0 invalid
; Validates header, exact payload_bytes + 32 == buf_len, capacity <= 3200 GiB,
; and trailing 32-byte CNG SHA-256 digest (constant-time compare).
; Entry RSP: 8 mod 16. 3 pushes (24B) + 40h (64B) = 88B -> RSP 0 mod 16.
; ============================================================================
FabricManifestValidateV2 PROC FRAME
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
    jz  mfv2_fail
    cmp rdx, MF2_HEADER_SIZE + SHA256_DIGEST_SIZE
    jb  mfv2_fail

    mov rbx, rcx                    ; buf
    mov rsi, rdx                    ; buf_len

    mov rax, MF2_MAGIC
    cmp qword ptr [rbx + MF2H_OFF_MAGIC], rax
    jne mfv2_fail
    cmp dword ptr [rbx + MF2H_OFF_VERSION], MF2_VERSION
    jne mfv2_fail

    mov rax, FABRIC_CAPACITY_BYTES
    cmp qword ptr [rbx + MF2H_OFF_CAPACITY], rax
    ja  mfv2_fail
    cmp qword ptr [rbx + MF2H_OFF_CAPACITY], 0
    je  mfv2_fail

    mov eax, dword ptr [rbx + MF2H_OFF_SHARD_COUNT]
    cmp eax, FABRIC_MAX_SHARDS
    ja  mfv2_fail
    mov ecx, dword ptr [rbx + MF2H_OFF_TENSOR_COUNT]
    cmp ecx, FABRIC_MAX_TENSORS
    ja  mfv2_fail

    ; expected payload_bytes = 64 + shard_count*128 + tensor_count*128
    shl rax, 7
    shl rcx, 7
    add rax, rcx
    jc  mfv2_fail
    add rax, MF2_HEADER_SIZE
    jc  mfv2_fail

    cmp rax, qword ptr [rbx + MF2H_OFF_PAYLOAD_BYTES]
    jne mfv2_fail

    mov rdi, rax                    ; payload_bytes
    add rax, SHA256_DIGEST_SIZE
    jc  mfv2_fail
    cmp rax, rsi
    jne mfv2_fail

    ; Compute SHA-256 over [rbx .. rbx + payload_bytes - 1] into [rsp+20h..+3Fh]
    mov rcx, rbx
    mov edx, edi                    ; payload_bytes (< 16 MB for 65536 tensors)
    lea r8, [rsp+20h]
    call FabricComputeSHA256
    test eax, eax
    jz  mfv2_fail

    ; Constant-time compare computed digest vs trailing 32 bytes at rbx + payload_bytes
    lea rsi, [rsp+20h]
    mov rdi, rbx
    add rdi, qword ptr [rbx + MF2H_OFF_PAYLOAD_BYTES]
    xor ecx, ecx
    xor edx, edx
mfv2_cmp:
    cmp ecx, SHA256_DIGEST_SIZE
    jae mfv2_cmp_done
    movzx eax, byte ptr [rsi + rcx]
    movzx r8d, byte ptr [rdi + rcx]
    xor eax, r8d
    or  edx, eax
    inc ecx
    jmp mfv2_cmp

mfv2_cmp_done:
    test edx, edx
    jnz mfv2_fail

    mov eax, 1
    add rsp, 40h
    pop rdi
    pop rsi
    pop rbx
    ret

mfv2_fail:
    xor eax, eax
    add rsp, 40h
    pop rdi
    pop rsi
    pop rbx
    ret
FabricManifestValidateV2 ENDP

; ============================================================================
; V2: int FabricManifestSaveW(const wchar_t* path_w, const void* shard_entries,
;                             uint32_t shard_count, uint64_t total_source_bytes)
; Persists Manifest V2 with shard content SHA-256s + all indexed TENSOR_RECORDs
; + trailing 32-byte CNG SHA-256 digest, flushed via FlushFileBuffers.
; Returns FABRIC_STATUS_OK (0) or error code.
; Entry RSP: 8 mod 16. 7 pushes (56B) + 70h (112B) = 168B? Wait:
; 7 pushes = 56B -> RSP = 0 mod 16! So sub rsp, 70h -> RSP = 0 mod 16!
; ============================================================================
FabricManifestSaveW PROC FRAME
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
    sub rsp, 70h
    .allocstack 70h
    .endprolog

    test rcx, rcx
    jz  mfs_err_invalid
    cmp r8d, FABRIC_MAX_SHARDS
    ja  mfs_err_invalid
    test r8d, r8d
    jz  mfs_shards_ok
    test rdx, rdx
    jz  mfs_err_invalid
mfs_shards_ok:

    mov r12, rcx                    ; path_w
    mov r13, rdx                    ; shard_entries
    mov r14d, r8d                   ; shard_count
    mov r15, r9                     ; total_source_bytes

    ; Query tensor index stats into [rsp+40h], [rsp+48h], [rsp+50h]
    lea rcx, [rsp+40h]              ; tensor_count
    lea rdx, [rsp+48h]              ; total_encoded_bytes
    lea r8, [rsp+50h]               ; total_elements
    call FabricTensorIndexQueryStats

    mov rax, qword ptr [rsp+40h]    ; tensor_count
    cmp rax, FABRIC_MAX_TENSORS
    ja  mfs_err_invalid

    ; payload_bytes = 64 + shard_count*128 + tensor_count*128
    mov rbx, r14
    shl rbx, 7
    mov rcx, rax
    shl rcx, 7
    add rbx, rcx
    add rbx, MF2_HEADER_SIZE        ; rbx = payload_bytes
    mov qword ptr [rsp+58h], rbx

    ; total_bytes = payload_bytes + 32
    lea rdx, [rbx + SHA256_DIGEST_SIZE]
    mov qword ptr [rsp+60h], rdx    ; total_bytes

    xor ecx, ecx
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  mfs_err_oom
    mov rsi, rax                    ; rsi = manifest buffer

    ; Populate MANIFEST_V2_HEADER
    mov rax, MF2_MAGIC
    mov qword ptr [rsi + MF2H_OFF_MAGIC], rax
    mov dword ptr [rsi + MF2H_OFF_VERSION], MF2_VERSION
    mov dword ptr [rsi + MF2H_OFF_FLAGS], 0
    mov dword ptr [rsi + MF2H_OFF_SHARD_COUNT], r14d
    mov eax, dword ptr [rsp+40h]
    mov dword ptr [rsi + MF2H_OFF_TENSOR_COUNT], eax
    mov rax, FABRIC_CAPACITY_BYTES
    mov qword ptr [rsi + MF2H_OFF_CAPACITY], rax
    mov qword ptr [rsi + MF2H_OFF_TOTAL_SOURCE_BYTES], r15
    mov rax, qword ptr [rsp+48h]
    mov qword ptr [rsi + MF2H_OFF_TOTAL_ENCODED_BYTES], rax
    mov rax, qword ptr [rsp+50h]
    mov qword ptr [rsi + MF2H_OFF_TOTAL_ELEMENTS], rax
    mov qword ptr [rsi + MF2H_OFF_PAYLOAD_BYTES], rbx

    ; Copy shard_entries (shard_count * 128 bytes) at rsi + 64
    lea rdi, [rsi + MF2_HEADER_SIZE]
    test r14d, r14d
    jz  mfs_copy_tensors
    push rsi
    mov rsi, r13
    mov rcx, r14
    shl rcx, 4                      ; * 16 QWORDs (128 bytes each)
    cld
    rep movsq
    pop rsi

mfs_copy_tensors:
    ; Populate tensor_count * 128-byte records via FabricTensorIndexGet
    xor ebx, ebx
    mov r15d, dword ptr [rsp+40h]   ; tensor_count
mfs_t_loop:
    cmp ebx, r15d
    jae mfs_hash
    mov ecx, ebx
    mov rdx, rdi
    call FabricTensorIndexGet
    test eax, eax
    jz  mfs_free_err_io
    add rdi, TENSOR_RECORD_SIZE
    inc ebx
    jmp mfs_t_loop

mfs_hash:
    ; Compute SHA-256 over [rsi .. rsi + payload_bytes - 1] into [rdi .. rdi + 31]
    mov rcx, rsi
    mov rdx, qword ptr [rsp+58h]    ; payload_bytes
    mov r8, rdi                     ; trailing 32 bytes
    call FabricComputeSHA256
    test eax, eax
    jz  mfs_free_err_io

    ; CreateFileW(path_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL)
    mov rcx, r12
    mov edx, GENERIC_WRITE
    xor r8d, r8d
    xor r9d, r9d
    mov dword ptr [rsp+20h], CREATE_ALWAYS
    mov dword ptr [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp+30h], 0
    call CreateFileW
    cmp rax, INVALID_HANDLE_VALUE
    je  mfs_free_err_io
    mov rbx, rax                    ; hFile

    ; WriteFile(hFile, rsi, total_bytes, &written, NULL)
    mov dword ptr [rsp+38h], 0
    mov rcx, rbx
    mov rdx, rsi
    mov r8, qword ptr [rsp+60h]     ; total_bytes
    lea r9, [rsp+38h]
    mov qword ptr [rsp+20h], 0
    call WriteFile
    test eax, eax
    jz  mfs_close_err_io

    mov eax, dword ptr [rsp+38h]
    cmp rax, qword ptr [rsp+60h]
    jne mfs_close_err_io

    ; FlushFileBuffers(hFile)
    mov rcx, rbx
    call FlushFileBuffers
    test eax, eax
    jz  mfs_close_err_io

    mov rcx, rbx
    call CloseHandle

    mov rcx, rsi
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree

    mov eax, FABRIC_STATUS_OK
    jmp mfs_ret

mfs_close_err_io:
    mov rcx, rbx
    call CloseHandle
mfs_free_err_io:
    mov rcx, rsi
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov eax, FABRIC_STATUS_ERR_IO
    jmp mfs_ret

mfs_err_invalid:
    mov eax, FABRIC_STATUS_ERR_INVALID
    jmp mfs_ret
mfs_err_oom:
    mov eax, FABRIC_STATUS_ERR_OOM
mfs_ret:
    add rsp, 70h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricManifestSaveW ENDP

; ============================================================================
; V2: int FabricManifestLoadW(const wchar_t* path_w, void* header_out_64b,
;                             void* shards_out, uint32_t max_shards,
;                             void* tensors_out, uint32_t max_tensors)
; Loads Manifest V2 from disk, validates structure + trailing CNG SHA-256,
; and copies header / shards / tensors into caller buffers.
; Returns FABRIC_STATUS_OK (0), ERR_IO (3), ERR_CORRUPT (9), or ERR_INVALID (1).
;
; Stack args on entry (before pushes):
;   5th arg (tensors_out) at [entry_rsp + 28h]
;   6th arg (max_tensors) at [entry_rsp + 30h]
; After 7 pushes (56B = 38h) + sub rsp, 60h = 98h:
;   5th arg = [rsp + 98h + 28h] = [rsp + 0C0h]
;   6th arg = [rsp + 98h + 30h] = [rsp + 0C8h]
; Alignment: entry 8 mod 16 + 7 pushes (56B -> 0 mod 16) + 60h -> 0 mod 16!
; ============================================================================
FabricManifestLoadW PROC FRAME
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

    test rcx, rcx
    jz  mfl_err_invalid

    mov r12, rdx                    ; header_out_64b
    mov r13, r8                     ; shards_out
    mov r14d, r9d                   ; max_shards

    ; Open file for read
    mov edx, GENERIC_READ
    mov r8d, FILE_SHARE_READ
    xor r9d, r9d
    mov dword ptr [rsp+20h], OPEN_EXISTING
    mov dword ptr [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov qword ptr [rsp+30h], 0
    call CreateFileW
    cmp rax, INVALID_HANDLE_VALUE
    je  mfl_err_io
    mov rbx, rax                    ; hFile

    mov rcx, rbx
    lea rdx, [rsp+40h]              ; file_size
    call GetFileSizeEx
    test eax, eax
    jz  mfl_close_err_io

    mov r15, qword ptr [rsp+40h]    ; file_size
    cmp r15, MF2_HEADER_SIZE + SHA256_DIGEST_SIZE
    jb  mfl_close_err_corrupt
    cmp r15, 67108864               ; 64 MiB sanity cap
    ja  mfl_close_err_corrupt

    xor ecx, ecx
    mov rdx, r15
    mov r8d, MEM_COMMIT or MEM_RESERVE
    mov r9d, PAGE_READWRITE
    call VirtualAlloc
    test rax, rax
    jz  mfl_close_err_oom
    mov rsi, rax                    ; buf

    mov dword ptr [rsp+48h], 0
    mov rcx, rbx
    mov rdx, rsi
    mov r8d, r15d
    lea r9, [rsp+48h]
    mov qword ptr [rsp+20h], 0
    call ReadFile
    mov edi, eax                    ; read ok?
    mov rcx, rbx
    call CloseHandle

    test edi, edi
    jz  mfl_free_err_io
    mov eax, dword ptr [rsp+48h]
    cmp rax, r15
    jne mfl_free_err_io

    ; Validate V2 structure + SHA-256
    mov rcx, rsi
    mov rdx, r15
    call FabricManifestValidateV2
    test eax, eax
    jz  mfl_free_err_corrupt

    ; Copy header if requested
    test r12, r12
    jz  mfl_shards
    push rsi
    mov rdi, r12
    mov ecx, MF2_HEADER_SIZE / 8
    cld
    rep movsq
    pop rsi

mfl_shards:
    mov eax, dword ptr [rsi + MF2H_OFF_SHARD_COUNT]
    test r13, r13
    jz  mfl_tensors
    cmp eax, r14d
    ja  mfl_free_err_invalid
    test eax, eax
    jz  mfl_tensors
    push rsi
    add rsi, MF2_HEADER_SIZE
    mov rdi, r13
    mov rcx, rax
    shl rcx, 4                      ; * 16 QWORDs
    cld
    rep movsq
    pop rsi

mfl_tensors:
    mov rdx, qword ptr [rsp+0C0h]   ; 5th arg: tensors_out
    mov r8d, dword ptr [rsp+0C8h]   ; 6th arg: max_tensors
    test rdx, rdx
    jz  mfl_ok
    mov eax, dword ptr [rsi + MF2H_OFF_TENSOR_COUNT]
    cmp eax, r8d
    ja  mfl_free_err_invalid
    test eax, eax
    jz  mfl_ok
    mov ecx, dword ptr [rsi + MF2H_OFF_SHARD_COUNT]
    shl rcx, 7
    add rcx, MF2_HEADER_SIZE
    push rsi
    add rsi, rcx
    mov rdi, rdx
    mov rcx, rax
    shl rcx, 4                      ; * 16 QWORDs
    cld
    rep movsq
    pop rsi

mfl_ok:
    mov rcx, rsi
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov eax, FABRIC_STATUS_OK
    jmp mfl_ret

mfl_close_err_io:
    mov rcx, rbx
    call CloseHandle
    jmp mfl_err_io
mfl_close_err_corrupt:
    mov rcx, rbx
    call CloseHandle
    mov eax, FABRIC_STATUS_ERR_CORRUPT
    jmp mfl_ret
mfl_close_err_oom:
    mov rcx, rbx
    call CloseHandle
    mov eax, FABRIC_STATUS_ERR_OOM
    jmp mfl_ret

mfl_free_err_io:
    mov ebx, FABRIC_STATUS_ERR_IO
    jmp mfl_free_fail
mfl_free_err_corrupt:
    mov ebx, FABRIC_STATUS_ERR_CORRUPT
    jmp mfl_free_fail
mfl_free_err_invalid:
    mov ebx, FABRIC_STATUS_ERR_INVALID
mfl_free_fail:
    mov rcx, rsi
    xor edx, edx
    mov r8d, MEM_RELEASE
    call VirtualFree
    mov eax, ebx
    jmp mfl_ret

mfl_err_invalid:
    mov eax, FABRIC_STATUS_ERR_INVALID
    jmp mfl_ret
mfl_err_io:
    mov eax, FABRIC_STATUS_ERR_IO
mfl_ret:
    add rsp, 60h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
FabricManifestLoadW ENDP

END

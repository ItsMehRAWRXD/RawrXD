; ============================================================================
; RawrXD Fabric Manifest — Version 1
; Target: Windows x64 / MASM ml64
;
; Binary manifest:
;   Header: 64 bytes
;   Tensor descriptor: 64 bytes
;   SHA-256 digest: optional, 32 bytes
;
; All offsets and lengths are unsigned 64-bit values.
; Manifest byte order: little-endian.
;
; Public:
;   FabricManifestValidate
;   FabricManifestGetTensor
; ============================================================================

option casemap:none

PUBLIC FabricManifestValidate
PUBLIC FabricManifestGetTensor

; ---------------------------------------------------------------------------
; Constants
; ---------------------------------------------------------------------------

MF_MAGIC            EQU 3130424146574152h ; "RAWFAB01" little-endian
MF_VERSION          EQU 1
MF_HEADER_SIZE      EQU 64
MF_RECORD_SIZE      EQU 64
MF_HASH_SIZE        EQU 32
MF_MAX_TENSORS      EQU 1000000
FABRIC_CAPACITY     EQU 0000032000000000h ; 3,435,973,836,800 bytes

; Header offsets
MFH_MAGIC           EQU 0
MFH_VERSION         EQU 8
MFH_HEADER_SIZE     EQU 12
MFH_RECORD_SIZE     EQU 16
MFH_TENSOR_COUNT    EQU 20
MFH_CAPACITY        EQU 24
MFH_RECORDS_OFFSET  EQU 32
MFH_MANIFEST_BYTES  EQU 40

; Tensor descriptor offsets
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
; FabricManifestValidate
;
; RCX = manifest base pointer
; RDX = available buffer bytes
;
; EAX:
;   1 = valid
;   0 = invalid
;
; Validates:
;   magic/version/record layout
;   header and descriptor array bounds
;   maximum descriptor count
;   logical capacity <= 3,200 GiB
;   tensor logical ranges
;   digest bounds
;
; Does NOT validate shard file existence or physical shard bounds.
; Those checks belong to shard-table initialization.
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

    ; Compute count * record_size with overflow detection.
    mov ecx, edi
    imul rcx, MF_RECORD_SIZE
    jo mfv_fail

    ; Validate records_offset + records_bytes does not overflow.
    mov r8, rax          ; r8 = records_offset
    add r8, rcx          ; r8 = records_offset + count * record_size
    jc mfv_fail          ; carry = overflow

    cmp r8, qword ptr [rsp+20h]
    ja mfv_fail

    ; RDI = descriptor count, RSI = loop index (reused).
    xor esi, esi

    mov rax, qword ptr [rbx+MFH_RECORDS_OFFSET]
    add rax, rbx
    jc mfv_fail
    mov qword ptr [rsp+18h], rax   ; base pointer to descriptor array

mfv_loop:
    cmp esi, edi
    jae mfv_success

    mov rax, qword ptr [rsp+18h]
    mov rcx, rsi
    imul rcx, MF_RECORD_SIZE
    add rax, rcx
    jc mfv_fail

    mov rdx, rax   ; rdx = descriptor pointer

    ; Tensor ID must be nonzero.
    cmp qword ptr [rdx+MFT_ID], 0
    je mfv_fail

    ; Tensor length must be nonzero.
    mov rax, qword ptr [rdx+MFT_LENGTH]
    test rax, rax
    jz mfv_fail

    ; logical_offset <= capacity
    mov rcx, qword ptr [rdx+MFT_LOGICAL_OFFSET]
    mov r8, FABRIC_CAPACITY
    cmp rcx, r8
    ja mfv_fail

    ; length <= capacity - logical_offset
    sub r8, rcx
    cmp rax, r8
    ja mfv_fail

    ; Optional digest must be either absent or exactly 32 bytes.
    mov rax, qword ptr [rdx+MFT_HASH_LENGTH]
    mov eax, eax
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
; FabricManifestGetTensor
;
; RCX = manifest base pointer
; RDX = descriptor index (zero-based)
; R8  = output pointer to 64-byte descriptor copy
;
; EAX = 1 success, 0 failure
;
; Caller must validate the manifest first and keep it immutable while
; accessing descriptors.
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

    ; Compute descriptor address with overflow check.
    mov rax, qword ptr [rbx+MFH_RECORDS_OFFSET]
    add rax, rbx
    jc mgt_fail

    mov rcx, rdx
    imul rcx, MF_RECORD_SIZE
    add rax, rcx
    jc mgt_fail

    mov rdx, rax   ; rdx = descriptor pointer
    mov rcx, r8    ; rcx = output pointer

    ; Copy exactly 64 bytes (8 QWORDs).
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

END

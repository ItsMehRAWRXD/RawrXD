; ============================================================================
; nu_combiner_resolver.asm -- NU Combiner V1 Resolver (NEW-DEFINED, x64 MASM)
; ============================================================================
; Maps GGUF shards into Fabric's 3,200 GiB logical address space and resolves
; tensor names and logical byte intervals fail-closed over Fabric APIs.
; Unbacked ranges remain explicitly FABRIC_STATUS_ERR_UNMAPPED (4).
; Zero CRT / Qt / Python dependencies.
; ============================================================================
OPTION CASEMAP:NONE

INCLUDE ..\fabric\fabric_constants.inc
INCLUDE ..\fabric\fabric_layout.inc
INCLUDE nu_combiner_contract.inc

EXTERN FabricShardTableInit:PROC
EXTERN FabricShardTableOpen:PROC
EXTERN FabricShardTableGetSize:PROC
EXTERN FabricShardTableShutdown:PROC
EXTERN FabricIntegrityInit:PROC
EXTERN FabricIntegrityShutdown:PROC
EXTERN FabricAllocInit:PROC
EXTERN FabricAllocShutdown:PROC
EXTERN FabricPageTableInit:PROC
EXTERN FabricPageTableShutdown:PROC
EXTERN FabricSpaceInit:PROC
EXTERN FabricMapExtent:PROC
EXTERN FabricResolveLogical:PROC
EXTERN FabricSpaceShutdown:PROC
EXTERN FabricTensorIndexInit:PROC
EXTERN FabricGgufScanShard:PROC
EXTERN FabricTensorIndexFindByName:PROC
EXTERN FabricTensorIndexGet:PROC
EXTERN FabricTensorIndexShutdown:PROC

PUBLIC NuCombinerInit
PUBLIC NuCombinerShutdown
PUBLIC NuCombinerRegisterShardW
PUBLIC NuCombinerResolveTensorByName
PUBLIC NuCombinerResolveLogical
PUBLIC g_NuShardLogicalBase
PUBLIC g_NuShardMappedFlag

.data?
ALIGN 16
g_NuShardLogicalBase    QWORD FABRIC_MAX_SHARDS DUP(?)
g_NuShardMappedFlag     DWORD FABRIC_MAX_SHARDS DUP(?)

.code

; ============================================================================
; int NuCombinerInit(uint64_t ram_budget_bytes, uint32_t max_pages, uint32_t max_tensors)
; Returns FABRIC_STATUS_OK (0) or nonzero error.
; Entry RSP = 8 mod 16. 3 pushes (24B) + 20h (32B) = 56B -> RSP 0 mod 16.
; ============================================================================
NuCombinerInit PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    mov     rbx, rcx                ; ram_budget_bytes
    mov     esi, edx                ; max_pages
    mov     edi, r8d                ; max_tensors

    test    rbx, rbx
    jz      nci_inv
    test    esi, esi
    jz      nci_inv
    test    edi, edi
    jz      nci_inv

    ; Clear shard logical-base table
    lea     r9, [g_NuShardLogicalBase]
    lea     r10, [g_NuShardMappedFlag]
    xor     ecx, ecx
nci_clr:
    mov     qword ptr [r9 + rcx*8], 0
    mov     dword ptr [r10 + rcx*4], 0
    inc     ecx
    cmp     ecx, FABRIC_MAX_SHARDS
    jb      nci_clr

    call    FabricShardTableInit
    call    FabricIntegrityInit
    test    eax, eax
    jnz     nci_done

    mov     rcx, rbx
    call    FabricAllocInit
    test    eax, eax
    jnz     nci_done

    mov     ecx, esi
    xor     edx, edx
    call    FabricPageTableInit
    test    eax, eax
    jnz     nci_done

    call    FabricSpaceInit
    test    eax, eax
    jnz     nci_done

    mov     ecx, edi
    call    FabricTensorIndexInit
    jmp     nci_done

nci_inv:
    mov     eax, FABRIC_STATUS_ERR_INVALID

nci_done:
    add     rsp, 20h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
NuCombinerInit ENDP

; ============================================================================
; int NuCombinerShutdown(void) -> FABRIC_STATUS_OK (0)
; Entry RSP = 8 mod 16. sub rsp, 28h -> RSP 0 mod 16.
; ============================================================================
NuCombinerShutdown PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog

    call    FabricTensorIndexShutdown
    call    FabricSpaceShutdown
    call    FabricPageTableShutdown
    call    FabricAllocShutdown
    call    FabricIntegrityShutdown
    call    FabricShardTableShutdown

    lea     r9, [g_NuShardLogicalBase]
    lea     r10, [g_NuShardMappedFlag]
    xor     ecx, ecx
ncs_clr:
    mov     qword ptr [r9 + rcx*8], 0
    mov     dword ptr [r10 + rcx*4], 0
    inc     ecx
    cmp     ecx, FABRIC_MAX_SHARDS
    jb      ncs_clr

    xor     eax, eax
    add     rsp, 28h
    ret
NuCombinerShutdown ENDP

; ============================================================================
; int NuCombinerRegisterShardW(const wchar_t* path_utf16, uint64_t logical_base,
;                              uint32_t* shard_slot_out, SHARD_SCAN_STATS* stats_out)
; Opens shard, scans GGUF tensors, maps full file size at logical_base in the
; 3,200 GiB logical address space. Fails closed on overlap or bounds error.
; Entry RSP = 8 mod 16. 5 pushes (40B) + 20h (32B) = 72B -> RSP 0 mod 16.
; ============================================================================
NuCombinerRegisterShardW PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    sub     rsp, 30h
    .allocstack 30h
    .endprolog

    test    rcx, rcx
    jz      ncrs_inv
    test    r9, r9
    jz      ncrs_inv

    mov     rsi, rcx                ; path_utf16
    mov     r12, rdx                ; logical_base
    mov     rdi, r8                 ; shard_slot_out (optional)
    mov     r13, r9                 ; stats_out

    ; Open shard
    mov     rcx, rsi
    call    FabricShardTableOpen
    cmp     rax, -1
    je      ncrs_io
    mov     ebx, eax                ; ebx = shard_slot

    ; Bounds check slot < FABRIC_MAX_SHARDS
    cmp     ebx, FABRIC_MAX_SHARDS
    jae     ncrs_inv

    ; Scan GGUF header + tensor table
    mov     ecx, ebx
    mov     rdx, r13
    call    FabricGgufScanShard
    cmp     eax, FABRIC_STATUS_OK
    jne     ncrs_done

    ; Get exact physical file size via FabricShardTableGetSize(slot, &size_out)
    mov     ecx, ebx
    lea     rdx, [rsp + 20h]
    call    FabricShardTableGetSize
    test    eax, eax
    jz      ncrs_io
    mov     rax, qword ptr [rsp + 20h]
    test    rax, rax
    jz      ncrs_io

    ; Map [logical_base, logical_base + file_size) -> (shard_slot, 0)
    mov     rcx, r12                ; logical_start
    mov     rdx, rax                ; length = file_size
    mov     r8d, ebx                ; shard_slot
    xor     r9d, r9d                ; shard_offset = 0
    call    FabricMapExtent
    cmp     eax, FABRIC_STATUS_OK
    jne     ncrs_done

    ; Record shard logical base
    lea     r10, [g_NuShardLogicalBase]
    mov     qword ptr [r10 + rbx*8], r12
    lea     r11, [g_NuShardMappedFlag]
    mov     dword ptr [r11 + rbx*4], 1

    test    rdi, rdi
    jz      ncrs_ok
    mov     dword ptr [rdi], ebx

ncrs_ok:
    xor     eax, eax
    jmp     ncrs_done

ncrs_inv:
    mov     eax, FABRIC_STATUS_ERR_INVALID
    jmp     ncrs_done

ncrs_io:
    mov     eax, FABRIC_STATUS_ERR_IO

ncrs_done:
    add     rsp, 30h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
NuCombinerRegisterShardW ENDP

; ============================================================================
; int NuCombinerResolveTensorByName(const char* name_utf8, NU_RESOLVE_RESULT* out_128b)
; Resolves tensor by exact UTF-8 name, populates 128B NU_RESOLVE_RESULT, and
; verifies logical extent via FabricResolveLogical.
; Returns FABRIC_STATUS_OK (0), ERR_UNMAPPED (4), or ERR_INVALID (1).
; Entry RSP = 8 mod 16. 3 pushes (24B) + 0C0h (192B) = 216B -> RSP 0 mod 16.
;   [rsp+20h..+9Fh] 128B TENSOR_RECORD
;   [rsp+A0h]       DWORD tensor_idx
;   [rsp+A4h]       DWORD chk_slot
;   [rsp+A8h]       QWORD chk_offset
; ============================================================================
NuCombinerResolveTensorByName PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 0C0h
    .allocstack 0C0h
    .endprolog

    test    rcx, rcx
    jz      nrt_inv
    test    rdx, rdx
    jz      nrt_inv

    mov     rsi, rcx                ; name_utf8
    mov     rdi, rdx                ; out_128b

    ; Lookup tensor index
    mov     rcx, rsi
    lea     rdx, [rsp + 0A0h]
    call    FabricTensorIndexFindByName
    test    eax, eax
    jz      nrt_unmapped

    ; Read TENSOR_RECORD
    mov     ecx, dword ptr [rsp + 0A0h]
    lea     rdx, [rsp + 20h]
    call    FabricTensorIndexGet
    test    eax, eax
    jz      nrt_unmapped

    ; Verify shard is mapped in logical space
    mov     ebx, dword ptr [rsp + 20h + TENS_OFF_SHARD_SLOT]
    cmp     ebx, FABRIC_MAX_SHARDS
    jae     nrt_unmapped
    lea     r8, [g_NuShardMappedFlag]
    cmp     dword ptr [r8 + rbx*4], 1
    jne     nrt_unmapped

    ; Compute logical_start = shard_logical_base + file_offset
    lea     r9, [g_NuShardLogicalBase]
    mov     rax, qword ptr [r9 + rbx*8]
    mov     rcx, qword ptr [rsp + 20h + TENS_OFF_FILE_OFFSET]
    add     rax, rcx                ; rax = logical_start
    jc      nrt_inv
    mov     r10, qword ptr [rsp + 20h + TENS_OFF_NBYTES]

    ; Cross-check via FabricResolveLogical
    mov     rcx, rax
    mov     rdx, r10
    lea     r8, [rsp + 0A4h]
    lea     r9, [rsp + 0A8h]
    push    rax                     ; save logical_start (align: need even pushes -> use stack slot instead!)
    pop     rax                     ; undo push, store in [rsp+B0h]
    mov     qword ptr [rsp + 0B0h], rax
    call    FabricResolveLogical
    cmp     eax, FABRIC_STATUS_OK
    jne     nrt_done

    ; Populate NU_RESOLVE_RESULT (128 bytes)
    mov     eax, dword ptr [rsp + 0A0h]
    mov     dword ptr [rdi + NURES_OFF_TENSOR_IDX], eax
    mov     dword ptr [rdi + NURES_OFF_SHARD_SLOT], ebx
    mov     eax, dword ptr [rsp + 20h + TENS_OFF_GGML_TYPE]
    mov     dword ptr [rdi + NURES_OFF_GGML_TYPE], eax
    mov     eax, dword ptr [rsp + 20h + TENS_OFF_NDIMS]
    mov     dword ptr [rdi + NURES_OFF_NDIMS], eax
    mov     rax, qword ptr [rsp + 20h + TENS_OFF_FILE_OFFSET]
    mov     qword ptr [rdi + NURES_OFF_FILE_OFFSET], rax
    mov     rax, qword ptr [rsp + 20h + TENS_OFF_NBYTES]
    mov     qword ptr [rdi + NURES_OFF_NBYTES], rax
    mov     rax, qword ptr [rsp + 0B0h]
    mov     qword ptr [rdi + NURES_OFF_LOGICAL_START], rax

    ; Copy dims[0..3] (32 bytes) + name (56 bytes) = 88 bytes (11 QWORDs)
    xor     ecx, ecx
nrt_cpy:
    mov     rax, qword ptr [rsp + 20h + TENS_OFF_DIMS + rcx*8]
    mov     qword ptr [rdi + NURES_OFF_DIMS + rcx*8], rax
    inc     ecx
    cmp     ecx, 11
    jb      nrt_cpy

    xor     eax, eax
    jmp     nrt_done

nrt_inv:
    mov     eax, FABRIC_STATUS_ERR_INVALID
    jmp     nrt_done

nrt_unmapped:
    mov     eax, FABRIC_STATUS_ERR_UNMAPPED

nrt_done:
    add     rsp, 0C0h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
NuCombinerResolveTensorByName ENDP

; ============================================================================
; int NuCombinerResolveLogical(uint64_t logical_offset, uint64_t length,
;                              uint32_t* shard_slot_out, uint64_t* shard_offset_out)
; Fail-closed logical resolution over [0, 3200 GiB).
; ============================================================================
NuCombinerResolveLogical PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog

    call    FabricResolveLogical

    add     rsp, 28h
    ret
NuCombinerResolveLogical ENDP

END

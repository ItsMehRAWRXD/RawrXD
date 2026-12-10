; ============================================================================
; genesis_sparse_indexer.asm — Sparse TXT Concept Indexer for Genesis
; Reads memory-mapped genesis_concepts.txt (name|synopsis per line)
; Builds FNV-1a sparse index; materializes active records on demand
; Pure x64 MASM | Zero Deps | Win64 ABI | kernel32 only
;
; Build:   ml64 /nologo /c /W3 /WX /Fo genesis_sparse_indexer.obj genesis_sparse_indexer.asm
; ============================================================================

OPTION CASEMAP:NONE

; ----------------------------------------------------------------------------
; Kernel32 imports (zero CRT)
; ----------------------------------------------------------------------------
EXTERNDEF CreateFileW:PROC
EXTERNDEF GetFileSizeEx:PROC
EXTERNDEF CreateFileMappingW:PROC
EXTERNDEF MapViewOfFile:PROC
EXTERNDEF UnmapViewOfFile:PROC
EXTERNDEF CloseHandle:PROC
EXTERNDEF VirtualAlloc:PROC
EXTERNDEF VirtualFree:PROC

; ----------------------------------------------------------------------------
; Constants
; ----------------------------------------------------------------------------
DGST_NO_ASSOC           EQU 0FFFFFFFFFFFFFFFFh
DGST_INVALID_SLOT       EQU 0FFFFFFFFh
DGST_SCHEMA_VER         EQU 0002h
DGST_MAX_ENTRIES        EQU 65536          ; Max sparse index entries
DGST_ACTIVE_SLOTS       EQU 16384          ; 16,384 slots * 64B = 1,024 KiB active pool

; ProcFlags
DGST_FLAG_PROCEDURAL    EQU 0001h
DGST_FLAG_CONSTRAINT    EQU 0002h
DGST_FLAG_TEMPORAL      EQU 0004h
DGST_FLAG_DIRTY_RAMF    EQU 0008h

; File access
GENERIC_READ            EQU 80000000h
FILE_SHARE_READ         EQU 00000001h
OPEN_EXISTING           EQU 3
FILE_ATTRIBUTE_NORMAL   EQU 00000080h
PAGE_READONLY           EQU 02h
FILE_MAP_READ           EQU 04h
MEM_COMMIT              EQU 00001000h
MEM_RESERVE             EQU 00002000h
MEM_RELEASE             EQU 00008000h
PAGE_READWRITE          EQU 04h
INVALID_HANDLE_VALUE    EQU -1

; FNV-1a 64-bit
FNV1A_OFFSET_BASIS      EQU 0CBF29CE484222325h
FNV1A_PRIME             EQU 00000100000001B3h

; ----------------------------------------------------------------------------
; Structures (ABI-locked, STRUCT 16 = max supported alignment by ml64)
; ----------------------------------------------------------------------------

; 32-byte persistent sparse index entry (eviction-immune)
; Layout: hash(8) + recordId(8) + keyOffset(8) + keyLen(2) + pad(2) +
;         payloadOffset(8) + payloadLen(4) + domainTag(2) + pad(2) + activeSlot(4) = 52
DGST_SPARSE_ENTRY STRUCT 16
    ConceptHash         QWORD   ?
    RecordId            QWORD   ?
    KeyFileOffset       QWORD   ?
    KeyLen              WORD    ?
    _pad0               WORD    ?
    PayloadFileOffset   QWORD   ?
    PayloadLen          DWORD   ?
    DomainTag           WORD    ?
    _pad1               WORD    ?
    ActiveSlot          DWORD   ?
DGST_SPARSE_ENTRY ENDS

; 64-byte cache-aligned active working-set record (Beaconism resident pool)
; Layout: recordId(8) + hash(8) + keyOffset(8) + payloadOffset(8) +
;         payloadLen(4) + keyLen(2) + salience(2) + domainTag(2) + procFlags(2) +
;         pad(2) + persistRevision(8) + transientTick(8) + assocOffset(8) = 72
DGST_ACTIVE_RECORD STRUCT 16
    RecordId            QWORD   ?
    ConceptHash         QWORD   ?
    KeyFileOffset       QWORD   ?
    PayloadFileOffset   QWORD   ?
    PayloadLen          DWORD   ?
    KeyLen              WORD    ?
    SalienceU16         WORD    ?
    DomainTag           WORD    ?
    ProcFlags           WORD    ?
    _pad2               WORD    ?
    PersistRevision     QWORD   ?
    TransientTick       QWORD   ?
    AssocOffset         QWORD   ?
DGST_ACTIVE_RECORD ENDS

; ----------------------------------------------------------------------------
; Runtime context (passed in RCX to all entry points)
; ----------------------------------------------------------------------------
GENESIS_IDX_CTX STRUCT 16
    hFile               QWORD   ?
    hMapping            QWORD   ?
    pFileBase           QWORD   ?
    FileSize            QWORD   ?
    pSparseTable        QWORD   ?
    SparseCount         QWORD   ?
    SparseCapacity      QWORD   ?
    pActivePool         QWORD   ?
    ActiveCapacity      DWORD   ?
    EvictCursor         DWORD   ?
    CurrentRevision     QWORD   ?
GENESIS_IDX_CTX ENDS

.CODE

; ----------------------------------------------------------------------------
; ComputeFnv1a64
; RCX = ptr bytes, RDX = byte length -> RAX = 64-bit FNV-1a hash
; Case-insensitive: folds A-Z to a-z before hashing
; Preserves all non-volatile registers.
; ----------------------------------------------------------------------------
ComputeFnv1a64 PROC FRAME
    .endprolog
    mov     rax, FNV1A_OFFSET_BASIS
    mov     r8, FNV1A_PRIME
    test    rdx, rdx
    jz      @done
@loop:
    movzx   r9d, BYTE PTR [rcx]
    cmp     r9b, 'A'
    jb      @hash_byte
    cmp     r9b, 'Z'
    ja      @hash_byte
    add     r9b, 20h
@hash_byte:
    xor     rax, r9
    imul    rax, r8
    inc     rcx
    dec     rdx
    jnz     @loop
@done:
    ret
ComputeFnv1a64 ENDP

; ----------------------------------------------------------------------------
; KeysEqualNormalized
; RCX = ptrA, RDX = ptrB, R8 = length -> EAX = 1 if equal (case-insensitive)
; ----------------------------------------------------------------------------
KeysEqualNormalized PROC FRAME
    .endprolog
    test    r8, r8
    jz      @eq
@cmp_loop:
    movzx   eax, BYTE PTR [rcx]
    movzx   r9d, BYTE PTR [rdx]
    cmp     al, 'A'
    jb      @chk_b
    cmp     al, 'Z'
    ja      @chk_b
    add     al, 20h
@chk_b:
    cmp     r9b, 'A'
    jb      @do_cmp
    cmp     r9b, 'Z'
    ja      @do_cmp
    add     r9b, 20h
@do_cmp:
    cmp     al, r9b
    jne     @neq
    inc     rcx
    inc     rdx
    dec     r8
    jnz     @cmp_loop
@eq:
    mov     eax, 1
    ret
@neq:
    xor     eax, eax
    ret
KeysEqualNormalized ENDP

; ----------------------------------------------------------------------------
; GenesisIdx_OpenRepository
; RCX = GENESIS_IDX_CTX*, RDX = LPCWSTR wszConceptFilePath
; Returns EAX = 1 on success, 0 on failure
; ----------------------------------------------------------------------------
GenesisIdx_OpenRepository PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    mov     rbx, rcx

    xor     eax, eax
    mov     [rbx].GENESIS_IDX_CTX.hFile, rax
    mov     [rbx].GENESIS_IDX_CTX.hMapping, rax
    mov     [rbx].GENESIS_IDX_CTX.pFileBase, rax
    mov     [rbx].GENESIS_IDX_CTX.FileSize, rax
    mov     [rbx].GENESIS_IDX_CTX.pSparseTable, rax
    mov     [rbx].GENESIS_IDX_CTX.SparseCount, rax
    mov     [rbx].GENESIS_IDX_CTX.pActivePool, rax
    mov     [rbx].GENESIS_IDX_CTX.CurrentRevision, 1

    ; CreateFileW
    mov     rcx, rdx
    mov     edx, GENERIC_READ
    mov     r8d, FILE_SHARE_READ
    xor     r9d, r9d
    mov     DWORD PTR [rsp+20h], OPEN_EXISTING
    mov     DWORD PTR [rsp+28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp+30h], 0
    call    CreateFileW
    cmp     rax, INVALID_HANDLE_VALUE
    je      @fail
    mov     [rbx].GENESIS_IDX_CTX.hFile, rax

    ; GetFileSizeEx
    mov     rcx, rax
    lea     rdx, [rbx].GENESIS_IDX_CTX.FileSize
    call    GetFileSizeEx
    test    eax, eax
    jz      @fail_cleanup
    cmp     [rbx].GENESIS_IDX_CTX.FileSize, 0
    je      @fail_cleanup

    ; CreateFileMappingW
    mov     rcx, [rbx].GENESIS_IDX_CTX.hFile
    xor     edx, edx
    mov     r8d, PAGE_READONLY
    xor     r9d, r9d
    mov     DWORD PTR [rsp+20h], 0
    mov     QWORD PTR [rsp+28h], 0
    call    CreateFileMappingW
    test    rax, rax
    jz      @fail_cleanup
    mov     [rbx].GENESIS_IDX_CTX.hMapping, rax

    ; MapViewOfFile
    mov     rcx, rax
    mov     edx, FILE_MAP_READ
    xor     r8d, r8d
    xor     r9d, r9d
    mov     QWORD PTR [rsp+20h], 0
    call    MapViewOfFile
    test    rax, rax
    jz      @fail_cleanup
    mov     [rbx].GENESIS_IDX_CTX.pFileBase, rax

    ; Allocate sparse table
    xor     ecx, ecx
    mov     rdx, DGST_MAX_ENTRIES * SIZEOF DGST_SPARSE_ENTRY
    mov     r8d, MEM_COMMIT OR MEM_RESERVE
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    test    rax, rax
    jz      @fail_cleanup
    mov     [rbx].GENESIS_IDX_CTX.pSparseTable, rax
    mov     QWORD PTR [rbx].GENESIS_IDX_CTX.SparseCapacity, DGST_MAX_ENTRIES

    ; Allocate active pool
    xor     ecx, ecx
    mov     rdx, DGST_ACTIVE_SLOTS * SIZEOF DGST_ACTIVE_RECORD
    mov     r8d, MEM_COMMIT OR MEM_RESERVE
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    test    rax, rax
    jz      @fail_cleanup
    mov     [rbx].GENESIS_IDX_CTX.pActivePool, rax
    mov     DWORD PTR [rbx].GENESIS_IDX_CTX.ActiveCapacity, DGST_ACTIVE_SLOTS
    mov     DWORD PTR [rbx].GENESIS_IDX_CTX.EvictCursor, 0

    mov     eax, 1
    jmp     @done

@fail_cleanup:
    mov     rcx, rbx
    call    GenesisIdx_CloseRepository
@fail:
    xor     eax, eax
@done:
    add     rsp, 20h
    pop     rbx
    ret
GenesisIdx_OpenRepository ENDP

; ----------------------------------------------------------------------------
; GenesisIdx_CloseRepository
; RCX = GENESIS_IDX_CTX*
; ----------------------------------------------------------------------------
GenesisIdx_CloseRepository PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    mov     rbx, rcx
    test    rbx, rbx
    jz      @done

    mov     rcx, [rbx].GENESIS_IDX_CTX.pActivePool
    test    rcx, rcx
    jz      @chk_sparse
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    mov     QWORD PTR [rbx].GENESIS_IDX_CTX.pActivePool, 0

@chk_sparse:
    mov     rcx, [rbx].GENESIS_IDX_CTX.pSparseTable
    test    rcx, rcx
    jz      @chk_view
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    mov     QWORD PTR [rbx].GENESIS_IDX_CTX.pSparseTable, 0

@chk_view:
    mov     rcx, [rbx].GENESIS_IDX_CTX.pFileBase
    test    rcx, rcx
    jz      @chk_map
    call    UnmapViewOfFile
    mov     QWORD PTR [rbx].GENESIS_IDX_CTX.pFileBase, 0

@chk_map:
    mov     rcx, [rbx].GENESIS_IDX_CTX.hMapping
    test    rcx, rcx
    jz      @chk_file
    call    CloseHandle
    mov     QWORD PTR [rbx].GENESIS_IDX_CTX.hMapping, 0

@chk_file:
    mov     rcx, [rbx].GENESIS_IDX_CTX.hFile
    test    rcx, rcx
    jz      @done
    call    CloseHandle
    mov     QWORD PTR [rbx].GENESIS_IDX_CTX.hFile, 0

@done:
    add     rsp, 20h
    pop     rbx
    ret
GenesisIdx_CloseRepository ENDP

; ----------------------------------------------------------------------------
; GenesisIdx_BuildSparseIndex
; RCX = GENESIS_IDX_CTX*
; Scans mapped concept file line by line; each line: "key|payload\n"
; Populates DGST_SPARSE_ENTRY with 64-bit file offsets.
; Returns RAX = indexed record count.
; ----------------------------------------------------------------------------
GenesisIdx_BuildSparseIndex PROC FRAME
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
    push    r14
    .pushreg r14
    push    r15
    .pushreg r15
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    mov     rbx, rcx
    mov     rsi, [rbx].GENESIS_IDX_CTX.pFileBase
    mov     r12, [rbx].GENESIS_IDX_CTX.FileSize
    mov     rdi, [rbx].GENESIS_IDX_CTX.pSparseTable
    xor     r13, r13                      ; R13 = current byte offset
    xor     r14, r14                      ; R14 = SparseCount

@line_loop:
    cmp     r13, r12
    jae     @finish

    mov     r8, r13                       ; R8 = KeyFileOffset

@scan_key:
    cmp     r13, r12
    jae     @finish
    movzx   eax, BYTE PTR [rsi + r13]
    cmp     al, '|'
    je      @got_pipe
    cmp     al, 0Ah
    je      @eol_no_pipe
    cmp     al, 0Dh
    je      @eol_no_pipe
    inc     r13
    jmp     @scan_key

@got_pipe:
    mov     r9, r13
    sub     r9, r8                        ; R9 = KeyLen
    cmp     r9, 0FFFFh
    ja      @skip_line
    test    r9, r9
    jz      @skip_line

    inc     r13                           ; move past '|'

    mov     rax, r13                      ; RAX = PayloadFileOffset

@scan_payload:
    cmp     r13, r12
    jae     @emit_entry
    movzx   eax, BYTE PTR [rsi + r13]
    cmp     al, 0Ah
    je      @emit_entry
    cmp     al, 0Dh
    je      @emit_entry
    inc     r13
    jmp     @scan_payload

@emit_entry:
    mov     rcx, r13
    sub     rcx, rax                      ; RCX = PayloadLen

    cmp     r14, [rbx].GENESIS_IDX_CTX.SparseCapacity
    jae     @finish

    push    r13
    push    rax
    push    rcx
    mov     rcx, r8
    mov     rdx, r9
    call    ComputeFnv1a64
    pop     rcx
    pop     rax
    pop     r13

    mov     r10, r14
    imul    r10, SIZEOF DGST_SPARSE_ENTRY
    lea     rcx, [rdi + r10]
    mov     [rcx].DGST_SPARSE_ENTRY.ConceptHash, rax
    lea     rax, [r14 + 1]
    mov     [rcx].DGST_SPARSE_ENTRY.RecordId, rax
    mov     [rcx].DGST_SPARSE_ENTRY.KeyFileOffset, r8
    mov     [rcx].DGST_SPARSE_ENTRY.KeyLen, r9w
    mov     [rcx].DGST_SPARSE_ENTRY.PayloadFileOffset, rax
    mov     [rcx].DGST_SPARSE_ENTRY.PayloadLen, ecx
    mov     WORD PTR [rcx].DGST_SPARSE_ENTRY.DomainTag, 0
    mov     DWORD PTR [rcx].DGST_SPARSE_ENTRY.ActiveSlot, DGST_INVALID_SLOT

    inc     r14

@eol_no_pipe:
    jmp     @skip_line

@skip_line:
    cmp     r13, r12
    jae     @finish
    movzx   eax, BYTE PTR [rsi + r13]
    inc     r13
    cmp     al, 0Dh
    je      @skip_lf
    cmp     al, 0Ah
    jne     @line_loop
    cmp     r13, r12
    jae     @finish
    movzx   eax, BYTE PTR [rsi + r13]
    cmp     al, 0Ah
    je      @adv_eol
    jmp     @line_loop
@skip_lf:
    cmp     r13, r12
    jae     @finish
    movzx   eax, BYTE PTR [rsi + r13]
    cmp     al, 0Ah
    je      @adv_eol
    jmp     @line_loop
@adv_eol:
    inc     r13
    jmp     @line_loop

@finish:
    mov     [rbx].GENESIS_IDX_CTX.SparseCount, r14
    mov     rax, r14
    add     rsp, 20h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GenesisIdx_BuildSparseIndex ENDP

; ----------------------------------------------------------------------------
; GenesisIdx_Lookup
; RCX = GENESIS_IDX_CTX*
; RDX = const char* pQueryKey
; R8  = QWORD queryKeyLen
; R9  = DGST_ACTIVE_RECORD** ppOutRecord
; Returns RAX = sparseIndex or -1 on miss
; ----------------------------------------------------------------------------
GenesisIdx_Lookup PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    mov     rbx, rcx
    mov     rsi, rdx
    mov     r13, r8
    mov     r14, r9

    mov     rcx, rsi
    mov     rdx, r13
    call    ComputeFnv1a64
    mov     [rsp+28h], rax

    mov     rsi, [rbx].GENESIS_IDX_CTX.pSparseTable
    xor     rdi, rdi

@search_loop:
    cmp     rdi, [rbx].GENESIS_IDX_CTX.SparseCount
    jae     @miss

    mov     rax, rdi
    imul    rax, SIZEOF DGST_SPARSE_ENTRY
    lea     rcx, [rsi + rax]

    mov     rdx, [rsp+28h]
    cmp     [rcx].DGST_SPARSE_ENTRY.ConceptHash, rdx
    jne     @next_entry

    movzx   eax, [rcx].DGST_SPARSE_ENTRY.KeyLen
    cmp     rax, r13
    jne     @next_entry

    mov     rdx, [rcx].DGST_SPARSE_ENTRY.KeyFileOffset
    add     rdx, [rbx].GENESIS_IDX_CTX.pFileBase
    mov     rcx, rsi
    mov     r8, r13
    call    KeysEqualNormalized
    test    eax, eax
    jnz     @matched

@next_entry:
    inc     rdi
    jmp     @search_loop

@matched:
    test    r14, r14
    jz      @return_index
    mov     rcx, rbx
    mov     rdx, rdi
    call    GenesisIdx_MaterializeRecord
    test    rax, rax
    jz      @miss
    mov     [r14], rax

@return_index:
    mov     rax, rdi
    jmp     @done

@miss:
    mov     rax, -1
@done:
    add     rsp, 20h
    pop     rsi
    pop     rbx
    ret
GenesisIdx_Lookup ENDP

; ----------------------------------------------------------------------------
; GenesisIdx_MaterializeRecord
; RCX = GENESIS_IDX_CTX*
; RDX = sparseIndex
; Returns RAX = DGST_ACTIVE_RECORD* or 0
; ----------------------------------------------------------------------------
GenesisIdx_MaterializeRecord PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    mov     rbx, rcx
    cmp     rdx, [rbx].GENESIS_IDX_CTX.SparseCount
    jae     @fail

    mov     rsi, [rbx].GENESIS_IDX_CTX.pSparseTable
    mov     rax, rdx
    imul    rax, SIZEOF DGST_SPARSE_ENTRY
    add     rsi, rax

    mov     eax, [rsi].DGST_SPARSE_ENTRY.ActiveSlot
    cmp     eax, DGST_INVALID_SLOT
    je      @alloc_slot
    cmp     eax, [rbx].GENESIS_IDX_CTX.ActiveCapacity
    jae     @alloc_slot

    mov     rdi, [rbx].GENESIS_IDX_CTX.pActivePool
    mov     rax, rax
    imul    rax, SIZEOF DGST_ACTIVE_RECORD
    add     rdi, rax
    mov     rcx, [rsi].DGST_SPARSE_ENTRY.RecordId
    cmp     [rdi].DGST_ACTIVE_RECORD.RecordId, rcx
    je      @hit_update_tick

@alloc_slot:
    mov     r12d, [rbx].GENESIS_IDX_CTX.EvictCursor
    lea     eax, [r12d + 1]
    xor     edx, edx
    div     DWORD PTR [rbx].GENESIS_IDX_CTX.ActiveCapacity
    mov     [rbx].GENESIS_IDX_CTX.EvictCursor, edx

    mov     rdi, [rbx].GENESIS_IDX_CTX.pActivePool
    mov     rax, r12
    imul    rax, SIZEOF DGST_ACTIVE_RECORD
    add     rdi, rax

    mov     rax, [rdi].DGST_ACTIVE_RECORD.RecordId
    test    rax, rax
    jz      @populate
    dec     rax
    cmp     rax, [rbx].GENESIS_IDX_CTX.SparseCount
    jae     @populate
    imul    rax, SIZEOF DGST_SPARSE_ENTRY
    add     rax, [rbx].GENESIS_IDX_CTX.pSparseTable
    mov     DWORD PTR [rax].DGST_SPARSE_ENTRY.ActiveSlot, DGST_INVALID_SLOT

@populate:
    mov     rax, [rsi].DGST_SPARSE_ENTRY.RecordId
    mov     [rdi].DGST_ACTIVE_RECORD.RecordId, rax
    mov     rax, [rsi].DGST_SPARSE_ENTRY.ConceptHash
    mov     [rdi].DGST_ACTIVE_RECORD.ConceptHash, rax
    mov     rax, [rsi].DGST_SPARSE_ENTRY.KeyFileOffset
    mov     [rdi].DGST_ACTIVE_RECORD.KeyFileOffset, rax
    movzx   eax, [rsi].DGST_SPARSE_ENTRY.KeyLen
    mov     [rdi].DGST_ACTIVE_RECORD.KeyLen, ax
    mov     rax, [rsi].DGST_SPARSE_ENTRY.PayloadFileOffset
    mov     [rdi].DGST_ACTIVE_RECORD.PayloadFileOffset, rax
    mov     eax, [rsi].DGST_SPARSE_ENTRY.PayloadLen
    mov     [rdi].DGST_ACTIVE_RECORD.PayloadLen, eax
    movzx   ecx, [rsi].DGST_SPARSE_ENTRY.DomainTag
    mov     [rdi].DGST_ACTIVE_RECORD.DomainTag, cx
    mov     WORD PTR [rdi].DGST_ACTIVE_RECORD.SalienceU16, 8000h
    mov     WORD PTR [rdi].DGST_ACTIVE_RECORD.ProcFlags, 0
    mov     rax, [rbx].GENESIS_IDX_CTX.CurrentRevision
    mov     [rdi].DGST_ACTIVE_RECORD.PersistRevision, rax
    mov     [rsi].DGST_SPARSE_ENTRY.ActiveSlot, r12d

@hit_update_tick:
    rdtsc
    shl     rdx, 32
    or      rax, rdx
    mov     [rdi].DGST_ACTIVE_RECORD.TransientTick, rax

    mov     rax, rdi
    jmp     @done

@fail:
    xor     eax, eax
@done:
    add     rsp, 20h
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GenesisIdx_MaterializeRecord ENDP

; ----------------------------------------------------------------------------
; GenesisIdx_ReadKey
; RCX = DGST_ACTIVE_RECORD*, RDX = GENESIS_IDX_CTX*,
; R8 = BYTE* pOutBuffer, R9 = DWORD outBufferCap
; Returns EAX = bytes copied or 0 on error
; ----------------------------------------------------------------------------
GenesisIdx_ReadKey PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    mov     rbx, rdx
    mov     rax, [rcx].DGST_ACTIVE_RECORD.KeyFileOffset
    movzx   edx, word ptr [rcx].DGST_ACTIVE_RECORD.KeyLen

    lea     rcx, [rax + rdx]
    cmp     rcx, [rbx].GENESIS_IDX_CTX.FileSize
    ja      @fail
    test    edx, edx
    jz      @fail
    cmp     edx, r9d
    jae     @fail

    mov     rcx, [rbx].GENESIS_IDX_CTX.pFileBase
    add     rcx, rax
    mov     rax, r8
    mov     ecx, edx
    rep     movsb
    mov     BYTE PTR [r8 + rdx], 0

    mov     eax, edx
    jmp     @done

@fail:
    xor     eax, eax
@done:
    add     rsp, 20h
    pop     rbx
    ret
GenesisIdx_ReadKey ENDP

; ----------------------------------------------------------------------------
; GenesisIdx_ReadPayload
; RCX = DGST_ACTIVE_RECORD*, RDX = GENESIS_IDX_CTX*,
; R8 = BYTE* pOutBuffer, R9 = DWORD outBufferCap
; Returns EAX = bytes copied or 0 on error
; ----------------------------------------------------------------------------
GenesisIdx_ReadPayload PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    mov     rbx, rdx
    mov     rax, [rcx].DGST_ACTIVE_RECORD.PayloadFileOffset
    movzx   edx, word ptr [rcx].DGST_ACTIVE_RECORD.PayloadLen

    lea     rcx, [rax + rdx]
    cmp     rcx, [rbx].GENESIS_IDX_CTX.FileSize
    ja      @fail
    cmp     edx, r9d
    jae     @fail

    mov     rcx, [rbx].GENESIS_IDX_CTX.pFileBase
    add     rcx, rax
    mov     rax, r8
    mov     ecx, edx
    rep     movsb

    mov     eax, edx
    jmp     @done

@fail:
    xor     eax, eax
@done:
    add     rsp, 20h
    pop     rbx
    ret
GenesisIdx_ReadPayload ENDP

END

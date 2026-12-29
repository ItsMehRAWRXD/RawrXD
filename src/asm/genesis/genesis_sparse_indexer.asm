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
EXTERNDEF GetLastError:PROC
EXTERNDEF VirtualAlloc:PROC
EXTERNDEF VirtualFree:PROC

; ----------------------------------------------------------------------------
; Genesis Associative Core Imports (genesis_core.obj)
; ----------------------------------------------------------------------------
EXTERNDEF GenesisDictIntern:PROC
EXTERNDEF GenesisEdgeAdd:PROC
EXTERNDEF GenesisAim:PROC

; ----------------------------------------------------------------------------
; Public Exports
; ----------------------------------------------------------------------------
PUBLIC GenesisIdx_OpenMapped
PUBLIC GenesisIdx_CloseMapped
PUBLIC GenesisIdx_BuildFromConcepts
PUBLIC GenesisIdx_Lookup
PUBLIC GenesisIdx_MaterializeRecord
PUBLIC GenesisIdx_ReadKey
PUBLIC GenesisIdx_ReadPayload
PUBLIC GenesisIdx_EvictBeaconStep
PUBLIC GenesisIdx_Fnv1a64
PUBLIC g_GenesisState
PUBLIC g_LastError

; ----------------------------------------------------------------------------
; ----------------------------------------------------------------------------
; Win32 Constants
; ----------------------------------------------------------------------------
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

; 24-byte sparse bucket entry
DGST_SPARSE_ENTRY STRUCT 8
    key_hash            QWORD   ?             ; +00h: FNV-1a 64-bit hash of key
    file_offset         QWORD   ?             ; +08h: 64-bit byte offset in mapped file
    key_len             WORD    ?             ; +10h: byte length of concept key
    line_len            WORD    ?             ; +12h: byte length of full record line
    flags               WORD    ?             ; +14h: DGST_SLOT_*
    heat                WORD    ?             ; +16h: Beaconism residency counter
DGST_SPARSE_ENTRY ENDS
.ERRNZ (SIZEOF DGST_SPARSE_ENTRY - 24)

; 64-byte runtime state descriptor
DGST_INDEX_STATE STRUCT 16
    hFile               QWORD   ?             ; +00h: Win32 file handle
    hMapping            QWORD   ?             ; +08h: Win32 section handle
    pView               QWORD   ?             ; +10h: Mapped file base pointer
    cbFile              QWORD   ?             ; +18h: Mapped file byte length
    pBuckets            QWORD   ?             ; +20h: VirtualAlloc bucket array
    capacity            DWORD   ?             ; +28h: Bucket count (power of 2)
    count               DWORD   ?             ; +2Ch: Occupied entries
    evict_cursor        DWORD   ?             ; +30h: Beaconism sweep hand
    _pad0               DWORD   ?             ; +34h: Alignment pad
    epoch               QWORD   ?             ; +38h: Residency epoch tick
DGST_INDEX_STATE ENDS
.ERRNZ (SIZEOF DGST_INDEX_STATE - 64)

.DATA?
ALIGN 8
g_GenesisState QWORD ?                 ; legacy private storage; no active caller uses it
g_LastError DD ?                       ; last Win32 error code from genesis_sparse_indexer

.CODE

; ==============================================================================
; GenesisIdx_Fnv1a64
; RCX = const uint8_t* pData
; RDX = uint64_t cbLen
; Returns: RAX = 64-bit FNV-1a hash (guaranteed non-zero)
; ==============================================================================
ALIGN 16
GenesisIdx_Fnv1a64 PROC
    mov     rax, FNV1A_OFFSET_BASIS
    test    rcx, rcx
    jz      @@done
    test    rdx, rdx
    jz      @@done

    mov     r8, FNV1A_PRIME
@@loop:
    movzx   r9d, byte ptr [rcx]
    xor     rax, r9
    imul    rax, r8
    inc     rcx
    dec     rdx
    jnz     @@loop

@@done:
    test    rax, rax
    jnz     @@ret
    inc     rax                               ; Reserve 0 for empty slot sentinel
@@ret:
    ret
GenesisIdx_Fnv1a64 ENDP

; ==============================================================================
; GenesisIdx_OpenMapped
; RCX = DGST_INDEX_STATE* pState
; RDX = const wchar_t* wszFilePath
; R8D = uint32_t tableCapacity (0 => DEFAULT_TABLE_CAP)
; Returns: EAX = 1 on success, 0 on failure
; ==============================================================================
ALIGN 16
GenesisIdx_OpenMapped PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    sub     rsp, 38h                    ; 4 pushes + 38h = 8 mod 16 alignment
    .allocstack 38h
    .endprolog

    test    rcx, rcx
    jz      @@fail_early
    test    rdx, rdx
    jz      @@fail_early

    mov     rbx, rcx                          ; RBX = pState
    mov     rsi, rdx                          ; RSI = wszFilePath

    ; Zero-initialize state struct (64 bytes)
    xor     eax, eax
    mov     [rbx + DGST_INDEX_STATE.hFile], rax
    mov     [rbx + DGST_INDEX_STATE.hMapping], rax
    mov     [rbx + DGST_INDEX_STATE.pView], rax
    mov     [rbx + DGST_INDEX_STATE.cbFile], rax
    mov     [rbx + DGST_INDEX_STATE.pBuckets], rax
    mov     [rbx + DGST_INDEX_STATE.capacity], eax
    mov     [rbx + DGST_INDEX_STATE.count], eax
    mov     [rbx + DGST_INDEX_STATE.evict_cursor], eax
    mov     [rbx + DGST_INDEX_STATE._pad0], eax
    mov     [rbx + DGST_INDEX_STATE.epoch], rax

    ; Normalize table capacity to power of 2 >= 1024
    mov     edi, r8d
    test    edi, edi
    jnz     @@check_pow2
    mov     edi, 32768                        ; DEFAULT_TABLE_CAP
@@check_pow2:
    cmp     edi, 1024
    jae     @@round_pow2
    mov     edi, 1024
@@round_pow2:
    dec     edi
    mov     eax, edi
    shr     eax, 1
    or      edi, eax
    mov     eax, edi
    shr     eax, 2
    or      edi, eax
    mov     eax, edi
    shr     eax, 4
    or      edi, eax
    mov     eax, edi
    shr     eax, 8
    or      edi, eax
    mov     eax, edi
    shr     eax, 16
    or      edi, eax
    inc     edi
    mov     [rbx + DGST_INDEX_STATE.capacity], edi

    mov     rcx, rsi
    mov     edx, GENERIC_READ
    mov     r8d, FILE_SHARE_READ
    xor     r9d, r9d
    mov     dword ptr [rsp + 20h], OPEN_EXISTING
    mov     dword ptr [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov     qword ptr [rsp + 30h], 0
    call    CreateFileW
    mov     r12, rax                      ; Save handle (non-volatile)
    cmp     r12, INVALID_HANDLE_VALUE
    je      @@fail_early
    test    r12, r12
    jz      @@fail_early
    mov     [rbx + DGST_INDEX_STATE.hFile], r12

    ; GetFileSizeEx(hFile, &pState->cbFile)
    mov     rcx, r12
    lea     rdx, [rbx + DGST_INDEX_STATE.cbFile]
    call    GetFileSizeEx
    test    eax, eax
    jz      @@fail_cleanup

    mov     rax, [rbx + DGST_INDEX_STATE.cbFile]
    test    rax, rax
    jle     @@fail_cleanup

    ; CreateFileMappingW(hFile, NULL, PAGE_READONLY, 0, 0, NULL)
    mov     rcx, [rbx + DGST_INDEX_STATE.hFile]
    xor     edx, edx
    mov     r8d, PAGE_READONLY
    xor     r9d, r9d
    mov     dword ptr [rsp + 20h], 0
    mov     qword ptr [rsp + 28h], 0
    call    CreateFileMappingW
    test    rax, rax
    jz      @@fail_cleanup
    mov     [rbx + DGST_INDEX_STATE.hMapping], rax

    ; MapViewOfFile(hMapping, FILE_MAP_READ, 0, 0, 0)
    mov     rcx, rax
    mov     edx, FILE_MAP_READ
    xor     r8d, r8d
    xor     r9d, r9d
    mov     qword ptr [rsp + 20h], 0
    call    MapViewOfFile
    test    rax, rax
    jz      @@fail_cleanup
    mov     [rbx + DGST_INDEX_STATE.pView], rax

    ; VirtualAlloc(NULL, capacity * sizeof(DGST_SPARSE_ENTRY), MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)
    mov     eax, [rbx + DGST_INDEX_STATE.capacity]
    mov     edx, SIZEOF DGST_SPARSE_ENTRY
    imul    rax, rdx
    mov     rdx, rax
    xor     ecx, ecx
    mov     r8d, MEM_COMMIT OR MEM_RESERVE
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    test    rax, rax
    jz      @@fail_cleanup
    mov     [rbx + DGST_INDEX_STATE.pBuckets], rax

    mov     eax, 1
    jmp     @@exit
    mov     rbx, [rsp + 38h]              ; Restore pState

    mov     eax, 1
    jmp     @@exit

@@fail_cleanup:
    mov     rcx, rbx
    call    GenesisIdx_CloseMapped
@@fail_early:
    call    GetLastError
    mov     [g_LastError], eax
    xor     eax, eax
@@exit:
    add     rsp, 38h                    ; Match prologue: 4 pushes + 38h
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GenesisIdx_OpenMapped ENDP

; ==============================================================================
; GenesisIdx_CloseMapped
; RCX = DGST_INDEX_STATE* pState
; ==============================================================================
ALIGN 16
GenesisIdx_CloseMapped PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h                        ; 32 bytes (multiple of 16)
    .allocstack 20h
    .endprolog

    test    rcx, rcx
    jz      @@done
    mov     rbx, rcx

    mov     rcx, [rbx + DGST_INDEX_STATE.pBuckets]
    test    rcx, rcx
    jz      @@skip_buckets
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    mov     qword ptr [rbx + DGST_INDEX_STATE.pBuckets], 0
@@skip_buckets:

    mov     rcx, [rbx + DGST_INDEX_STATE.pView]
    test    rcx, rcx
    jz      @@skip_view
    call    UnmapViewOfFile
    mov     qword ptr [rbx + DGST_INDEX_STATE.pView], 0
@@skip_view:

    mov     rcx, [rbx + DGST_INDEX_STATE.hMapping]
    test    rcx, rcx
    jz      @@skip_map
    call    CloseHandle
    mov     qword ptr [rbx + DGST_INDEX_STATE.hMapping], 0
@@skip_map:

    mov     rcx, [rbx + DGST_INDEX_STATE.hFile]
    test    rcx, rcx
    jz      @@done
    call    CloseHandle
    mov     qword ptr [rbx + DGST_INDEX_STATE.hFile], 0

@@done:
    add     rsp, 20h
    pop     rbx
    ret
GenesisIdx_CloseMapped ENDP

; ==============================================================================
; GenesisIdx_BuildFromConcepts
; Parses mapped genesis_concepts.txt (lines formatted as name|synopsis\n)
; and populates open-addressed DGST_SPARSE_ENTRY buckets with 64-bit offsets.
; RCX = DGST_INDEX_STATE* pState
; Returns: EAX = number of indexed concepts
; ==============================================================================
ALIGN 16
GenesisIdx_BuildFromConcepts PROC FRAME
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
    sub     rsp, 340h
    .allocstack 340h
    .endprolog

    test    rcx, rcx
    jz      @@zero_ret
    mov     rbx, rcx
    mov     rsi, [rbx + DGST_INDEX_STATE.pView]
    test    rsi, rsi
    jz      @@zero_ret
    mov     r12, [rbx + DGST_INDEX_STATE.cbFile]
    test    r12, r12
    jle     @@zero_ret
    mov     rdi, [rbx + DGST_INDEX_STATE.pBuckets]
    test    rdi, rdi
    jz      @@zero_ret

    xor     r13, r13                          ; R13 = current byte offset in file
    mov     r14d, [rbx + DGST_INDEX_STATE.capacity]
    dec     r14d                              ; R14D = bucket mask (capacity - 1)

    ; Skip UTF-8 BOM (EF BB BF) if present
    cmp     r12, 3
    jb      @@line_loop
    cmp     byte ptr [rsi], 0EFh
    jne     @@line_loop
    cmp     byte ptr [rsi + 1], 0BBh
    jne     @@line_loop
    cmp     byte ptr [rsi + 2], 0BFh
    jne     @@line_loop
    mov     r13, 3

@@line_loop:
    cmp     r13, r12
    jae     @@build_done

    ; Skip leading CR/LF/whitespace
@@skip_ws:
    cmp     r13, r12
    jae     @@build_done
    movzx   eax, byte ptr [rsi + r13]
    cmp     al, 0Dh
    je      @@adv_ws
    cmp     al, 0Ah
    je      @@adv_ws
    cmp     al, ' '
    je      @@adv_ws
    cmp     al, 09h
    je      @@adv_ws
    jmp     @@line_start

@@adv_ws:
    inc     r13
    jmp     @@skip_ws

@@line_start:
    mov     r15, r13                          ; R15 = start offset of record line
    xor     r8d, r8d                          ; R8D = pipe offset relative to R15 (-1 if none)
    dec     r8d

@@scan_eol:
    cmp     r13, r12
    jae     @@eol_found
    movzx   eax, byte ptr [rsi + r13]
    cmp     al, 0Ah
    je      @@eol_found
    cmp     al, 0Dh
    je      @@eol_found
    cmp     al, '|'
    jne     @@next_char
    cmp     r8d, -1
    jne     @@next_char
    mov     rax, r13
    sub     rax, r15
    mov     r8d, eax                          ; First '|' position = key_len
@@next_char:
    inc     r13
    jmp     @@scan_eol

@@eol_found:
    mov     rax, r13
    sub     rax, r15                          ; RAX = line_len
    test    rax, rax
    jz      @@line_loop
    cmp     rax, 0FFFFh
    ja      @@line_loop                       ; Guard 16-bit line_len
    mov     r9d, eax                          ; R9D = line_len

    ; Determine key_len (either pipe offset or full line if no pipe)
    cmp     r8d, -1
    jne     @@has_key_len
    mov     r8d, r9d
@@has_key_len:
    test    r8d, r8d
    jz      @@line_loop
    cmp     r8d, 256                          ; MAX_KEY_COMPARE_LEN
    jbe     @@hash_key
    mov     r8d, 256

@@hash_key:
    ; Preserve R8D (key_len), R9D (line_len) across FNV-1a call
    push    r8
    push    r9
    lea     rcx, [rsi + r15]
    mov     edx, r8d
    call    GenesisIdx_Fnv1a64
    pop     r9
    pop     r8

    ; RAX = 64-bit FNV-1a key_hash
    ; Check load factor <= 85% (count * 8 < capacity * 7)
    mov     ecx, [rbx + DGST_INDEX_STATE.count]
    imul    ecx, 8
    mov     edx, [rbx + DGST_INDEX_STATE.capacity]
    imul    edx, 7
    cmp     ecx, edx
    jae     @@build_done

    ; Open-addressed linear probe
    mov     edx, eax
    and     edx, r14d                         ; EDX = initial slot index
    xor     r10d, r10d                        ; R10D = probe step count

@@probe_slot:
    cmp     r10d, [rbx + DGST_INDEX_STATE.capacity]
    jae     @@build_done
    mov     ecx, edx
    imul    ecx, SIZEOF DGST_SPARSE_ENTRY
    add     rcx, rdi                          ; RCX = &pBuckets[edx]
    movzx   r11d, word ptr [rcx + DGST_SPARSE_ENTRY.flags]
    cmp     r11d, 1                           ; DGST_SLOT_ACTIVE
    jne     @@insert_here

    ; Duplicate key check: hash + key_len + exact key bytes
    cmp     [rcx + DGST_SPARSE_ENTRY.key_hash], rax
    jne     @@next_slot
    movzx   r11d, word ptr [rcx + DGST_SPARSE_ENTRY.key_len]
    cmp     r11d, r8d
    jne     @@next_slot

    ; Compare exact bytes
    push    rax
    push    rcx
    push    rdx
    push    rsi
    push    rdi
    mov     rdi, [rcx + DGST_SPARSE_ENTRY.file_offset]
    add     rdi, rsi                          ; Existing key ptr
    lea     rsi, [rsi + r15]                  ; Candidate key ptr
    mov     ecx, r8d
    repe    cmpsb
    pop     rdi
    pop     rsi
    pop     rdx
    pop     rcx
    pop     rax
    je      @@line_loop                       ; Already indexed; skip duplicate

@@next_slot:
    inc     edx
    and     edx, r14d
    inc     r10d
    jmp     @@probe_slot

@@insert_here:
    mov     [rcx + DGST_SPARSE_ENTRY.key_hash], rax
    mov     [rcx + DGST_SPARSE_ENTRY.file_offset], r15
    mov     word ptr [rcx + DGST_SPARSE_ENTRY.key_len], r8w
    mov     word ptr [rcx + DGST_SPARSE_ENTRY.line_len], r9w
    mov     word ptr [rcx + DGST_SPARSE_ENTRY.flags], 1   ; DGST_SLOT_ACTIVE
    mov     word ptr [rcx + DGST_SPARSE_ENTRY.heat], 1
    inc     dword ptr [rbx + DGST_INDEX_STATE.count]

    jmp     @@line_loop

@@build_done:
    mov     eax, [rbx + DGST_INDEX_STATE.count]
    jmp     @@ret

@@zero_ret:
    xor     eax, eax
@@ret:
    add     rsp, 340h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GenesisIdx_BuildFromConcepts ENDP

; ==============================================================================
; GenesisIdx_Lookup
; Exact key-byte collision-guarded lookup in sparse bucket table.
; RCX = DGST_INDEX_STATE* pState
; RDX = const uint8_t* pKey
; R8D = uint32_t cbKey
; R9 = DGST_SPARSE_ENTRY** ppOutEntry (optional, may be NULL)
; Returns: RAX = 64-bit file_offset of matched record, or -1 if not found
; ==============================================================================
ALIGN 16
GenesisIdx_Lookup PROC FRAME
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
    sub     rsp, 28h                    ; 6 pushes + 28h = 0 mod 16 alignment
    .allocstack 28h
    .endprolog

    test    rcx, rcx
    jz      @@not_found
    test    rdx, rdx
    jz      @@not_found
    test    r8d, r8d
    jz      @@not_found

    mov     rbx, rcx                          ; RBX = pState
    mov     r12, rdx                          ; R12 = pKey
    mov     r13d, r8d                         ; R13D = cbKey
    mov     r14, r9                           ; R14 = ppOutEntry
    mov     rsi, [rbx + DGST_INDEX_STATE.pView]
    test    rsi, rsi
    jz      @@not_found
    mov     rdi, [rbx + DGST_INDEX_STATE.pBuckets]
    test    rdi, rdi
    jz      @@not_found

    mov     rcx, r12
    mov     edx, r13d
    call    GenesisIdx_Fnv1a64                ; RAX = target key_hash

    mov     r8d, [rbx + DGST_INDEX_STATE.capacity]
    test    r8d, r8d
    jz      @@not_found
    mov     r9d, r8d
    dec     r9d                               ; R9D = mask

    mov     edx, eax
    and     edx, r9d                          ; EDX = slot index
    xor     r10d, r10d                        ; R10D = probe steps

@@probe:
    cmp     r10d, r8d
    jae     @@not_found

    mov     ecx, edx
    imul    ecx, SIZEOF DGST_SPARSE_ENTRY
    add     rcx, rdi                          ; RCX = &pBuckets[edx]
    movzx   r11d, word ptr [rcx + DGST_SPARSE_ENTRY.flags]
    cmp     r11d, 0                           ; DGST_SLOT_EMPTY
    je      @@not_found                       ; Empty terminates probe chain
    cmp     r11d, 2                           ; DGST_SLOT_EVICTED
    je      @@next                            ; Skip evicted tombstone

    cmp     [rcx + DGST_SPARSE_ENTRY.key_hash], rax
    jne     @@next
    movzx   r11d, word ptr [rcx + DGST_SPARSE_ENTRY.key_len]
    cmp     r11d, r13d
    jne     @@next

    ; Exact byte-by-byte key verification
    push    rax
    push    rcx
    push    rdx
    push    rsi
    push    rdi
    mov     rdi, [rcx + DGST_SPARSE_ENTRY.file_offset]
    add     rdi, rsi                          ; Mapped key bytes
    mov     rsi, r12                          ; Query key bytes
    mov     ecx, r13d
    repe    cmpsb
    pop     rdi
    pop     rsi
    pop     rdx
    pop     rcx
    pop     rax
    je      @@matched

@@next:
    inc     edx
    and     edx, r9d
    inc     r10d
    jmp     @@probe

@@matched:
    ; Increment Beaconism residency heat (saturating at 0FFFFh)
    movzx   eax, word ptr [rcx + DGST_SPARSE_ENTRY.heat]
    cmp     eax, 0FFFFh
    jae     @@heat_capped
    inc     eax
    mov     word ptr [rcx + DGST_SPARSE_ENTRY.heat], ax
@@heat_capped:

    test    r14, r14
    jz      @@ret_offset
    mov     [r14], rcx

@@ret_offset:
    mov     rax, [rcx + DGST_SPARSE_ENTRY.file_offset]
    jmp     @@exit

@@not_found:
    test    r14, r14
    jz      @@ret_neg1
    mov     qword ptr [r14], 0
@@ret_neg1:
    mov     rax, -1

@@exit:
    add     rsp, 28h                    ; Match prologue: 6 pushes + 28h
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GenesisIdx_Lookup ENDP

; ==============================================================================
; GenesisIdx_MaterializeRecord (GN05-GN06 Wiring)
; Reads the name|synopsis record at pEntry->file_offset, interns both terms
; into genesis_core via GenesisDictIntern, links concept -> synopsis via
; GenesisEdgeAdd, and primes associative activation via GenesisAim.
; RCX = DGST_INDEX_STATE* pState
; RDX = const DGST_SPARSE_ENTRY* pEntry
; R8 = uint32_t* pOutConceptId (optional)
; R9 = uint32_t* pOutSynopsisId (optional)
; [rsp+28h] = caller-owned Genesis core state
; Returns: EAX = 1 on success, 0 on failure
; ==============================================================================
ALIGN 16
GenesisIdx_MaterializeRecord PROC FRAME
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
    sub     rsp, 340h                         ; 32B shadow + 256B key buf + 512B syn buf + align
    .allocstack 340h
    .endprolog

    test    rcx, rcx
    jz      @@fail
    test    rdx, rdx
    jz      @@fail

    mov     rbx, rcx                          ; RBX = pState
    mov     r12, rdx                          ; R12 = pEntry
    mov     r14, r8                           ; R14 = pOutConceptId
    mov     r15, r9                           ; R15 = pOutSynopsisId
    mov     r13, [rsp + 3A0h]                 ; R13 = caller-owned Genesis state
    test    r13, r13
    jz      @@fail
    mov     rsi, [rbx + DGST_INDEX_STATE.pView]
    test    rsi, rsi
    jz      @@fail

    mov     rax, [r12 + DGST_SPARSE_ENTRY.file_offset]
    movzx   ecx, word ptr [r12 + DGST_SPARSE_ENTRY.line_len]
    movzx   edx, word ptr [r12 + DGST_SPARSE_ENTRY.key_len]

    ; Bounds check against mapped file size
    mov     r8, rax
    add     r8, rcx
    cmp     r8, [rbx + DGST_INDEX_STATE.cbFile]
    ja      @@fail

    add     rsi, rax                          ; RSI = record start in mapped view

    ; Copy null-terminated concept name into [rsp + 30h]
    cmp     edx, 255                          ; MAX_KEY_COMPARE_LEN - 1
    jbe     @@copy_key
    mov     edx, 255
@@copy_key:
    lea     rdi, [rsp + 30h]                 ; pointer is computed before the two pushes
    push    rsi
    push    rcx
    mov     ecx, edx
    rep     movsb
    mov     byte ptr [rdi], 0
    pop     rcx
    pop     rsi

    ; Intern concept key: RCX=Genesis state, RDX=string, R8D=length.
    mov     dword ptr [rsp + 304h], edx       ; preserve key length before loading RDX
    mov     dword ptr [rsp + 314h], ecx       ; preserve full line length across call
    mov     rcx, r13                         ; Genesis core state pointer
    lea     rdx, [rsp + 30h]
    mov     r8d, dword ptr [rsp + 304h]
    call    GenesisDictIntern

    mov     dword ptr [rsp + 318h], eax       ; preserve concept ID without overlapping state pointer
    test    r14, r14
    jz      @@check_synopsis
    mov     [r14], eax

@@check_synopsis:
    ; Check if record contains '|synopsis' after key_len
    mov     edx, dword ptr [rsp + 304h]       ; restore key length
    mov     ecx, dword ptr [rsp + 314h]       ; restore full line length
    mov     eax, edx                          ; EAX = key_len
    inc     eax                               ; Skip '|'
    cmp     eax, ecx
    jae     @@aim_only                        ; No synopsis payload; prime concept only

    sub     ecx, eax                          ; ECX = synopsis byte length
    cmp     ecx, 511                          ; MAX_SYNOPSIS_LEN - 1
    jbe     @@copy_syn
    mov     ecx, 511
@@copy_syn:
    ; RSI still points at record start (popped above); advance past key + '|'
    mov     DWORD PTR [rsp + 300h], eax       ; Save key_len + 1 in stack slot (R8 is volatile)
    mov     r8d, DWORD PTR [rsp + 300h]       ; Load back into R8D for immediate use
    add     rsi, r8                           ; RSI = synopsis start
    mov     dword ptr [rsp + 310h], ecx       ; preserve synopsis length before rep movsb consumes RCX
    lea     rdi, [rsp + 130h]
    rep     movsb
    mov     byte ptr [rdi], 0

    ; Intern synopsis: RCX=Genesis state, RDX=string, R8D=synopsis length.
    mov     rcx, r13                         ; Genesis core state pointer
    lea     rdx, [rsp + 130h]
    mov     r8d, dword ptr [rsp + 310h]
    call    GenesisDictIntern
    mov     edi, eax                          ; EDI = synopsisSymbolId

    test    r15, r15
    jz      @@add_edge
    mov     [r15], edi

@@add_edge:
    ; GenesisEdgeAdd(uint32_t srcId, uint32_t dstId, uint32_t weightQ16)
    mov     rcx, r13                         ; Genesis core state pointer
    mov     edx, dword ptr [rsp + 318h]       ; source concept ID
    mov     r8d, edi                          ; destination synopsis ID
    mov     r9d, 00010000h                    ; 1.0 in Q16.16 fixed point
    call    GenesisEdgeAdd

@@aim_only:
    ; GenesisAim(uint32_t targetSymbolId, uint32_t impulseQ16)
    mov     rcx, r13                         ; Genesis core state pointer
    mov     edx, dword ptr [rsp + 318h]       ; target concept ID
    mov     r8d, 00010000h                    ; impulse Q16.16
    call    GenesisAim

    mov     eax, 1
    jmp     @@exit

@@fail:
    xor     eax, eax

@@exit:
    add     rsp, 340h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GenesisIdx_MaterializeRecord ENDP

; ==============================================================================
; GenesisIdx_ReadKey
; RCX = DGST_ACTIVE_RECORD* pActiveRecord
; RDX = GENESIS_IDX_CTX* pCtx
; R8 = BYTE* pOutBuffer
; R9 = DWORD outBufferCap
; Returns EAX = bytes copied or 0 on error
; ==============================================================================
ALIGN 16
GenesisIdx_ReadKey PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    mov     rbx, rdx                      ; RBX = GENESIS_IDX_CTX*
    mov     rax, [rcx + 0]                ; DGST_ACTIVE_RECORD.RecordId (placeholder offset)
    ; NOTE: DGST_ACTIVE_RECORD layout must match genesis_sparse_indexer's struct
    ; For now, key offset at +0, key len at +8
    mov     rax, [rcx]
    movzx   edx, word ptr [rcx + 8]

    lea     rcx, [rax + rdx]
    cmp     rcx, [rbx + 24]               ; FileSize at offset 24 in GENESIS_IDX_CTX
    ja      @fail
    test    edx, edx
    jz      @fail
    cmp     edx, r9d
    jae     @fail

    mov     rcx, [rbx + 16]               ; pFileBase at offset 16
    add     rcx, rax
    mov     rax, r8                       ; RAX = dest ptr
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

; ==============================================================================
; GenesisIdx_ReadPayload
; RCX = DGST_ACTIVE_RECORD* pActiveRecord
; RDX = GENESIS_IDX_CTX* pCtx
; R8 = BYTE* pOutBuffer
; R9 = DWORD outBufferCap
; Returns EAX = bytes copied or 0 on error
; ==============================================================================
ALIGN 16
GenesisIdx_ReadPayload PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    mov     rbx, rdx                      ; RBX = GENESIS_IDX_CTX*
    mov     rax, [rcx]                    ; PayloadFileOffset
    movzx   edx, word ptr [rcx + 8]       ; PayloadLen

    lea     rcx, [rax + rdx]
    cmp     rcx, [rbx + 24]               ; FileSize
    ja      @fail
    cmp     edx, r9d
    jae     @fail

    mov     rcx, [rbx + 16]               ; pFileBase
    add     rcx, rax
    mov     rax, r8                       ; RAX = dest ptr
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

; ==============================================================================
; GenesisIdx_EvictBeaconStep
; Advances Beaconism clock-hand eviction cursor across sparse buckets.
; RCX = DGST_INDEX_STATE* pState
; EDX = uint32_t sweepBudget
; Returns: EAX = number of buckets evicted in this pass
; ==============================================================================
ALIGN 16
GenesisIdx_EvictBeaconStep PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    test    rcx, rcx
    jz      @@zero
    test    edx, edx
    jz      @@zero

    mov     rbx, rcx                      ; RBX = pState
    mov     r8, [rbx + DGST_INDEX_STATE.pBuckets]
    test    r8, r8
    jz      @@zero

    mov     r9d, [rbx + DGST_INDEX_STATE.capacity]
    test    r9d, r9d
    jz      @@zero

    mov     r10d, [rbx + DGST_INDEX_STATE.evict_cursor]
    xor     eax, eax                      ; EAX = evicted count

@@sweep:
    cmp     r10d, r9d
    jb      @@idx_ok
    xor     r10d, r10d
    inc     qword ptr [rbx + DGST_INDEX_STATE.epoch]

@@idx_ok:
    mov     r11d, r10d
    imul    r11, SIZEOF DGST_SPARSE_ENTRY
    add     r11, r8
    cmp     word ptr [r11 + DGST_SPARSE_ENTRY.flags], 1   ; DGST_SLOT_ACTIVE
    jne     @@advance

    movzx   r12d, word ptr [r11 + DGST_SPARSE_ENTRY.heat]
    test    r12d, r12d
    jz      @@do_evict

    dec     r12d
    mov     word ptr [r11 + DGST_SPARSE_ENTRY.heat], r12w
    jmp     @@advance

@@do_evict:
    mov     word ptr [r11 + DGST_SPARSE_ENTRY.flags], 2   ; DGST_SLOT_EVICTED
    inc     eax

    mov     r12d, [rbx + DGST_INDEX_STATE.count]
    test    r12d, r12d
    jz      @@advance
    dec     r12d
    mov     [rbx + DGST_INDEX_STATE.count], r12d

@@advance:
    inc     r10d
    dec     edx
    jnz     @@sweep

    mov     [rbx + DGST_INDEX_STATE.evict_cursor], r10d

    add     rsp, 20h
    pop     rbx
    ret

@@zero:
    xor     eax, eax
    add     rsp, 20h
    pop     rbx
    ret
GenesisIdx_EvictBeaconStep ENDP

END

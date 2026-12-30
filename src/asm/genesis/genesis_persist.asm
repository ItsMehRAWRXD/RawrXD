; ==============================================================================
; genesis_persist.asm — RAMF v2 Save/Load with directory, checksums, alignment
; Pure MASM x64 | Zero-CRT | Windows x64 ABI | Transactional publication
; Implements Genesis_Save, Genesis_Load, Genesis_BuildRamfDirectory
; ==============================================================================

INCLUDE genesis_g19.inc

EXTERNDEF GenesisCrc64_Compute:PROC
EXTERN ExitProcess:PROC

; Win32 CreateFile creation disposition used for collision-safe temp files.
CREATE_NEW EQU 1

.DATA
ALIGN 8
; Temporary file suffix: L".tmp"
szTmpSuffix       DW '.', 't', 'm', 'p', 0

; Zero buffer for alignment padding (64 bytes)
szZeroPad         BYTE 64 DUP(0)
szMkLoadArgsOk    DB "LOAD_ARGS_OK",13,10,0
szDbgHdrConcepts  DB "HDR_CONCEPTS=",0
szDbgNewline      DB 13,10,0
szMkLoadCommit    DB "LOAD_COMMIT",13,10,0
szMkLoadSizeOk    DB "LOAD_SIZE_OK",13,10,0
szMkLoadOpenOk    DB "LOAD_OPEN_OK",13,10,0
szMkLoadOpenCall  DB "LOAD_OPEN_CALL",13,10,0
szMkHdrReadOk     DB "HDR_READ_OK",13,10,0
szMkHdrMagicOk    DB "HDR_MAGIC_OK",13,10,0
szMkHdrVersionOk  DB "HDR_VERSION_OK",13,10,0
szMkHdrSectionsOk DB "HDR_SECTION_COUNT_OK",13,10,0
szMkHdrCountsOk   DB "HDR_COUNTS_OK",13,10,0
szMkHdrBoundsOk   DB "HDR_BOUNDS_OK",13,10,0
szMkHdrValidOk    DB "HDR_VALIDATION_OK",13,10,0
szMkDirReadBegin  DB "DIR_READ_BEGIN",13,10,0
szMkDirReadOk     DB "DIR_READ_OK",13,10,0
szMkDirValidOk    DB "DIR_VALIDATION_OK",13,10,0
szMkReconBegin    DB "RECONSTRUCTION_BEGIN",13,10,0
szMkSecCopyBegin  DB "SEC_COPY_BEGIN",13,10,0
szMkSecCrcOk      DB "SEC_CRC_OK",13,10,0

.CODE

; ------------------------------------------------------------------------------
; CheckedMul64: RCX = multiplicand, RDX = multiplier
;   RAX = product on success, CF = 1 on unsigned overflow
; ------------------------------------------------------------------------------
CheckedMul64 PROC FRAME
    .ENDPROLOG
    mov     rax, rcx
    mul     rdx                ; RDX:RAX = RCX * RDX
    test    rdx, rdx           ; high dword nonzero => unsigned overflow
    jnz     cm_overflow
    clc
    ret
cm_overflow:
    stc
    ret
CheckedMul64 ENDP

; ------------------------------------------------------------------------------
; CheckedAdd64: RCX = addend1, RDX = addend2
;   RAX = sum on success, CF = 1 on unsigned overflow
; ------------------------------------------------------------------------------
CheckedAdd64 PROC FRAME
    .ENDPROLOG
    mov     rax, rcx
    add     rax, rdx
    jc      ca_overflow
    clc
    ret
ca_overflow:
    stc
    ret
CheckedAdd64 ENDP

; ------------------------------------------------------------------------------
; AlignUp64: RAX = value -> RAX = value rounded up to 64-byte boundary
; ------------------------------------------------------------------------------
AlignUp64 PROC FRAME
    .ENDPROLOG
    add     rax, 63
    and     rax, -64
    ret
AlignUp64 ENDP

; ------------------------------------------------------------------------------
; SectionSourcePtr: RCX = pCtx, RDX = sec_id -> RAX = source buffer pointer
; Returns NULL for unknown section IDs or null context.
; ------------------------------------------------------------------------------
SectionSourcePtr PROC FRAME
    .ENDPROLOG
    test    rcx, rcx
    jz      ssp_null
    cmp     edx, SEC_ID_CONCEPTS
    je      ssp_concepts
    cmp     edx, SEC_ID_CSR_ROW_PTR
    je      ssp_rowptr
    cmp     edx, SEC_ID_CSR_EDGES
    je      ssp_edges
    cmp     edx, SEC_ID_PROVENANCE
    je      ssp_prov
    cmp     edx, SEC_ID_LEXICON_STR
    je      ssp_lexicon
    cmp     edx, SEC_ID_TRIPLES
    je      ssp_triples
    jmp     ssp_null
ssp_concepts:
    mov     rax, [rcx].GENESIS_CTX.pConcepts
    ret
ssp_rowptr:
    mov     rax, [rcx].GENESIS_CTX.pRowPtr
    ret
ssp_edges:
    mov     rax, [rcx].GENESIS_CTX.pEdges
    ret
ssp_prov:
    mov     rax, [rcx].GENESIS_CTX.pProvenance
    ret
ssp_lexicon:
    mov     rax, [rcx].GENESIS_CTX.pLexicon
    ret
ssp_triples:
    mov     rax, [rcx].GENESIS_CTX.pTriples
    ret
ssp_null:
    xor     rax, rax
    ret
SectionSourcePtr ENDP

; ------------------------------------------------------------------------------
; SectionDestPtr: RCX = pCtx, RDX = sec_id -> RAX = destination buffer pointer
; Used by Genesis_Load to know where to hydrate each section.
; Returns NULL for unknown section IDs or null context.
; ------------------------------------------------------------------------------
SectionDestPtr PROC FRAME
    .ENDPROLOG
    test    rcx, rcx
    jz      sdp_null
    cmp     edx, SEC_ID_CONCEPTS
    je      sdp_concepts
    cmp     edx, SEC_ID_CSR_ROW_PTR
    je      sdp_rowptr
    cmp     edx, SEC_ID_CSR_EDGES
    je      sdp_edges
    cmp     edx, SEC_ID_PROVENANCE
    je      sdp_prov
    cmp     edx, SEC_ID_LEXICON_STR
    je      sdp_lexicon
    cmp     edx, SEC_ID_TRIPLES
    je      sdp_triples
    jmp     sdp_null
sdp_concepts:
    mov     rax, [rcx].GENESIS_CTX.pConcepts
    ret
sdp_rowptr:
    mov     rax, [rcx].GENESIS_CTX.pRowPtr
    ret
sdp_edges:
    mov     rax, [rcx].GENESIS_CTX.pEdges
    ret
sdp_prov:
    mov     rax, [rcx].GENESIS_CTX.pProvenance
    ret
sdp_lexicon:
    mov     rax, [rcx].GENESIS_CTX.pLexicon
    ret
sdp_triples:
    mov     rax, [rcx].GENESIS_CTX.pTriples
    ret
sdp_null:
    xor     rax, rax
    ret
SectionDestPtr ENDP

; ------------------------------------------------------------------------------
; WStrLenW: RCX = pointer to null-terminated WCHAR string
;   RAX = character count (excluding null terminator)
; ------------------------------------------------------------------------------
WStrLenW PROC FRAME
    .ENDPROLOG

    xor     rax, rax
wsl_loop:
    cmp     WORD PTR [rcx + rax*2], 0
    je      wsl_done
    inc     rax
    jmp     wsl_loop
wsl_done:
    ret
WStrLenW ENDP

; ==============================================================================
; Genesis_Save: RCX = pCtx, RDX = pPathW -> EAX = GEN_OK / err
;
; Execution sequence:
;   1. Validate live context and path
;   2. Build six-section directory via Genesis_BuildRamfDirectory
;   3. Calculate final file size with checked arithmetic
;   4. Calculate section checksums (CRC64/XZ per section)
;   5. Create temporary output file
;   6. Write 64-byte RAMF header
;   7. Write 288-byte section directory
;   8. Write 32-byte initial alignment padding
;   9. Write all six payloads with alignment padding
;  10. Compute and write file CRC64
;  11. Flush and verify complete file
;  12. Atomically replace destination via MoveFileExW
;  13. Return verified success
; ==============================================================================
PUBLIC Genesis_Save
Genesis_Save PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    push    r12
    .PUSHREG r12
    push    r13
    .PUSHREG r13
    push    r14
    .PUSHREG r14
    push    r15
    .PUSHREG r15
    sub     rsp, 0600h
    .ALLOCSTACK 0600h
    .ENDPROLOG

    ; Stack layout (offsets relative to RSP after prologue):
    ;   [rsp+0000h..001Fh]  shadow space (32 bytes)
    ;   [rsp+0020h..013Fh]  directory buffer (288 bytes = 6 * 48)
    ;   [rsp+0140h]         hSaveFile (QWORD)
    ;   [rsp+0148h]         pFileImage (QWORD)
    ;   [rsp+0150h]         total_file_size (QWORD)
    ;   [rsp+0158h]         pPathW saved (QWORD)
    ;   [rsp+0160h]         temp_wchar_count (QWORD)
    ;   [rsp+0168h..0567h]  temp path buffer (1024 bytes = 512 WCHARs)

    ; Initialize cleanup state before any fallible call.
    mov     QWORD PTR [rsp + 0140h], 0 ; hSaveFile
    mov     QWORD PTR [rsp + 0148h], 0 ; pFileImage
    mov     DWORD PTR [rsp + 0164h], 0 ; temp_owned

    test    rcx, rcx
    jz      save_bad
    test    rdx, rdx
    jz      save_bad

    mov     rbx, rcx                ; rbx = pCtx (nonvolatile)
    mov     [rsp + 0158h], rdx      ; save pPathW on stack

    ; ------------------------------------------------------------------
    ; Step 1: Build six-section directory via Genesis_BuildRamfDirectory
    ; ------------------------------------------------------------------
    lea     rdx, [rsp + 0020h]      ; directory buffer
    mov     rcx, rbx
    call    Genesis_BuildRamfDirectory
    test    eax, eax
    jnz     save_bad

    ; ------------------------------------------------------------------
    ; Step 2: Calculate final file size with checked arithmetic
    ; Walk all 6 descriptors, compute max(file_offset + byte_length),
    ; then align up to 64 bytes.
    ; ------------------------------------------------------------------
    xor     r12, r12                ; r12 = section index
    xor     r13, r13                ; r13 = max end offset
    lea     rdi, [rsp + 0020h]      ; rdi = directory buffer cursor

calc_loop:
    cmp     r12d, RAMF_SECTION_COUNT
    jae     calc_done

    ; file_offset = descriptor[+08h] (DQ)
    mov     rax, QWORD PTR [rdi + 08h]
    ; byte_length = descriptor[+10h] (DQ)
    mov     rdx, QWORD PTR [rdi + 10h]
    ; checked add: end = file_offset + byte_length
    mov     rcx, rax
    call    CheckedAdd64
    jc      save_overflow
    ; update max end offset
    cmp     rax, r13
    cmova   r13, rax

    add     rdi, RAMF_SECTION_DESC_SIZE   ; advance to next descriptor (48 bytes)
    inc     r12d
    jmp     calc_loop

calc_done:
    ; r13 = max end offset, align up to 64 bytes
    mov     rax, r13
    call    AlignUp64
    ; WriteFile's byte-count parameter is DWORD-sized on Win32.  Reject an
    ; unrepresentable image rather than truncating the requested write.
    mov     rdx, 0FFFFFFFFh
    cmp     rax, rdx
    ja      save_overflow
    mov     [rsp + 0150h], rax       ; total_file_size
    mov     r14, rax                ; r14 = total_file_size (nonvolatile)

    ; ------------------------------------------------------------------
    ; Step 3: Allocate in-memory file image buffer
    ; ------------------------------------------------------------------
    xor     ecx, ecx               ; lpAddress = NULL
    mov     rdx, r14                ; dwSize = byte count
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    test    rax, rax
    jz      save_oom
    mov     [rsp + 0148h], rax      ; pFileImage

    ; ------------------------------------------------------------------
    ; Step 4: Build RAMF header in file image at offset 0x00 (64 bytes)
    ; ------------------------------------------------------------------
    mov     rdi, [rsp + 0148h]      ; rdi = pFileImage
    xor     eax, eax
    mov     ecx, 16                 ; 64 bytes / 4 = 16 dwords
    rep     stosd                   ; zero the entire header

    mov     rdi, [rsp + 0148h]      ; rep stosd advanced RDI past header

    mov     DWORD PTR [rdi + 00h], RAMF_MAGIC_V2
    mov     WORD PTR  [rdi + 04h], RAMF_VERSION_V3
    mov     WORD PTR  [rdi + 06h], RAMF_SECTION_COUNT
    mov     DWORD PTR [rdi + 08h], 0               ; flags
    mov     eax, [rbx].GENESIS_CTX.concept_count
    mov     DWORD PTR [rdi + 0Ch], eax
    mov     eax, [rbx].GENESIS_CTX.edge_count
    mov     DWORD PTR [rdi + 10h], eax
    mov     eax, [rbx].GENESIS_CTX.prov_count
    mov     DWORD PTR [rdi + 14h], eax
    mov     eax, [rbx].GENESIS_CTX.triple_count
    mov     DWORD PTR [rdi + 18h], eax
    mov     eax, [rbx].GENESIS_CTX.lexicon_used
    mov     DWORD PTR [rdi + 1Ch], eax
    mov     QWORD PTR [rdi + 20h], r14             ; total_file_size
    mov     QWORD PTR [rdi + 28h], 0               ; file_crc64 = 0 (filled later)
    mov     DWORD PTR [rdi + 30h], RAMF_FIRST_PAYLOAD_OFFSET
    mov     DWORD PTR [rdi + 34h], 0               ; reserved0
    mov     rax, [rbx].GENESIS_CTX.authoritative_generation
    mov     QWORD PTR [rdi + 38h], rax             ; authoritative generation

    ; ------------------------------------------------------------------
    ; Step 5: For each section, copy payload into file image and compute
    ; section CRC64. Store the CRC64 in the directory buffer on the stack.
    ; ------------------------------------------------------------------
    xor     r12, r12                ; r12 = section index
    lea     rdi, [rsp + 0020h]      ; rdi = directory buffer cursor

write_loop:
    cmp     r12d, RAMF_SECTION_COUNT
    jae     write_done

    ; Get source buffer from context for this section's sec_id
    mov     rax, QWORD PTR [rdi + 00h]      ; sec_id
    mov     rcx, rbx                        ; pCtx
    mov     rdx, rax                        ; sec_id
    call    SectionSourcePtr                ; RAX = source buffer or NULL
    test    rax, rax
    jz      write_sec_empty                 ; NULL source => empty section

    mov     r13, rax                        ; r13 = source buffer

    ; Get byte_length from descriptor
    mov     rdx, QWORD PTR [rdi + 10h]      ; byte_length
    test    rdx, rdx
    jz      write_sec_empty                 ; zero-length section

    ; Copy payload: rep movsb from r13 to (pFileImage + file_offset)
    mov     rax, QWORD PTR [rdi + 08h]      ; file_offset
    mov     r15, [rsp + 0148h]              ; pFileImage
    add     r15, rax                        ; dest = pFileImage + file_offset
    mov     rcx, rdx                        ; byte count
    mov     rsi, r13                        ; source
    mov     rdi, r15                        ; dest
    rep     movsb                           ; copies payload

    ; rdi was clobbered by rep movsb. Recompute directory pointer.
    mov     rax, r12
    imul    rax, RAMF_SECTION_DESC_SIZE
    lea     rdi, [rsp + 0020h]
    add     rdi, rax                        ; rdi back to descriptor

    ; Compute section CRC64 over the payload bytes
    ; Hash the captured destination bytes, not mutable live arena memory.
    mov     rcx, [rsp + 0148h]
    add     rcx, QWORD PTR [rdi + 08h]
    mov     rdx, QWORD PTR [rdi + 10h]      ; byte_length
    call    GenesisCrc64_Compute            ; RAX = CRC64/XZ
    mov     QWORD PTR [rdi + 20h], rax      ; store sec_crc64 in descriptor

    add     rdi, RAMF_SECTION_DESC_SIZE
    inc     r12d
    jmp     write_loop

write_sec_empty:
    ; Empty section: sec_crc64 = 0
    mov     QWORD PTR [rdi + 20h], 0
    add     rdi, RAMF_SECTION_DESC_SIZE
    inc     r12d
    jmp     write_loop

write_done:

    ; ------------------------------------------------------------------
    ; Step 6: Copy updated directory (with checksums) to file image at 0x40
    ; ------------------------------------------------------------------
    mov     rcx, (RAMF_SECTION_COUNT * RAMF_SECTION_DESC_SIZE) / 8   ; 36 qwords
    lea     rsi, [rsp + 0020h]       ; source: directory buffer on stack
    mov     rdi, [rsp + 0148h]       ; dest: pFileImage
    add     rdi, 40h                 ; offset 0x40
    rep     movsq

    ; ------------------------------------------------------------------
    ; Step 7: Compute file CRC64 over the entire image (file_crc64 field = 0)
    ; ------------------------------------------------------------------
    mov     rcx, [rsp + 0148h]       ; pFileImage
    mov     rdx, [rsp + 0150h]       ; total_file_size
    call    GenesisCrc64_Compute     ; RAX = file CRC64/XZ

    ; Write file CRC64 into header at offset 0x28
    mov     rdi, [rsp + 0148h]       ; pFileImage
    mov     QWORD PTR [rdi + 28h], rax

    ; ------------------------------------------------------------------
    ; Step 8: Create temporary output file
    ; Build temp path = pPathW + L".tmp"
    ; ------------------------------------------------------------------
    mov     rsi, [rsp + 0158h]       ; rsi = pPathW

    ; Calculate WCHAR length of source path
    mov     rcx, rsi
    call    WStrLenW                 ; RAX = char count
    mov     [rsp + 0160h], rax       ; save char count

    ; Check there's room for ".tmp" (5 WCHARs including null)
    add     rax, 5
    cmp     rax, 512
    ja      save_bad                 ; path too long for our buffer

    ; Copy source path to temp path buffer
    lea     rdi, [rsp + 0168h]       ; rdi = temp path buffer
    mov     r15, rdi                 ; preserve buffer base while copying
    mov     rcx, [rsp + 0160h]       ; WCHAR count for REP MOVSW
    rep     movsw                    ; copy WCHARs

    ; Append L".tmp"
    mov     rcx, [rsp + 0160h]       ; rcx = index into temp path (char count)
    lea     rsi, szTmpSuffix         ; rsi = source: L".tmp"
    xor     rax, rax                 ; rax = suffix index
    lea     rdi, [r15 + rcx*2]       ; append immediately after copied path

copy_suffix:
    cmp     rax, 5
    je      suffix_done
    mov     r10w, WORD PTR [rsi + rax*2]
    mov     WORD PTR [rdi], r10w
    add     rdi, 2
    inc     rax
    jmp     copy_suffix
suffix_done:

    ; ------------------------------------------------------------------
    ; Step 9: CreateFileW for temp file
    ; ------------------------------------------------------------------
    mov     rcx, r15                 ; lpFileName = temp path buffer base
    mov     edx, GENERIC_WRITE
    mov     r8d, FILE_SHARE_READ
    xor     r9d, r9d
    ; CREATE_NEW prevents concurrent writers from sharing or replacing the
    ; same deterministic temporary path.  A collision fails closed.
    mov     QWORD PTR [rsp + 0020h], CREATE_NEW
    mov     QWORD PTR [rsp + 0028h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp + 0030h], 0
    call    CreateFileW
    cmp     rax, INVALID_HANDLE_VALUE
    je      save_io
    mov     [rsp + 0140h], rax       ; hSaveFile
    mov     DWORD PTR [rsp + 0164h], 1 ; temp_owned

    ; ------------------------------------------------------------------
    ; Step 10: WriteFile entire image to temp file
    ; ------------------------------------------------------------------
    mov     rcx, [rsp + 0140h]       ; hFile
    mov     rdx, [rsp + 0148h]       ; lpBuffer = pFileImage
    mov     r8d, DWORD PTR [rsp + 0150h] ; WriteFile DWORD byte count
    lea     r9, [rsp + 0028h]        ; lpNumberOfBytesWritten
    mov     DWORD PTR [rsp + 0028h], 0
    mov     QWORD PTR [rsp + 0020h], 0   ; lpOverlapped = NULL
    call    WriteFile
    test    eax, eax
    jz      save_close_io
    ; A successful WriteFile with a short count is not a committed image.
    mov     eax, DWORD PTR [rsp + 0028h]
    cmp     eax, DWORD PTR [rsp + 0150h]
    jne     save_close_io

    ; ------------------------------------------------------------------
    ; Step 11: FlushFileBuffers and CloseHandle for temp file
    ; ------------------------------------------------------------------
    mov     rcx, [rsp + 0140h]
    call    FlushFileBuffers
    test    eax, eax
    jz      save_close_io
    mov     rcx, [rsp + 0140h]
    call    CloseHandle
    mov     DWORD PTR [rsp + 0164h], 0 ; ownership transferred to MoveFileExW

    ; ------------------------------------------------------------------
    ; Step 12: MoveFileExW(tempPath, destPath, MOVEFILE_REPLACE_EXISTING)
    ; Atomic transactional publication
    ; ------------------------------------------------------------------
    mov     rcx, r15                 ; lpExistingFileName = temp path base
    mov     rdx, [rsp + 0158h]       ; lpNewFileName = pPathW (dest)
    mov     r8d, MOVEFILE_REPLACE_EXISTING or MOVEFILE_WRITE_THROUGH
    call    MoveFileExW
    test    eax, eax
    jz      save_move_fail

    ; ------------------------------------------------------------------
    ; Step 13: Free file image buffer and return success
    ; ------------------------------------------------------------------
    mov     rcx, [rsp + 0148h]
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    mov     eax, GEN_OK
    jmp     save_done

; ----- error paths -----

save_move_fail:
    ; MoveFileEx failed: delete temp file and return IO error
    mov     rcx, r15                 ; temp path base
    call    DeleteFileW
    jmp     save_io

save_close_io:
    mov     rcx, [rsp + 0140h]
    call    CloseHandle
save_io:
    mov     eax, GEN_ERR_IO
    mov     DWORD PTR [rsp + 0160h], eax
    cmp     DWORD PTR [rsp + 0164h], 0
    je      save_cleanup
    mov     rcx, r15
    call    DeleteFileW
    mov     DWORD PTR [rsp + 0164h], 0
    mov     eax, DWORD PTR [rsp + 0160h]
    jmp     save_cleanup

save_overflow:
    mov     eax, GEN_ERR_CAPACITY
    jmp     save_cleanup

save_oom:
    mov     eax, GEN_ERR_OOM
    jmp     save_cleanup

save_bad:
    mov     eax, GEN_ERR_ARGS

save_cleanup:
    ; Preserve the original status across VirtualFree.
    mov     DWORD PTR [rsp + 0160h], eax
    ; Free file image if allocated
    cmp     QWORD PTR [rsp + 0148h], 0
    jz      save_cleanup_done
    mov     rcx, [rsp + 0148h]
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
save_cleanup_done:
    mov     eax, DWORD PTR [rsp + 0160h]
    add     rsp, 0600h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret

save_done:
    add     rsp, 0600h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_Save ENDP

; ==============================================================================
; Genesis_Load: RCX = pCtx, RDX = pPathW -> EAX = GEN_OK / err
;
; Transactional hydration:
;   1. Validate live context and path
;   2. Open file, read entire image into memory
;   3. Read and validate RAMF header (magic, version, section_count, offsets)
;   4. Read and validate section directory (IDs, alignment, no overlap, range)
;   5. For each section: read payload into arena, verify CRC64
;   6. Verify file CRC64
;   7. Update context counts from header
;   8. Commit on success (all-or-nothing hydration)
; ==============================================================================
PUBLIC Genesis_Load
Genesis_Load PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    push    r12
    .PUSHREG r12
    push    r13
    .PUSHREG r13
    push    r14
    .PUSHREG r14
    push    r15
    .PUSHREG r15
    sub     rsp, 0600h
    .ALLOCSTACK 0600h
    .ENDPROLOG

    ; Stack layout:
    ;   [rsp+0000h..001Fh]  shadow space
    ;   [rsp+0020h..013Fh]  directory buffer (288 bytes)
    ;   [rsp+0140h]         hFile (QWORD)
    ;   [rsp+0148h]         pFileImage (QWORD)
    ;   [rsp+0150h]         file_size (QWORD)
    ;   [rsp+0158h]         pPathW saved (QWORD)

    test    rcx, rcx
    jz      load_bad
    test    rdx, rdx
    jz      load_bad

    mov     rbx, rcx                ; rbx = pCtx
    mov     [rsp + 0158h], rdx      ; save pPathW
    mov     QWORD PTR [rsp + 0140h], 0 ; hFile = NULL
    mov     QWORD PTR [rsp + 0148h], 0 ; pFileImage = NULL
    mov     QWORD PTR [rsp + 0150h], 0 ; file_size = 0
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkLoadArgsOk
    call    PrintA

    ; ------------------------------------------------------------------
    ; Step 1: Open file for reading
    ; ------------------------------------------------------------------
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkLoadOpenCall
    call    PrintA
    mov     rcx, [rsp + 0158h]      ; lpFileName (preserved across diagnostics)
    mov     edx, GENERIC_READ
    mov     r8d, FILE_SHARE_READ
    xor     r9d, r9d
    mov     QWORD PTR [rsp + 0020h], OPEN_EXISTING
    mov     QWORD PTR [rsp + 0028h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp + 0030h], 0
    call    CreateFileW
    cmp     rax, INVALID_HANDLE_VALUE
    je      load_open_err
    mov     [rsp + 0140h], rax      ; hFile
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkLoadOpenOk
    call    PrintA
    jmp     load_get_size

load_open_err:
    mov     eax, GEN_ERR_IO
    jmp     load_done

    ; ------------------------------------------------------------------
    ; Step 2: Get file size via SetFilePointerEx (seek to end)
    ; ------------------------------------------------------------------
load_get_size:
    mov     rcx, [rsp + 0140h]      ; hFile
    lea     rdx, [rsp + 0028h]      ; lpFileSize
    call    GetFileSizeEx
    test    eax, eax
    jz      load_close_io
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkLoadSizeOk
    call    PrintA
    mov     r12, QWORD PTR [rsp + 0028h]   ; file_size
    mov     [rsp + 0150h], r12

    ; ------------------------------------------------------------------
    ; Step 3: Allocate file image buffer and read entire file
    ; ------------------------------------------------------------------
    xor     ecx, ecx               ; lpAddress = NULL
    mov     rdx, r12                ; dwSize
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    test    rax, rax
    jz      load_close_oom
    mov     [rsp + 0148h], rax      ; pFileImage

    ; ReadFile(hFile, pFileImage, file_size, &bytesRead, NULL)
    mov     rcx, [rsp + 0140h]
    mov     rdx, [rsp + 0148h]      ; lpBuffer
    mov     r8, r12                 ; nNumberOfBytesToRead (64-bit)
    lea     r9, [rsp + 0028h]       ; lpNumberOfBytesRead
    mov     QWORD PTR [rsp + 0020h], 0   ; lpOverlapped
    call    ReadFile
    test    eax, eax
    jz      load_free_io_err
    mov     eax, DWORD PTR [rsp + 0028h]
    cmp     rax, r12
    jne     load_free_io_err

    mov     rcx, [rsp + 0140h]
    call    CloseHandle

    ; ------------------------------------------------------------------
    ; Step 4: Validate RAMF header
    ; ------------------------------------------------------------------
    mov     rdi, [rsp + 0148h]      ; rdi = pFileImage

    ; Check minimum file size (header + directory + padding to first payload)
    cmp     r12, RAMF_FIRST_PAYLOAD_OFFSET
    jb      load_corrupt

    ; Check magic
    cmp     DWORD PTR [rdi + 00h], RAMF_MAGIC_V2
    jne     load_magic
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkHdrMagicOk
    call    PrintA

    ; Check version.  V2 remains readable as a legacy snapshot; it carries
    ; no generation and is migrated to generation 1 on successful restore.
    movzx   eax, WORD PTR [rdi + 04h]
    cmp     eax, RAMF_VERSION_V2
    je      load_version_ok
    cmp     eax, RAMF_VERSION_V3
    jne     load_version
load_version_ok:
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkHdrVersionOk
    call    PrintA

    ; Check section count
    cmp     WORD PTR [rdi + 06h], RAMF_SECTION_COUNT
    jne     load_corrupt
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkHdrSectionsOk
    call    PrintA

    ; Check first payload offset
    cmp     DWORD PTR [rdi + 30h], RAMF_FIRST_PAYLOAD_OFFSET
    jne     load_corrupt
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkHdrReadOk
    call    PrintA

    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szDbgHdrConcepts
    call    PrintA
    cmp     QWORD PTR [rbx].GENESIS_CTX.hStdOut, 0
    je      load_hdr_quiet
    mov     ecx, DWORD PTR [rdi + 0Ch]
    call    PrintU32
load_hdr_quiet:
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szDbgNewline
    call    PrintA

    ; Check total_file_size matches actual file size
    mov     rax, QWORD PTR [rdi + 20h]
    cmp     rax, r12
    jne     load_corrupt
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkHdrBoundsOk
    call    PrintA

    ; Validate counts against context capacities
    mov     eax, DWORD PTR [rdi + 0Ch]      ; concept_count
    cmp     eax, [rbx].GENESIS_CTX.cap_concepts
    ja      load_corrupt
    mov     eax, DWORD PTR [rdi + 10h]      ; edge_count
    cmp     eax, [rbx].GENESIS_CTX.cap_edges
    ja      load_corrupt
    mov     eax, DWORD PTR [rdi + 14h]      ; prov_count
    cmp     eax, [rbx].GENESIS_CTX.cap_prov
    ja      load_corrupt
    mov     eax, DWORD PTR [rdi + 18h]      ; triple_count
    cmp     eax, [rbx].GENESIS_CTX.cap_triples
    ja      load_corrupt
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkHdrCountsOk
    call    PrintA

    ; ------------------------------------------------------------------
    ; Step 5: Copy directory from file image to stack buffer
    ; ------------------------------------------------------------------
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkDirReadBegin
    call    PrintA
    mov     rcx, (RAMF_SECTION_COUNT * RAMF_SECTION_DESC_SIZE) / 8   ; 36 qwords
    lea     rsi, [rdi + 40h]       ; source: directory in file image
    lea     rdi, [rsp + 0020h]     ; dest: directory buffer on stack
    rep     movsq
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkDirReadOk
    call    PrintA

    ; ------------------------------------------------------------------
    ; Step 6: Validate section directory
    ; Check: exactly 6 unique IDs, alignment, no overlap, within range
    ; ------------------------------------------------------------------
    lea     rdi, [rsp + 0020h]     ; directory buffer
    xor     r12, r12                ; outer loop index

dir_validate_outer:
    cmp     r12d, RAMF_SECTION_COUNT
    jae     dir_validate_done

    ; Get current section's sec_id
    mov     eax, DWORD PTR [rdi + 00h]
    ; Check valid range (1-6)
    cmp     eax, 1
    jb      load_corrupt
    cmp     eax, 6
    ja      load_corrupt

    ; Check for duplicate IDs (compare against all previous sections)
    xor     r13, r13                ; inner loop index
    lea     rsi, [rsp + 0020h]      ; start of directory

dir_check_dup:
    cmp     r13d, r12d
    je      dir_dup_checked         ; don't compare against self
    mov     rax, r13
    imul    rax, RAMF_SECTION_DESC_SIZE
    mov     r9d, DWORD PTR [rsi + rax + 00h]
    cmp     r9d, eax
    je      load_corrupt            ; duplicate found
dir_dup_next:
    inc     r13d
    jmp     dir_check_dup

dir_dup_checked:

    ; Check alignment: file_offset % 64 == 0
    mov     rax, QWORD PTR [rdi + 08h]   ; file_offset
    test    rax, 3Fh
    jnz     load_align

    ; Check: file_offset + byte_length <= total_file_size
    mov     rdx, QWORD PTR [rdi + 10h]   ; byte_length
    mov     rcx, rax
    call    CheckedAdd64
    jc      load_overflow
    cmp     rax, QWORD PTR [rsp + 0150h]   ; file_size
    ja      load_corrupt

    ; Check reserved fields are zero
    cmp     QWORD PTR [rdi + 28h], 0     ; reserved at +28h
    jne     load_corrupt

    add     rdi, RAMF_SECTION_DESC_SIZE
    inc     r12d
    jmp     dir_validate_outer

dir_validate_done:

    ; ------------------------------------------------------------------
    ; Step 7: Check for section range overlaps
    ; ------------------------------------------------------------------
    xor     r12, r12                ; outer index

dir_overlap_outer:
    cmp     r12d, RAMF_SECTION_COUNT
    jae     dir_overlap_done

    lea     rdi, [rsp + 0020h]
    mov     rax, r12
    imul    rax, RAMF_SECTION_DESC_SIZE
    add     rdi, rax
    mov     rax, QWORD PTR [rdi + 08h]      ; offset_a
    mov     rdx, QWORD PTR [rdi + 10h]      ; length_a
    add     rax, rdx                        ; end_a
    mov     r15, rax                        ; save end_a

    xor     r13, r13                ; inner index

dir_overlap_inner:
    cmp     r13d, RAMF_SECTION_COUNT
    jae     dir_overlap_next_outer

    cmp     r13d, r12d
    je      dir_overlap_inner_next  ; skip self

    lea     rsi, [rsp + 0020h]
    mov     rax, r13
    imul    rax, RAMF_SECTION_DESC_SIZE
    add     rsi, rax
    mov     rcx, QWORD PTR [rsi + 08h]      ; offset_b
    mov     rdx, QWORD PTR [rsi + 10h]      ; length_b
    add     rcx, rdx                        ; end_b

    ; Check overlap: offset_a < end_b AND offset_b < end_a
    mov     rax, QWORD PTR [rdi + 08h]      ; offset_a
    cmp     rax, rcx                        ; offset_a vs end_b
    jge     dir_overlap_inner_next
    mov     rax, QWORD PTR [rsi + 08h]      ; offset_b
    cmp     rax, r15                        ; offset_b vs end_a
    jge     dir_overlap_inner_next
    jmp     load_corrupt                    ; overlap detected

dir_overlap_inner_next:
    inc     r13d
    jmp     dir_overlap_inner

dir_overlap_next_outer:
    inc     r12d
    jmp     dir_overlap_outer

dir_overlap_done:

    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkDirValidOk
    call    PrintA
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkReconBegin
    call    PrintA

    ; ------------------------------------------------------------------
    ; Step 8a: Read-only CRC preflight.  Do not touch live arenas until the
    ; complete source image has passed every section and file checksum.
    ; ------------------------------------------------------------------
    xor     r12d, r12d
    lea     rdi, [rsp + 0020h]
load_preflight_loop:
    cmp     r12d, RAMF_SECTION_COUNT
    jae     load_preflight_file_crc
    mov     rax, QWORD PTR [rdi + 08h]
    mov     rdx, QWORD PTR [rdi + 10h]
    mov     rsi, [rsp + 0148h]
    add     rsi, rax
    mov     rcx, rsi
    call    GenesisCrc64_Compute
    cmp     rax, QWORD PTR [rdi + 20h]
    jne     load_checksum
    add     rdi, RAMF_SECTION_DESC_SIZE
    inc     r12d
    jmp     load_preflight_loop

load_preflight_file_crc:
    mov     rdi, [rsp + 0148h]
    mov     r14, QWORD PTR [rdi + 28h]
    mov     QWORD PTR [rdi + 28h], 0
    mov     rcx, [rsp + 0148h]
    mov     rdx, QWORD PTR [rsp + 0150h]
    call    GenesisCrc64_Compute
    mov     rdi, [rsp + 0148h]
    mov     QWORD PTR [rdi + 28h], r14
    cmp     rax, r14
    jne     load_checksum

    ; ------------------------------------------------------------------
    ; Step 8b: Copy payload into arenas.  CRCs were already checked against
    ; the immutable file image, so this phase has no validation failure path.
    ; ------------------------------------------------------------------
    xor     r12, r12                ; section index
    lea     rdi, [rsp + 0020h]      ; directory buffer
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkSecCopyBegin
    call    PrintA

load_section_loop:
    cmp     r12d, RAMF_SECTION_COUNT
    jae     load_section_done

    ; Get destination buffer from context for this section's sec_id
    mov     rax, QWORD PTR [rdi + 00h]      ; sec_id
    mov     rcx, rbx                        ; pCtx
    mov     rdx, rax                        ; sec_id
    call    SectionDestPtr                  ; RAX = destination buffer or NULL
    test    rax, rax
    jz      load_sec_next                   ; NULL dest => skip

    mov     r13, rax                        ; r13 = destination buffer

    ; Get file_offset and byte_length from descriptor
    mov     rax, QWORD PTR [rdi + 08h]      ; file_offset
    mov     rdx, QWORD PTR [rdi + 10h]      ; byte_length

    ; Copy payload from file image to destination buffer
    test    rdx, rdx
    jz      load_sec_verify_crc             ; zero-length, skip copy

    mov     rsi, [rsp + 0148h]              ; pFileImage
    add     rsi, rax                        ; source = pFileImage + file_offset
    mov     rcx, rdx                        ; byte count
    mov     rdi, r13                        ; dest
    rep     movsb                           ; copy payload

    ; rdi was clobbered by rep movsb. Recompute directory pointer.
    mov     rax, r12
    imul    rax, RAMF_SECTION_DESC_SIZE
    lea     rdi, [rsp + 0020h]
    add     rdi, rax

load_sec_verify_crc:
    ; Verify section CRC64
    mov     rcx, r13                        ; input = destination buffer
    mov     rdx, QWORD PTR [rdi + 10h]      ; byte_length
    call    GenesisCrc64_Compute            ; RAX = computed CRC64
    cmp     rax, QWORD PTR [rdi + 20h]      ; compare with stored sec_crc64
    jne     load_checksum
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkSecCrcOk
    call    PrintA

load_sec_next:
    add     rdi, RAMF_SECTION_DESC_SIZE
    inc     r12d
    jmp     load_section_loop

load_section_done:

    ; ------------------------------------------------------------------
    ; Step 9: Verify file CRC64 over entire image
    ; ------------------------------------------------------------------
    ; The persisted file_crc64 field is excluded from its own checksum.
    ; Normalize it to zero while computing, then restore the stored value.
    mov     rdi, [rsp + 0148h]
    mov     r14, QWORD PTR [rdi + 28h]
    mov     QWORD PTR [rdi + 28h], 0
    mov     rcx, [rsp + 0148h]              ; pFileImage
    mov     rdx, QWORD PTR [rsp + 0150h]    ; file_size
    call    GenesisCrc64_Compute            ; RAX = computed file CRC64
    mov     rdi, [rsp + 0148h]              ; pFileImage
    mov     QWORD PTR [rdi + 28h], r14      ; restore stored file_crc64
    cmp     rax, r14                        ; compare with stored file_crc64
    jne     load_checksum

    ; ------------------------------------------------------------------
    ; Step 10: Update context counts from header
    ; Commit on success - all validation passed
    ; ------------------------------------------------------------------
    mov     rdi, [rsp + 0148h]              ; pFileImage
    mov     eax, DWORD PTR [rdi + 0Ch]
    mov     [rbx].GENESIS_CTX.concept_count, eax
    mov     eax, DWORD PTR [rdi + 10h]
    mov     [rbx].GENESIS_CTX.edge_count, eax
    mov     eax, DWORD PTR [rdi + 14h]
    mov     [rbx].GENESIS_CTX.prov_count, eax
    mov     eax, DWORD PTR [rdi + 18h]
    mov     [rbx].GENESIS_CTX.triple_count, eax
    mov     eax, DWORD PTR [rdi + 1Ch]
    mov     [rbx].GENESIS_CTX.lexicon_used, eax
    movzx   eax, WORD PTR [rdi + 04h]
    cmp     eax, RAMF_VERSION_V3
    jne     load_legacy_generation
    mov     rax, QWORD PTR [rdi + 38h]
    test    rax, rax
    jz      load_corrupt
    mov     [rbx].GENESIS_CTX.authoritative_generation, rax
    jmp     load_generation_done
load_legacy_generation:
    mov     QWORD PTR [rbx].GENESIS_CTX.authoritative_generation, 1
load_generation_done:
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkLoadCommit
    call    PrintA
    cmp     QWORD PTR [rbx].GENESIS_CTX.hStdOut, 0
    je      load_commit_quiet
    mov     ecx, [rbx].GENESIS_CTX.concept_count
    call    PrintU32
load_commit_quiet:
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szDbgNewline
    call    PrintA

    ; Rebuild the lookup index from reconstructed concept records.  The RAMF
    ; format persists concepts and hashes, but not the transient hash table.
    mov     r14, [rbx].GENESIS_CTX.pConceptHashTab
    mov     ecx, [rbx].GENESIS_CTX.hash_cap
    mov     eax, -1
    mov     rdi, r14
    rep     stosd
    xor     r12d, r12d
load_rehash_loop:
    cmp     r12d, [rbx].GENESIS_CTX.concept_count
    jae     load_rehash_done
    mov     rax, r12
    imul    rax, SIZEOF CONCEPT_REC
    mov     r13, [rbx].GENESIS_CTX.pConcepts
    add     r13, rax
    mov     eax, DWORD PTR [r13 + CONCEPT_REC.hash64]
    mov     ecx, [rbx].GENESIS_CTX.hash_cap
    dec     ecx
    and     eax, ecx
load_rehash_probe:
    cmp     DWORD PTR [r14 + rax*4], 0FFFFFFFFh
    je      load_rehash_slot
    inc     eax
    and     eax, ecx
    jmp     load_rehash_probe
load_rehash_slot:
    mov     DWORD PTR [r14 + rax*4], r12d
    inc     r12d
    jmp     load_rehash_loop
load_rehash_done:
    xor     eax, eax                        ; GEN_OK
    jmp     load_done

; ----- error paths -----

load_magic:
    mov     eax, GEN_ERR_MAGIC
    jmp     load_close_cleanup

load_version:
    mov     eax, GEN_ERR_VERSION
    jmp     load_close_cleanup

load_corrupt:
    mov     eax, GEN_ERR_CORRUPT
    jmp     load_close_cleanup

load_align:
    mov     eax, GEN_ERR_ALIGN
    jmp     load_close_cleanup

load_checksum:
    mov     eax, GEN_ERR_CHECKSUM
    jmp     load_close_cleanup

load_overflow:
    mov     eax, GEN_ERR_CAPACITY
    jmp     load_close_cleanup

load_close_io:
    mov     rcx, [rsp + 0140h]
    call    CloseHandle
    mov     eax, GEN_ERR_IO
    jmp     load_done

load_close_oom:
    mov     rcx, [rsp + 0140h]
    call    CloseHandle
    mov     eax, GEN_ERR_OOM
    jmp     load_done

load_free_io_err:
    mov     rcx, [rsp + 0148h]
    call    VirtualFree
    mov     rcx, [rsp + 0140h]
    call    CloseHandle
    mov     eax, GEN_ERR_IO
    jmp     load_done

load_bad:
    mov     eax, GEN_ERR_ARGS

load_close_cleanup:
    ; Preserve error code across CloseHandle (which clobbers EAX).
    mov     DWORD PTR [rsp + 0160h], eax
    mov     rcx, [rsp + 0140h]
    call    CloseHandle
    mov     eax, DWORD PTR [rsp + 0160h]

load_done:
    ; Preserve the loader result across cleanup Win32 calls.
    mov     DWORD PTR [rsp + 0160h], eax
    ; Free file image if allocated
    cmp     QWORD PTR [rsp + 0148h], 0
    jz      load_cleanup_done
    mov     rcx, [rsp + 0148h]
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
load_cleanup_done:
    mov     eax, DWORD PTR [rsp + 0160h]
    add     rsp, 0600h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_Load ENDP

; ==============================================================================
; Genesis_BuildRamfDirectory: RCX = pCtx, RDX = pRAMF_SEC_DESC[6]
; Builds live, canonical section descriptors with offsets, strides, lengths.
; Fixed: lexicon byte_length now correctly uses lexicon_used (not stale RAX).
; ==============================================================================
PUBLIC Genesis_BuildRamfDirectory
Genesis_BuildRamfDirectory PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 30h
    .ALLOCSTACK 30h
    .ENDPROLOG
    test    rcx, rcx
    jz      dir_bad
    test    rdx, rdx
    jz      dir_bad
    mov     rbx, rcx
    mov     rsi, rdx
    mov     r8, RAMF_FIRST_PAYLOAD_OFFSET
    ; Zero all descriptors before population, including reserved fields.
    xor     eax, eax
    mov     rdi, rsi
    mov     ecx, RAMF_SECTION_DESC_SIZE * RAMF_SECTION_COUNT
    rep     stosb

    ; Descriptor 1: concepts.
    mov     [rsi].RAMF_SEC_DESC.sec_id, SEC_ID_CONCEPTS
    mov     [rsi].RAMF_SEC_DESC.file_offset, r8
    mov     eax, [rbx].GENESIS_CTX.concept_count
    mov     [rsi].RAMF_SEC_DESC.record_count, eax
    mov     [rsi].RAMF_SEC_DESC.record_stride, SIZEOF CONCEPT_REC
    imul    rax, SIZEOF CONCEPT_REC
    mov     [rsi].RAMF_SEC_DESC.byte_length, rax
    add     r8, rax
    add     r8, 63
    and     r8, -64

    ; Descriptor 2: CSR row pointers.
    add     rsi, RAMF_SECTION_DESC_SIZE
    mov     [rsi].RAMF_SEC_DESC.sec_id, SEC_ID_CSR_ROW_PTR
    mov     [rsi].RAMF_SEC_DESC.file_offset, r8
    mov     eax, [rbx].GENESIS_CTX.concept_count
    inc     eax
    mov     [rsi].RAMF_SEC_DESC.record_count, eax
    mov     [rsi].RAMF_SEC_DESC.record_stride, 4
    imul    rax, 4
    mov     [rsi].RAMF_SEC_DESC.byte_length, rax
    add     r8, rax
    add     r8, 63
    and     r8, -64

    ; Descriptor 3: CSR edges.
    add     rsi, RAMF_SECTION_DESC_SIZE
    mov     [rsi].RAMF_SEC_DESC.sec_id, SEC_ID_CSR_EDGES
    mov     [rsi].RAMF_SEC_DESC.file_offset, r8
    mov     eax, [rbx].GENESIS_CTX.edge_count
    mov     [rsi].RAMF_SEC_DESC.record_count, eax
    mov     [rsi].RAMF_SEC_DESC.record_stride, SIZEOF CSR_EDGE
    imul    rax, SIZEOF CSR_EDGE
    mov     [rsi].RAMF_SEC_DESC.byte_length, rax
    add     r8, rax
    add     r8, 63
    and     r8, -64

    ; Descriptor 4: provenance.
    add     rsi, RAMF_SECTION_DESC_SIZE
    mov     [rsi].RAMF_SEC_DESC.sec_id, SEC_ID_PROVENANCE
    mov     [rsi].RAMF_SEC_DESC.file_offset, r8
    mov     eax, [rbx].GENESIS_CTX.prov_count
    mov     [rsi].RAMF_SEC_DESC.record_count, eax
    mov     [rsi].RAMF_SEC_DESC.record_stride, SIZEOF PROVENANCE_REC
    imul    rax, SIZEOF PROVENANCE_REC
    mov     [rsi].RAMF_SEC_DESC.byte_length, rax
    add     r8, rax
    add     r8, 63
    and     r8, -64

    ; Descriptor 5: lexicon byte pool.
    add     rsi, RAMF_SECTION_DESC_SIZE
    mov     [rsi].RAMF_SEC_DESC.sec_id, SEC_ID_LEXICON_STR
    mov     [rsi].RAMF_SEC_DESC.file_offset, r8
    mov     eax, [rbx].GENESIS_CTX.lexicon_used
    mov     [rsi].RAMF_SEC_DESC.record_count, eax
    mov     [rsi].RAMF_SEC_DESC.record_stride, 1
    mov     [rsi].RAMF_SEC_DESC.byte_length, rax
    add     r8, rax
    add     r8, 63
    and     r8, -64

    ; Descriptor 6: triples.
    add     rsi, RAMF_SECTION_DESC_SIZE
    mov     [rsi].RAMF_SEC_DESC.sec_id, SEC_ID_TRIPLES
    mov     [rsi].RAMF_SEC_DESC.file_offset, r8
    mov     eax, [rbx].GENESIS_CTX.triple_count
    mov     [rsi].RAMF_SEC_DESC.record_count, eax
    mov     [rsi].RAMF_SEC_DESC.record_stride, SIZEOF TRIPLE_REC
    imul    rax, SIZEOF TRIPLE_REC
    mov     [rsi].RAMF_SEC_DESC.byte_length, rax
    mov     eax, GEN_OK
    jmp     dir_done
dir_bad:
    mov     eax, GEN_ERR_ARGS
dir_done:
    add     rsp, 30h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_BuildRamfDirectory ENDP

; ------------------------------------------------------------------------------
; PrintU32: ECX = value -> writes decimal to stdout; EAX = 1 on full write
; ------------------------------------------------------------------------------
PUBLIC PrintU32
PrintU32 PROC FRAME
    sub     rsp, 58h
    .ALLOCSTACK 58h
    .ENDPROLOG
    mov     eax, ecx
    lea     r10, [rsp+50h]
    xor     r11d, r11d
    mov     r8d, 10
pu_loop:
    xor     edx, edx
    div     r8d
    add     dl, '0'
    dec     r10
    mov     BYTE PTR [r10], dl
    inc     r11d
    test    eax, eax
    jnz     pu_loop
    mov     QWORD PTR [rsp+30h], r10
    mov     DWORD PTR [rsp+2Ch], r11d
    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    test    rax, rax
    jz      pu_fail
    cmp     rax, INVALID_HANDLE_VALUE
    je      pu_fail
    mov     rcx, rax
    mov     rdx, QWORD PTR [rsp+30h]
    mov     r8d, DWORD PTR [rsp+2Ch]
    lea     r9, [rsp+28h]
    mov     DWORD PTR [rsp+28h], 0
    mov     QWORD PTR [rsp+20h], 0
    call    WriteFile
    test    eax, eax
    jz      pu_fail
    mov     eax, DWORD PTR [rsp+28h]
    cmp     eax, DWORD PTR [rsp+2Ch]
    jne     pu_fail
    mov     eax, 1
    add     rsp, 58h
    ret
pu_fail:
    xor     eax, eax
    add     rsp, 58h
    ret
PrintU32 ENDP

; ------------------------------------------------------------------------------
; Genesis_Verify: RCX = pCtx -> EAX = GEN_OK / err
; Full structural validation without modifying learned state.
; Validates counts/capacities, CSR row-pointer monotonicity, edge destinations,
; provenance source kinds, and triple subject/object references.
; Stack: push rbx (8) + sub rsp, 30h -> RSP ≡ 0 mod 16 before CALL
; ------------------------------------------------------------------------------
PUBLIC Genesis_Verify
Genesis_Verify PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 30h
    .ALLOCSTACK 30h
    .ENDPROLOG

    test    rcx, rcx
    jz      verify_bad
    mov     rbx, rcx                ; pCtx
    cmp     QWORD PTR [rbx].GENESIS_CTX.pConcepts, 0
    je      verify_bad

    ; Every persisted table is validated before any indexed dereference.
    ; Empty tables may be null; non-empty tables may not.
    mov     eax, [rbx].GENESIS_CTX.concept_count
    test    eax, eax
    jz      verify_no_concepts
    cmp     QWORD PTR [rbx].GENESIS_CTX.pConcepts, 0
    je      verify_bad
    cmp     QWORD PTR [rbx].GENESIS_CTX.pLexicon, 0
    je      verify_bad
    cmp     QWORD PTR [rbx].GENESIS_CTX.pConceptHashTab, 0
    je      verify_bad
verify_no_concepts:
    mov     eax, [rbx].GENESIS_CTX.edge_count
    test    eax, eax
    jz      verify_no_edges
    cmp     QWORD PTR [rbx].GENESIS_CTX.pEdges, 0
    je      verify_bad
verify_no_edges:
    mov     eax, [rbx].GENESIS_CTX.prov_count
    test    eax, eax
    jz      verify_no_prov
    cmp     QWORD PTR [rbx].GENESIS_CTX.pProvenance, 0
    je      verify_bad
verify_no_prov:
    mov     eax, [rbx].GENESIS_CTX.triple_count
    test    eax, eax
    jz      verify_no_triples
    cmp     QWORD PTR [rbx].GENESIS_CTX.pTriples, 0
    je      verify_bad
verify_no_triples:

    ; Validate concept count <= capacity
    mov     eax, [rbx].GENESIS_CTX.concept_count
    cmp     eax, [rbx].GENESIS_CTX.cap_concepts
    ja      verify_bad

    ; Validate edge count <= capacity
    mov     eax, [rbx].GENESIS_CTX.edge_count
    cmp     eax, [rbx].GENESIS_CTX.cap_edges
    ja      verify_bad

    ; Validate prov count <= capacity
    mov     eax, [rbx].GENESIS_CTX.prov_count
    cmp     eax, [rbx].GENESIS_CTX.cap_prov
    ja      verify_bad

    ; Validate triple count <= capacity
    mov     eax, [rbx].GENESIS_CTX.triple_count
    cmp     eax, [rbx].GENESIS_CTX.cap_triples
    ja      verify_bad

    ; Validate lexicon used <= capacity
    mov     eax, [rbx].GENESIS_CTX.lexicon_used
    cmp     eax, [rbx].GENESIS_CTX.cap_lexicon
    ja      verify_bad

    ; Validate each concept record and its lexical span using offset-only
    ; arithmetic.  The add is deliberately checked for overflow.
    mov     rsi, [rbx].GENESIS_CTX.pConcepts
    xor     ecx, ecx
verify_concept_loop:
    cmp     ecx, [rbx].GENESIS_CTX.concept_count
    jae     verify_concepts_done
    mov     rax, rcx
    imul    rax, SIZEOF CONCEPT_REC
    jo      verify_bad
    add     rax, rsi
    jc      verify_bad
    cmp     DWORD PTR [rax].CONCEPT_REC.concept_id, ecx
    jne     verify_bad
    mov     edx, DWORD PTR [rax].CONCEPT_REC.lex_offset
    movzx   r8d, WORD PTR [rax].CONCEPT_REC.lex_len
    cmp     edx, [rbx].GENESIS_CTX.lexicon_used
    jae     verify_bad
    mov     r9d, edx
    add     r9d, r8d
    jc      verify_bad
    cmp     r9d, [rbx].GENESIS_CTX.lexicon_used
    ja      verify_bad
    ; A span ending exactly at lexicon_used is valid; only inspect the
    ; terminator when it lies inside the allocated lexicon arena.
    je      verify_concept_next
    mov     r10, [rbx].GENESIS_CTX.pLexicon
    add     r10, r9
    jc      verify_bad
    cmp     BYTE PTR [r10], 0
    jne     verify_bad
    mov     r8d, DWORD PTR [rax].CONCEPT_REC.first_prov_id
    cmp     r8d, INVALID_ID
    je      verify_concept_next
    cmp     r8d, [rbx].GENESIS_CTX.prov_count
    jae     verify_bad
verify_concept_next:
    inc     ecx
    jmp     verify_concept_loop
verify_concepts_done:

    ; Validate CSR row pointers: monotonic and terminal = edge_count
    mov     rsi, [rbx].GENESIS_CTX.pRowPtr
    test    rsi, rsi
    jz      verify_bad              ; rowPtr must exist

    xor     ecx, ecx                ; loop index i = 0
    xor     eax, eax                ; prev value = 0
verify_row_loop:
    mov     edx, [rbx].GENESIS_CTX.concept_count
    cmp     ecx, edx                ; if i > concept_count, done (terminal checked too)
    ja      verify_rows_done
    mov     edx, DWORD PTR [rsi + rcx*4]   ; read rowPtr[i]
    cmp     edx, eax                ; check monotonic: rowPtr[i] >= prev
    jb      verify_bad              ; not monotonic
    mov     eax, edx                ; prev = current
    inc     ecx                     ; i++
    jmp     verify_row_loop
verify_rows_done:
    cmp     eax, [rbx].GENESIS_CTX.edge_count
    jne     verify_bad              ; terminal rowPtr != edge_count

    ; Validate edge destinations < concept_count
    mov     rdi, [rbx].GENESIS_CTX.pEdges
    test    rdi, rdi
    jz      verify_edges_done       ; no edges to check
    mov     ecx, [rbx].GENESIS_CTX.edge_count
    xor     eax, eax
verify_edge_loop:
    cmp     eax, ecx
    jae     verify_edges_done
    mov     r9, rax
    imul    r9, SIZEOF CSR_EDGE
    jo      verify_bad
    lea     r11, [rdi + r9]
    mov     r9d, DWORD PTR [r11 + 0]   ; dst_concept_id
    cmp     r9d, [rbx].GENESIS_CTX.concept_count
    jae     verify_bad
    mov     r9d, DWORD PTR [r11 + CSR_EDGE.prov_id]
    cmp     r9d, INVALID_ID
    je      verify_edge_next
    cmp     r9d, [rbx].GENESIS_CTX.prov_count
    jae     verify_bad
verify_edge_next:
    inc     eax
    jmp     verify_edge_loop
verify_edges_done:

    ; Validate provenance source_kind values
    mov     rsi, [rbx].GENESIS_CTX.pProvenance
    test    rsi, rsi
    jz      verify_prov_done
    mov     ecx, [rbx].GENESIS_CTX.prov_count
    xor     eax, eax
verify_prov_loop:
    cmp     eax, ecx
    jae     verify_prov_done
    mov     r9, rax
    imul    r9, SIZEOF PROVENANCE_REC
    jo      verify_bad
    lea     r11, [rsi + r9]
    movzx   r9d, WORD PTR [r11 + PROVENANCE_REC.source_kind]
    cmp     r9d, SRC_KIND_HEADER
    ja      verify_bad              ; invalid source_kind
    mov     edx, DWORD PTR [r11 + PROVENANCE_REC.path_lex_offset]
    mov     r8d, DWORD PTR [r11 + PROVENANCE_REC.path_lex_len]
    cmp     edx, [rbx].GENESIS_CTX.lexicon_used
    jae     verify_bad
    mov     r9d, edx
    add     r9d, r8d
    jc      verify_bad
    cmp     r9d, [rbx].GENESIS_CTX.lexicon_used
    ja      verify_bad
    inc     eax
    jmp     verify_prov_loop
verify_prov_done:

    ; Validate triples: subject and object < concept_count
    mov     rsi, [rbx].GENESIS_CTX.pTriples
    test    rsi, rsi
    jz      verify_done
    mov     ecx, [rbx].GENESIS_CTX.triple_count
    xor     eax, eax
verify_triple_loop:
    cmp     eax, ecx
    jae     verify_done
    mov     r9, rax
    imul    r9, SIZEOF TRIPLE_REC
    jo      verify_bad
    lea     r11, [rsi + r9]
    mov     edx, DWORD PTR [r11 + TRIPLE_REC.subj_id]
    cmp     edx, [rbx].GENESIS_CTX.concept_count
    jae     verify_bad
    mov     edx, DWORD PTR [r11 + TRIPLE_REC.obj_id]
    cmp     edx, [rbx].GENESIS_CTX.concept_count
    jae     verify_bad
    ; Relation IDs are a separate typed namespace, not concept IDs.
    ; REL_NONE is not a persisted relation; accept only the declared range.
    movzx   edx, WORD PTR [r11 + TRIPLE_REC.rel_type]
    cmp     edx, REL_TRANSITION
    jb      verify_bad
    cmp     edx, REL_CONTRADICTS
    ja      verify_bad
    mov     edx, DWORD PTR [r11 + TRIPLE_REC.prov_id]
    cmp     edx, INVALID_ID
    je      verify_triple_next
    cmp     edx, [rbx].GENESIS_CTX.prov_count
    jae     verify_bad
verify_triple_next:
    inc     eax
    jmp     verify_triple_loop
verify_done:

    xor     eax, eax                ; GEN_OK
    jmp     verify_ret

verify_bad:
    mov     eax, GEN_ERR_VERIFY_FAIL

verify_ret:
    add     rsp, 30h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_Verify ENDP

; ------------------------------------------------------------------------------
; Genesis_Inspect: RCX = pCtx -> EAX = GEN_OK / err
; Reports actual live values: counts, capacities, storage sizes.
; Stack: push rbx (8) + sub rsp, 30h -> RSP ≡ 0 mod 16 before CALL
; ------------------------------------------------------------------------------
PUBLIC Genesis_Inspect
Genesis_Inspect PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 30h
    .ALLOCSTACK 30h
    .ENDPROLOG

    test    rcx, rcx
    jz      inspect_bad
    mov     rbx, rcx                ; pCtx

    mov     rcx, [rbx].GENESIS_CTX.hStdOut

    ; ---- Concepts ----
    lea     rdx, [szInspectConcepts]
    mov     r8d, szInspectConcepts_len
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    dec     r8d
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile

    mov     ecx, [rbx].GENESIS_CTX.concept_count
    call    PrintU32

    lea     rdx, [szInspectOf]
    mov     r8d, szInspectOf_len
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    dec     r8d
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile

    mov     ecx, [rbx].GENESIS_CTX.cap_concepts
    call    PrintU32

    lea     rdx, [szInspectNewline]
    mov     r8d, szInspectNewline_len
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    dec     r8d
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile

    ; ---- Edges ----
    lea     rdx, [szInspectEdges]
    mov     r8d, szInspectEdges_len
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    dec     r8d
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile

    mov     ecx, [rbx].GENESIS_CTX.edge_count
    call    PrintU32

    lea     rdx, [szInspectOf]
    mov     r8d, szInspectOf_len
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    dec     r8d
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile

    mov     ecx, [rbx].GENESIS_CTX.cap_edges
    call    PrintU32

    lea     rdx, [szInspectNewline]
    mov     r8d, szInspectNewline_len
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    dec     r8d
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile

    ; ---- Triples ----
    lea     rdx, [szInspectTriples]
    mov     r8d, szInspectTriples_len
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    dec     r8d
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile

    mov     ecx, [rbx].GENESIS_CTX.triple_count
    call    PrintU32

    lea     rdx, [szInspectNewline]
    mov     r8d, szInspectNewline_len
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    dec     r8d
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile

    ; ---- Provenance ----
    lea     rdx, [szInspectProv]
    mov     r8d, szInspectProv_len
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    dec     r8d
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile

    mov     ecx, [rbx].GENESIS_CTX.prov_count
    call    PrintU32

    lea     rdx, [szInspectNewline]
    mov     r8d, szInspectNewline_len
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    dec     r8d
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile

    ; ---- Lexicon ----
    lea     rdx, [szInspectLexicon]
    mov     r8d, szInspectLexicon_len
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    dec     r8d
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile

    mov     ecx, [rbx].GENESIS_CTX.lexicon_used
    call    PrintU32

    lea     rdx, [szInspectNewline]
    mov     r8d, szInspectNewline_len
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    dec     r8d
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile

    xor     eax, eax                ; GEN_OK
    jmp     inspect_done

inspect_bad:
    mov     eax, GEN_ERR_ARGS

inspect_done:
    add     rsp, 30h
    pop     rbx
    ret
Genesis_Inspect ENDP

szInspectConcepts       DB "Concepts: ", 0
szInspectConcepts_len   EQU $ - szInspectConcepts
szInspectEdges          DB "Edges: ", 0
szInspectEdges_len      EQU $ - szInspectEdges
szInspectTriples        DB "Triples: ", 0
szInspectTriples_len    EQU $ - szInspectTriples
szInspectProv           DB "Provenance: ", 0
szInspectProv_len       EQU $ - szInspectProv
szInspectLexicon        DB "Lexicon: ", 0
szInspectLexicon_len    EQU $ - szInspectLexicon
szInspectOf             DB " / ", 0
szInspectOf_len         EQU $ - szInspectOf
szInspectNewline        DB 13, 10, 0
szInspectNewline_len    EQU $ - szInspectNewline

END

; ==============================================================================
; genesis_ramf_v4.asm — RAMF v4 Save/Load with Creative Property Section
; Pure MASM x64 | Zero-CRT | Windows x64 ABI | Transactional publication
; Implements Genesis_RamfV4Save, Genesis_RamfV4Load
; ==============================================================================

INCLUDE genesis_g19.inc

EXTERNDEF GenesisCrc64_Compute:PROC
EXTERNDEF Genesis_CreativeSectionMeasure:PROC
EXTERNDEF Genesis_CreativeSectionSerialize:PROC
EXTERNDEF Genesis_CreativeSectionDeserialize:PROC
EXTERNDEF SectionSourcePtr:PROC
EXTERNDEF SectionDestPtr:PROC
EXTERNDEF CheckedAdd64:PROC
EXTERNDEF WStrLenW:PROC

CREATE_NEW EQU 1

.DATA
ALIGN 8
szTmpSuffixV4 DW '.', 't', 'm', 'p', 0

.CODE

; ------------------------------------------------------------------------------
; Genesis_RamfV4Save: RCX = pCtx, RDX = pPathW -> EAX = GEN_OK / err
;
; Builds a complete 7-section RAMF v4 image in memory, then atomically publishes
; it via temp-file + MoveFileExW.
; ------------------------------------------------------------------------------
PUBLIC Genesis_RamfV4Save
Genesis_RamfV4Save PROC FRAME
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
    sub     rsp, 0700h
    .ALLOCSTACK 0700h
    .ENDPROLOG
    int 3

    mov     QWORD PTR [rsp + 0170h], 0 ; hSaveFile
    mov     QWORD PTR [rsp + 0178h], 0 ; pFileImage
    mov     DWORD PTR [rsp + 0190h], 0 ; temp_owned

    test    rcx, rcx
    jz      v4s_bad
    test    rdx, rdx
    jz      v4s_bad

mov     rbx, rcx                ; rbx = pCtx (nonvolatile)
    ; rdx = pPathW (not used within this function)

    ; ------------------------------------------------------------------
    ; Build 7-section directory on stack (zero-initialized)
    ; r12 = directory buffer base (nonvolatile)
    ; ------------------------------------------------------------------
    lea     r12, [rsp + 0020h]
    xor     eax, eax
    int 3                               ; after xor eax, eax
    mov     rdi, r12
    mov     ecx, RAMF_SECTION_DESC_SIZE * RAMF_SECTION_COUNT_V4 ; 336
    int 3                               ; after mov ecx, section count
    rep     stosb
    int 3                               ; after rep stosb

    ; Section 1: concepts
    mov     DWORD PTR [r12 + 00h], SEC_ID_CONCEPTS
    int 3                               ; before reading concept_count
    mov     eax, [rbx].GENESIS_CTX.concept_count
    int 3                               ; after reading concept_count
    int 3                               ; AFTER section 1 descriptor
    int 3                               ; after section 1 descriptor

    ; Section 2: CSR row pointers
    lea     rsi, [r12 + RAMF_SECTION_DESC_SIZE]
    int 3                               ; after lea rsi, section 2
    int 3                               ; before writing section 2 ID
    mov     DWORD PTR [rsi + 00h], SEC_ID_CSR_ROW_PTR
    int 3                               ; after writing section 2 ID
    mov     eax, [rbx].GENESIS_CTX.concept_count
    inc     eax
    mov     DWORD PTR [rsi + 18h], eax
    int 3                               ; after section 2 edge count
    mov     DWORD PTR [rsi + 1Ch], 4
    mov     eax, [rbx].GENESIS_CTX.concept_count
    inc     eax                                   ; eax = concept_count + 1 = 24
    imul    eax, 4                                ; eax = (concept_count + 1) * 4 = 96
    mov     QWORD PTR [rsi + 10h], rax           ; byte_length = 96 (not (4n+1)*4)
    int 3                               ; after section 2 descriptor

    ; Section 3: CSR edges
    lea     rsi, [r12 + RAMF_SECTION_DESC_SIZE * 2]
    mov     DWORD PTR [rsi + 00h], SEC_ID_CSR_EDGES
    mov     eax, [rbx].GENESIS_CTX.edge_count
    mov     DWORD PTR [rsi + 18h], eax
    mov     DWORD PTR [rsi + 1Ch], SIZEOF CSR_EDGE
    mov     eax, SIZEOF CSR_EDGE
    imul    eax, [rbx].GENESIS_CTX.edge_count
    mov     QWORD PTR [rsi + 10h], rax

    ; Section 4: provenance
    lea     rsi, [r12 + RAMF_SECTION_DESC_SIZE * 3]
    mov     DWORD PTR [rsi + 00h], SEC_ID_PROVENANCE
    mov     eax, [rbx].GENESIS_CTX.prov_count
    mov     DWORD PTR [rsi + 18h], eax
    mov     DWORD PTR [rsi + 1Ch], SIZEOF PROVENANCE_REC
    mov     eax, SIZEOF PROVENANCE_REC
    imul    eax, [rbx].GENESIS_CTX.prov_count
    mov     QWORD PTR [rsi + 10h], rax

    ; Section 5: lexicon
    lea     rsi, [r12 + RAMF_SECTION_DESC_SIZE * 4]
    mov     DWORD PTR [rsi + 00h], SEC_ID_LEXICON_STR
    mov     eax, [rbx].GENESIS_CTX.lexicon_used
    mov     DWORD PTR [rsi + 18h], eax
    mov     DWORD PTR [rsi + 1Ch], 1
    mov     QWORD PTR [rsi + 10h], rax

    ; Section 6: triples
    lea     rsi, [r12 + RAMF_SECTION_DESC_SIZE * 5]
    mov     DWORD PTR [rsi + 00h], SEC_ID_TRIPLES
    mov     eax, [rbx].GENESIS_CTX.triple_count
    mov     DWORD PTR [rsi + 18h], eax
    mov     DWORD PTR [rsi + 1Ch], SIZEOF TRIPLE_REC
    mov     eax, SIZEOF TRIPLE_REC
    imul    eax, [rbx].GENESIS_CTX.triple_count
    mov     QWORD PTR [rsi + 10h], rax

    ; Section 7: creative properties (measured via codec)
    lea     rsi, [r12 + RAMF_SECTION_DESC_SIZE * 6]
    mov     DWORD PTR [rsi + 00h], SEC_ID_CREATIVE_PROPERTIES
    mov     rcx, rbx
    call    Genesis_CreativeSectionMeasure  ; EAX = payload size (0 if empty)
    mov     QWORD PTR [rsi + 10h], rax
    mov     DWORD PTR [rsi + 18h], 0        ; record_count filled by serialize
    mov     DWORD PTR [rsi + 1Ch], SIZEOF CREATIVE_PROPERTY_REC

    ; ------------------------------------------------------------------
    ; Compute section offsets (64-byte aligned, starting at 448)
    ; ------------------------------------------------------------------
    mov     r8, RAMF_FIRST_PAYLOAD_OFFSET_V4 ; 448

    ; Section 1 offset
    mov     QWORD PTR [r12 + 08h], r8
    mov     rax, QWORD PTR [r12 + 10h]
    add     r8, rax
    add     r8, 63
    and     r8, -64

    ; Section 2 offset
    lea     rsi, [r12 + RAMF_SECTION_DESC_SIZE]
    mov     QWORD PTR [rsi + 08h], r8
    mov     rax, QWORD PTR [rsi + 10h]
    add     r8, rax
    add     r8, 63
    and     r8, -64

    ; Section 3 offset
    lea     rsi, [r12 + RAMF_SECTION_DESC_SIZE * 2]
    mov     QWORD PTR [rsi + 08h], r8
    mov     rax, QWORD PTR [rsi + 10h]
    add     r8, rax
    add     r8, 63
    and     r8, -64

    ; Section 4 offset
    lea     rsi, [r12 + RAMF_SECTION_DESC_SIZE * 3]
    mov     QWORD PTR [rsi + 08h], r8
    mov     rax, QWORD PTR [rsi + 10h]
    add     r8, rax
    add     r8, 63
    and     r8, -64

    ; Section 5 offset
    lea     rsi, [r12 + RAMF_SECTION_DESC_SIZE * 4]
    mov     QWORD PTR [rsi + 08h], r8
    mov     rax, QWORD PTR [rsi + 10h]
    add     r8, rax
    add     r8, 63
    and     r8, -64

    ; Section 6 offset
    lea     rsi, [r12 + RAMF_SECTION_DESC_SIZE * 5]
    mov     QWORD PTR [rsi + 08h], r8
    mov     rax, QWORD PTR [rsi + 10h]
    add     r8, rax
    add     r8, 63
    and     r8, -64

    ; Section 7 offset
    lea     rsi, [r12 + RAMF_SECTION_DESC_SIZE * 6]
    mov     QWORD PTR [rsi + 08h], r8

    ; ------------------------------------------------------------------
    ; Total file size
    ; ------------------------------------------------------------------
    mov     rax, QWORD PTR [rsi + 08h]    ; section 7 offset
    add     rax, QWORD PTR [rsi + 10h]    ; section 7 length
    add     rax, 63
    and     rax, -64
    mov     [rsp + 0180h], rax            ; total_file_size
    mov     r14, rax                      ; r14 = total_file_size (nonvolatile)

    mov     rdx, 0FFFFFFFFh
    cmp     rax, rdx
    ja      v4s_overflow

    ; ------------------------------------------------------------------
    ; Allocate file image buffer
    ; ------------------------------------------------------------------
    xor     ecx, ecx
    mov     rdx, r14
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    test    rax, rax
    jz      v4s_oom
    mov     [rsp + 0178h], rax
    mov     rdi, rax                      ; rdi = pFileImage (scratch)

    ; ------------------------------------------------------------------
    ; Build RAMF header (version=4, 7 sections)
    ; ------------------------------------------------------------------
    xor     eax, eax
    mov     ecx, 16                       ; 64 bytes / 4 = 16 dwords
    rep     stosd                         ; zero header
    mov     rdi, [rsp + 0178h]            ; reset rdi = pFileImage

    mov     DWORD PTR [rdi + 00h], RAMF_MAGIC_V2
    mov     WORD PTR  [rdi + 04h], RAMF_VERSION_V4
    mov     WORD PTR  [rdi + 06h], RAMF_SECTION_COUNT_V4
    mov     DWORD PTR [rdi + 08h], 0      ; flags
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
    mov     QWORD PTR [rdi + 20h], r14    ; total_file_size
    mov     QWORD PTR [rdi + 28h], 0      ; file_crc64 = 0 (filled later)
    mov     DWORD PTR [rdi + 30h], RAMF_FIRST_PAYLOAD_OFFSET_V4
    mov     DWORD PTR [rdi + 34h], 0      ; reserved0
    mov     rax, [rbx].GENESIS_CTX.authoritative_generation
    mov     QWORD PTR [rdi + 38h], rax    ; authoritative generation

    ; ------------------------------------------------------------------
    ; Copy six legacy payloads into file image + compute section CRCs
    ; ------------------------------------------------------------------

    ; Section 1: concepts
    mov     eax, SEC_ID_CONCEPTS
    mov     rcx, rbx
    mov     rdx, rax
    call    SectionSourcePtr
    test    rax, rax
    jz      v4s_sec1_empty
    mov     r13, rax                      ; source buffer
    mov     rdx, [r12 + 10h]              ; byte_length
    test    rdx, rdx
    jz      v4s_sec1_empty
    mov     rax, [r12 + 08h]              ; file_offset
    mov     r15, [rsp + 0178h]            ; pFileImage
    add     r15, rax                      ; dest
    mov     rcx, rdx                      ; byte count
    mov     rsi, r13                      ; source
    mov     rdi, r15                      ; dest
    rep     movsb
    lea     rdi, [rsp + 0178h]            ; rdi = pFileImage
    mov     rcx, [rsp + 0178h]
    add     rcx, [r12 + 08h]
    mov     rdx, [r12 + 10h]
    call    GenesisCrc64_Compute
    mov     [r12 + 20h], rax              ; store sec_crc64
    jmp     v4s_sec2
v4s_sec1_empty:
    mov     QWORD PTR [r12 + 20h], 0

    ; Section 2: CSR row pointers
v4s_sec2:
    mov     eax, SEC_ID_CSR_ROW_PTR
    mov     rcx, rbx
    mov     rdx, rax
    call    SectionSourcePtr
    test    rax, rax
    jz      v4s_sec2_empty
    mov     r13, rax
    mov     rdx, [r12 + RAMF_SECTION_DESC_SIZE + 10h]
    test    rdx, rdx
    jz      v4s_sec2_empty
    mov     rax, [r12 + RAMF_SECTION_DESC_SIZE + 08h]
    mov     r15, [rsp + 0178h]
    add     r15, rax
    mov     rcx, rdx
    mov     rsi, r13
    mov     rdi, r15
    rep     movsb
    lea     rdi, [rsp + 0178h]
    mov     rcx, [rsp + 0178h]
    add     rcx, [r12 + RAMF_SECTION_DESC_SIZE + 08h]
    mov     rdx, [r12 + RAMF_SECTION_DESC_SIZE + 10h]
    call    GenesisCrc64_Compute
    mov     [r12 + RAMF_SECTION_DESC_SIZE + 20h], rax
    jmp     v4s_sec3
v4s_sec2_empty:
    mov     QWORD PTR [r12 + RAMF_SECTION_DESC_SIZE + 20h], 0

    ; Section 3: CSR edges
v4s_sec3:
    mov     eax, SEC_ID_CSR_EDGES
    mov     rcx, rbx
    mov     rdx, rax
    call    SectionSourcePtr
    test    rax, rax
    jz      v4s_sec3_empty
    mov     r13, rax
    mov     rdx, [r12 + RAMF_SECTION_DESC_SIZE * 2 + 10h]
    test    rdx, rdx
    jz      v4s_sec3_empty
    mov     rax, [r12 + RAMF_SECTION_DESC_SIZE * 2 + 08h]
    mov     r15, [rsp + 0178h]
    add     r15, rax
    mov     rcx, rdx
    mov     rsi, r13
    mov     rdi, r15
    rep     movsb
    lea     rdi, [rsp + 0178h]
    mov     rcx, [rsp + 0178h]
    add     rcx, [r12 + RAMF_SECTION_DESC_SIZE * 2 + 08h]
    mov     rdx, [r12 + RAMF_SECTION_DESC_SIZE * 2 + 10h]
    call    GenesisCrc64_Compute
    mov     [r12 + RAMF_SECTION_DESC_SIZE * 2 + 20h], rax
    jmp     v4s_sec4
v4s_sec3_empty:
    mov     QWORD PTR [r12 + RAMF_SECTION_DESC_SIZE * 2 + 20h], 0

    ; Section 4: provenance
v4s_sec4:
    mov     eax, SEC_ID_PROVENANCE
    mov     rcx, rbx
    mov     rdx, rax
    call    SectionSourcePtr
    test    rax, rax
    jz      v4s_sec4_empty
    mov     r13, rax
    mov     rdx, [r12 + RAMF_SECTION_DESC_SIZE * 3 + 10h]
    test    rdx, rdx
    jz      v4s_sec4_empty
    mov     rax, [r12 + RAMF_SECTION_DESC_SIZE * 3 + 08h]
    mov     r15, [rsp + 0178h]
    add     r15, rax
    mov     rcx, rdx
    mov     rsi, r13
    mov     rdi, r15
    rep     movsb
    lea     rdi, [rsp + 0178h]
    mov     rcx, [rsp + 0178h]
    add     rcx, [r12 + RAMF_SECTION_DESC_SIZE * 3 + 08h]
    mov     rdx, [r12 + RAMF_SECTION_DESC_SIZE * 3 + 10h]
    call    GenesisCrc64_Compute
    mov     [r12 + RAMF_SECTION_DESC_SIZE * 3 + 20h], rax
    jmp     v4s_sec5
v4s_sec4_empty:
    mov     QWORD PTR [r12 + RAMF_SECTION_DESC_SIZE * 3 + 20h], 0

    ; Section 5: lexicon
v4s_sec5:
    mov     eax, SEC_ID_LEXICON_STR
    mov     rcx, rbx
    mov     rdx, rax
    call    SectionSourcePtr
    test    rax, rax
    jz      v4s_sec5_empty
    mov     r13, rax
    mov     rdx, [r12 + RAMF_SECTION_DESC_SIZE * 4 + 10h]
    test    rdx, rdx
    jz      v4s_sec5_empty
    mov     rax, [r12 + RAMF_SECTION_DESC_SIZE * 4 + 08h]
    mov     r15, [rsp + 0178h]
    add     r15, rax
    mov     rcx, rdx
    mov     rsi, r13
    mov     rdi, r15
    rep     movsb
    lea     rdi, [rsp + 0178h]
    mov     rcx, [rsp + 0178h]
    add     rcx, [r12 + RAMF_SECTION_DESC_SIZE * 4 + 08h]
    mov     rdx, [r12 + RAMF_SECTION_DESC_SIZE * 4 + 10h]
    call    GenesisCrc64_Compute
    mov     [r12 + RAMF_SECTION_DESC_SIZE * 4 + 20h], rax
    jmp     v4s_sec6
v4s_sec5_empty:
    mov     QWORD PTR [r12 + RAMF_SECTION_DESC_SIZE * 4 + 20h], 0

    ; Section 6: triples
v4s_sec6:
    mov     eax, SEC_ID_TRIPLES
    mov     rcx, rbx
    mov     rdx, rax
    call    SectionSourcePtr
    test    rax, rax
    jz      v4s_sec6_empty
    mov     r13, rax
    mov     rdx, [r12 + RAMF_SECTION_DESC_SIZE * 5 + 10h]
    test    rdx, rdx
    jz      v4s_sec6_empty
    mov     rax, [r12 + RAMF_SECTION_DESC_SIZE * 5 + 08h]
    mov     r15, [rsp + 0178h]
    add     r15, rax
    mov     rcx, rdx
    mov     rsi, r13
    mov     rdi, r15
    rep     movsb
    lea     rdi, [rsp + 0178h]
    mov     rcx, [rsp + 0178h]
    add     rcx, [r12 + RAMF_SECTION_DESC_SIZE * 5 + 08h]
    mov     rdx, [r12 + RAMF_SECTION_DESC_SIZE * 5 + 10h]
    call    GenesisCrc64_Compute
    mov     [r12 + RAMF_SECTION_DESC_SIZE * 5 + 20h], rax
    jmp     v4s_sec7
v4s_sec6_empty:
    mov     QWORD PTR [r12 + RAMF_SECTION_DESC_SIZE * 5 + 20h], 0

    ; Section 7: creative properties (serialize via codec)
v4s_sec7:
    mov     rdx, [r12 + RAMF_SECTION_DESC_SIZE * 6 + 10h] ; byte_length
    test    rdx, rdx
    jz      v4s_sec7_empty2
    mov     rcx, [rsp + 0178h]            ; pFileImage
    add     rcx, [r12 + RAMF_SECTION_DESC_SIZE * 6 + 08h] ; + offset
    mov     r8, [rsp + 0178h]             ; destination buffer
    add     r8, [r12 + RAMF_SECTION_DESC_SIZE * 6 + 08h]
    mov     r9d, DWORD PTR [r12 + RAMF_SECTION_DESC_SIZE * 6 + 10h] ; capacity = byte_length
    call    Genesis_CreativeSectionSerialize ; RAX = bytes written or error
    test    eax, eax
    js      v4s_bad                        ; error
    ; Compute CRC64 over the serialized creative section in file image
    mov     rcx, [rsp + 0178h]
    add     rcx, [r12 + RAMF_SECTION_DESC_SIZE * 6 + 08h]
    mov     rdx, [r12 + RAMF_SECTION_DESC_SIZE * 6 + 10h]
    call    GenesisCrc64_Compute
    mov     [r12 + RAMF_SECTION_DESC_SIZE * 6 + 20h], rax
    jmp     v4s_dir_copy
v4s_sec7_empty2:
    mov     QWORD PTR [r12 + RAMF_SECTION_DESC_SIZE * 6 + 20h], 0

v4s_dir_copy:
    ; ------------------------------------------------------------------
    ; Copy updated directory (with checksums) to file image at 0x40
    ; ------------------------------------------------------------------
    mov     rcx, (RAMF_SECTION_DESC_SIZE * RAMF_SECTION_COUNT_V4) / 8 ; 42 qwords
    lea     rsi, [rsp + 0020h]       ; source: directory buffer on stack
    mov     rdi, [rsp + 0178h]       ; dest: pFileImage
    add     rdi, 40h                 ; offset 0x40
    rep     movsq

    ; ------------------------------------------------------------------
    ; Compute file CRC64 over entire image (file_crc64 field = 0)
    ; ------------------------------------------------------------------
    mov     rcx, [rsp + 0178h]
    mov     rdx, [rsp + 0180h]
    call    GenesisCrc64_Compute

    mov     rdi, [rsp + 0178h]
    mov     QWORD PTR [rdi + 28h], rax

    ; ------------------------------------------------------------------
    ; Create temporary output file
    ; ------------------------------------------------------------------
    mov     rsi, [rsp + 0188h]       ; rsi = pPathW
    mov     rcx, rsi
    call    WStrLenW                 ; RAX = char count
    mov     [rsp + 0198h], rax       ; save char count

    add     rax, 5
    cmp     rax, 512
    ja      v4s_bad                  ; path too long

    lea     rdi, [rsp + 01A0h]       ; rdi = temp path buffer
    mov     r15, rdi                 ; preserve buffer base
    mov     rcx, [rsp + 0198h]       ; WCHAR count for REP MOVSW
    rep     movsw

    mov     rcx, [rsp + 0198h]       ; index into temp path
    lea     rsi, szTmpSuffixV4
    xor     rax, rax
    lea     rdi, [r15 + rcx*2]
v4s_copy_suffix:
    cmp     rax, 5
    je      v4s_suffix_done
    mov     r10w, WORD PTR [rsi + rax*2]
    mov     WORD PTR [rdi], r10w
    add     rdi, 2
    inc     rax
    jmp     v4s_copy_suffix
v4s_suffix_done:

    ; CreateFileW for temp file
    mov     rcx, r15
    mov     edx, GENERIC_WRITE
    mov     r8d, FILE_SHARE_READ
    xor     r9d, r9d
    mov     QWORD PTR [rsp + 0020h], CREATE_NEW
    mov     QWORD PTR [rsp + 0028h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp + 0030h], 0
    call    CreateFileW
    cmp     rax, INVALID_HANDLE_VALUE
    je      v4s_io
    mov     [rsp + 0170h], rax       ; hSaveFile
    mov     DWORD PTR [rsp + 0190h], 1 ; temp_owned

    ; WriteFile entire image to temp file
    mov     rcx, [rsp + 0170h]
    mov     rdx, [rsp + 0178h]
    mov     r8d, DWORD PTR [rsp + 0180h] ; DWORD byte count
    lea     r9, [rsp + 0028h]
    mov     DWORD PTR [rsp + 0028h], 0
    mov     QWORD PTR [rsp + 0020h], 0
    call    WriteFile
    test    eax, eax
    jz      v4s_close_io
    mov     eax, DWORD PTR [rsp + 0028h]
    cmp     eax, DWORD PTR [rsp + 0180h]
    jne     v4s_close_io

    ; FlushFileBuffers and CloseHandle
    mov     rcx, [rsp + 0170h]
    call    FlushFileBuffers
    test    eax, eax
    jz      v4s_close_io
    mov     rcx, [rsp + 0170h]
    call    CloseHandle
    mov     DWORD PTR [rsp + 0190h], 0

    ; MoveFileExW(tempPath, destPath, MOVEFILE_REPLACE_EXISTING | WRITE_THROUGH)
    mov     rcx, r15
    mov     rdx, [rsp + 0188h]
    mov     r8d, MOVEFILE_REPLACE_EXISTING or MOVEFILE_WRITE_THROUGH
    call    MoveFileExW
    test    eax, eax
    jz      v4s_move_fail

    ; Free file image buffer and return success
    mov     rcx, [rsp + 0178h]
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
    mov     eax, GEN_OK
    jmp     v4s_done

; ----- error paths -----
v4s_move_fail:
    mov     rcx, r15
    call    DeleteFileW
    jmp     v4s_io

v4s_close_io:
    mov     rcx, [rsp + 0170h]
    call    CloseHandle
v4s_io:
    mov     eax, GEN_ERR_IO
    mov     DWORD PTR [rsp + 0178h], eax
    cmp     DWORD PTR [rsp + 0190h], 0
    je      v4s_cleanup
    mov     rcx, r15
    call    DeleteFileW
    mov     DWORD PTR [rsp + 0190h], 0
    mov     eax, DWORD PTR [rsp + 0178h]
    jmp     v4s_cleanup

v4s_overflow:
    mov     eax, GEN_ERR_CAPACITY
    jmp     v4s_cleanup

v4s_oom:
    mov     eax, GEN_ERR_OOM
    jmp     v4s_cleanup

v4s_bad:
    mov     eax, GEN_ERR_ARGS

v4s_cleanup:
    mov     DWORD PTR [rsp + 0178h], eax
    cmp     QWORD PTR [rsp + 0178h], 0
    jz      v4s_cleanup_done
    mov     rcx, [rsp + 0178h]
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
v4s_cleanup_done:
    mov     eax, DWORD PTR [rsp + 0178h]
    add     rsp, 0700h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret

v4s_done:
    add     rsp, 0700h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_RamfV4Save ENDP

; ------------------------------------------------------------------------------
; Genesis_RamfV4Load: RCX = pCtx, RDX = pPathW -> EAX = GEN_OK / err
;
; Transactional hydration of a 7-section RAMF v4 image.
; ------------------------------------------------------------------------------
PUBLIC Genesis_RamfV4Load
Genesis_RamfV4Load PROC FRAME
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
    sub     rsp, 0700h
    .ALLOCSTACK 0700h
    .ENDPROLOG

    mov     rbx, rcx
    mov     [rsp + 0188h], rdx
    mov     QWORD PTR [rsp + 0170h], 0
    mov     QWORD PTR [rsp + 0178h], 0
    mov     QWORD PTR [rsp + 0180h], 0
    ; Candidate arena pointers (isolated context, committed only on full success)
    mov     QWORD PTR [rsp + 0190h], 0 ; cand_concepts (idx 0)
    mov     QWORD PTR [rsp + 0198h], 0 ; cand_rowptr  (idx 1)
    mov     QWORD PTR [rsp + 01A0h], 0 ; cand_edges   (idx 2)
    mov     QWORD PTR [rsp + 01A8h], 0 ; cand_prov    (idx 3)
    mov     QWORD PTR [rsp + 01B0h], 0 ; cand_lexicon (idx 4)
    mov     QWORD PTR [rsp + 01B8h], 0 ; cand_triples (idx 5)
    mov     QWORD PTR [rsp + 01C0h], 0 ; cand_creative(idx 6)

    ; ------------------------------------------------------------------
    ; Step 1: Open file for reading
    ; ------------------------------------------------------------------
    mov     rcx, [rsp + 0188h]
    mov     edx, GENERIC_READ
    mov     r8d, FILE_SHARE_READ
    xor     r9d, r9d
    mov     QWORD PTR [rsp + 0020h], OPEN_EXISTING
    mov     QWORD PTR [rsp + 0028h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp + 0030h], 0
    call    CreateFileW
    cmp     rax, INVALID_HANDLE_VALUE
    je      v4l_open_err

    mov     [rsp + 0170h], rax

    ; ------------------------------------------------------------------
    ; Step 2: Get file size
    ; ------------------------------------------------------------------
    mov     rcx, [rsp + 0170h]
    lea     rdx, [rsp + 0028h]
    call    GetFileSizeEx
    test    eax, eax
    jz      v4l_close_io
    mov     r12, QWORD PTR [rsp + 0028h]
    mov     [rsp + 0180h], r12

    ; ------------------------------------------------------------------
    ; Step 3: Allocate and read entire file
    ; ------------------------------------------------------------------
    xor     ecx, ecx
    mov     rdx, r12
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    test    rax, rax
    jz      v4l_oom
    mov     [rsp + 0178h], rax

    mov     rcx, [rsp + 0170h]
    mov     rdx, [rsp + 0178h]
    mov     r8, r12
    lea     r9, [rsp + 0028h]
    mov     QWORD PTR [rsp + 0020h], 0
    call    ReadFile
    test    eax, eax
    jz      v4l_free_io

    mov     rcx, [rsp + 0170h]
    call    CloseHandle

    ; ------------------------------------------------------------------
    ; Step 4: Validate RAMF header
    ; ------------------------------------------------------------------
    mov     rdi, [rsp + 0178h]

    cmp     r12, RAMF_FIRST_PAYLOAD_OFFSET_V4
    jb      v4l_corrupt

    cmp     DWORD PTR [rdi + 00h], RAMF_MAGIC_V2
    jne     v4l_magic

    movzx   eax, WORD PTR [rdi + 04h]
    cmp     eax, RAMF_VERSION_V4
    jne     v4l_version

    cmp     WORD PTR [rdi + 06h], RAMF_SECTION_COUNT_V4
    jne     v4l_corrupt

    cmp     DWORD PTR [rdi + 30h], RAMF_FIRST_PAYLOAD_OFFSET_V4
    jne     v4l_corrupt

    ; Check total_file_size matches actual
    mov     rax, QWORD PTR [rdi + 20h]
    cmp     rax, r12
    jne     v4l_corrupt

    ; Validate counts against capacities
    mov     eax, DWORD PTR [rdi + 0Ch]
    cmp     eax, [rbx].GENESIS_CTX.cap_concepts
    ja      v4l_corrupt
    mov     eax, DWORD PTR [rdi + 10h]
    cmp     eax, [rbx].GENESIS_CTX.cap_edges
    ja      v4l_corrupt
    mov     eax, DWORD PTR [rdi + 14h]
    cmp     eax, [rbx].GENESIS_CTX.cap_prov
    ja      v4l_corrupt
    mov     eax, DWORD PTR [rdi + 18h]
    cmp     eax, [rbx].GENESIS_CTX.cap_triples
    ja      v4l_corrupt

    ; ------------------------------------------------------------------
    ; Step 5: Copy directory from file image to stack buffer
    ; ------------------------------------------------------------------
    mov     rcx, (RAMF_SECTION_DESC_SIZE * RAMF_SECTION_COUNT_V4) / 8 ; 42 qwords
    lea     rsi, [rdi + 40h]
    lea     rdi, [rsp + 0020h]
    rep     movsq

    ; ------------------------------------------------------------------
    ; Step 6: Validate section directory (7 unique IDs, alignment, bounds)
    ; ------------------------------------------------------------------
    lea     rdi, [rsp + 0020h]
    xor     r12, r12

v4l_dir_outer:
    cmp     r12d, RAMF_SECTION_COUNT_V4
    jae     v4l_dir_done

    mov     eax, DWORD PTR [rdi + 00h]
    cmp     eax, 1
    jb      v4l_corrupt
    cmp     eax, 7
    ja      v4l_corrupt

    ; Duplicate check
    xor     r13, r13
    lea     rsi, [rsp + 0020h]
v4l_dir_dup:
    cmp     r13d, r12d
    je      v4l_dir_dup_checked
    mov     rax, r13
    imul    rax, RAMF_SECTION_DESC_SIZE
    mov     r9d, DWORD PTR [rsi + rax + 00h]
    cmp     r9d, eax
    je      v4l_corrupt
v4l_dir_dup_next:
    inc     r13d
    jmp     v4l_dir_dup
v4l_dir_dup_checked:

    ; Alignment check
    mov     rax, QWORD PTR [rdi + 08h]
    test    rax, 3Fh
    jnz     v4l_align

    ; Bounds check: offset + length <= file_size
    mov     rdx, QWORD PTR [rdi + 10h]
    mov     rcx, rax
    call    CheckedAdd64
    jc      v4l_overflow
    cmp     rax, QWORD PTR [rsp + 0180h]
    ja      v4l_corrupt

    ; Reserved fields zero
    cmp     QWORD PTR [rdi + 28h], 0
    jne     v4l_corrupt

    add     rdi, RAMF_SECTION_DESC_SIZE
    inc     r12d
    jmp     v4l_dir_outer

v4l_dir_done:

    ; ------------------------------------------------------------------
    ; Step 7: Section overlap check
    ; ------------------------------------------------------------------
    xor     r12, r12
v4l_overlap_outer:
    cmp     r12d, RAMF_SECTION_COUNT_V4
    jae     v4l_overlap_done

    lea     rdi, [rsp + 0020h]
    mov     rax, r12
    imul    rax, RAMF_SECTION_DESC_SIZE
    add     rdi, rax
    mov     rax, QWORD PTR [rdi + 08h]
    mov     rdx, QWORD PTR [rdi + 10h]
    add     rax, rdx
    mov     r15, rax

    xor     r13, r13
v4l_overlap_inner:
    cmp     r13d, RAMF_SECTION_COUNT_V4
    jae     v4l_overlap_next_outer

    cmp     r13d, r12d
    je      v4l_overlap_inner_next

    lea     rsi, [rsp + 0020h]
    mov     rax, r13
    imul    rax, RAMF_SECTION_DESC_SIZE
    add     rsi, rax
    mov     rcx, QWORD PTR [rsi + 08h]
    mov     rdx, QWORD PTR [rsi + 10h]
    add     rcx, rdx

    mov     rax, QWORD PTR [rdi + 08h]
    cmp     rax, rcx
    jge     v4l_overlap_inner_next
    mov     rax, QWORD PTR [rsi + 08h]
    cmp     rax, r15
    jge     v4l_overlap_inner_next
    jmp     v4l_corrupt

v4l_overlap_inner_next:
    inc     r13d
    jmp     v4l_overlap_inner
v4l_overlap_next_outer:
    inc     r12d
    jmp     v4l_overlap_outer
v4l_overlap_done:

    ; ------------------------------------------------------------------
    ; Step 8a: Preflight CRC check on all sections (from file image)
    ; ------------------------------------------------------------------
    xor     r12d, r12d
    lea     rdi, [rsp + 0020h]
v4l_preflight:
    cmp     r12d, RAMF_SECTION_COUNT_V4
    jae     v4l_preflight_file_crc

    mov     rax, QWORD PTR [rdi + 08h]
    mov     rdx, QWORD PTR [rdi + 10h]
    mov     rsi, [rsp + 0178h]
    add     rsi, rax
    mov     rcx, rsi
    call    GenesisCrc64_Compute

    cmp     rax, QWORD PTR [rdi + 20h]
    jne     v4l_checksum
    add     rdi, RAMF_SECTION_DESC_SIZE
    inc     r12d
    jmp     v4l_preflight

v4l_preflight_file_crc:
    mov     rdi, [rsp + 0178h]
    mov     r14, QWORD PTR [rdi + 28h]
    mov     QWORD PTR [rdi + 28h], 0
    mov     rcx, [rsp + 0178h]
    mov     rdx, QWORD PTR [rsp + 0180h]
    call    GenesisCrc64_Compute

    mov     rdi, [rsp + 0178h]
    mov     QWORD PTR [rdi + 28h], r14
    cmp     rax, r14
    jne     v4l_checksum

    ; ------------------------------------------------------------------
    ; Step 8b: Copy payloads into candidate arenas (isolated context)
    ; ------------------------------------------------------------------
    xor     r12, r12
    lea     rdi, [rsp + 0020h]

v4l_section_loop:
    cmp     r12d, RAMF_SECTION_COUNT_V4
    jae     v4l_section_done

    mov     eax, DWORD PTR [rdi + 00h]    ; sec_id

    ; Section 7: creative properties (deserialize into global arena)
    cmp     eax, SEC_ID_CREATIVE_PROPERTIES
    je      v4l_sec7_candidate

    ; Sections 1-6: allocate candidate arena, copy payload, verify CRC
    mov     rdx, QWORD PTR [rdi + 10h]    ; byte_length
    test    rdx, rdx
    jz      v4l_sec_empty                 ; zero-length section

    ; Allocate candidate arena (isolated from live context)
    xor     ecx, ecx                      ; lpAddress = NULL
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    test    rax, rax
    jz      v4l_oom_cand

    mov     r13, rax                      ; r13 = candidate buffer

    ; Copy payload from file image to candidate buffer
    mov     rsi, [rsp + 0178h]            ; rsi = file image base
    add     rsi, QWORD PTR [rdi + 08h]    ; + section file_offset
    mov     rdx, QWORD PTR [rdi + 10h]    ; reload byte_length (VirtualAlloc clobbered rdx)
    mov     rcx, rdx                      ; rcx = byte count
    mov     rdi, r13                      ; rdi = dest (candidate)
    rep     movsb                         ; copies payload (clobbers rdi, rsi)

    ; Store candidate pointer in stack slot (section index * 8 + 0x190)
    mov     rax, r12
    imul    rax, 8
    lea     rax, [rsp + rax + 0190h]
    mov     [rax], r13                    ; store candidate pointer

    ; Recompute directory pointer (clobbered by rep movsb)
    mov     rax, r12
    imul    rax, RAMF_SECTION_DESC_SIZE
    lea     rdi, [rsp + 0020h]
    add     rdi, rax

    ; Verify CRC on candidate data
    mov     rcx, r13                      ; candidate buffer
    mov     rdx, QWORD PTR [rdi + 10h]    ; byte_length
    call    GenesisCrc64_Compute

    cmp     rax, QWORD PTR [rdi + 20h]
    jne     v4l_checksum
    jmp     v4l_sec_next

v4l_sec_empty:
    ; Zero-length section: store NULL candidate pointer
    mov     rax, r12
    imul    rax, 8
    lea     rax, [rsp + rax + 0190h]
    mov     QWORD PTR [rax], 0
    add     rdi, RAMF_SECTION_DESC_SIZE
    inc     r12d
    jmp     v4l_section_loop

v4l_sec7_candidate:
    ; Section 7: deserialize creative properties into global arena
    mov     rcx, [rsp + 0178h]            ; source = file image
    add     rcx, QWORD PTR [rdi + 08h]    ; + section 7 offset
    mov     rdx, QWORD PTR [rdi + 10h]    ; byte_length
    call    Genesis_CreativeSectionDeserialize

    test    eax, eax
    jnz     v4l_checksum

    ; Section 7: verify CRC on file image data (same data used during save)
    mov     rcx, [rsp + 0178h]            ; file image base
    add     rcx, QWORD PTR [rdi + 08h]    ; + section 7 offset
    mov     rdx, QWORD PTR [rdi + 10h]    ; byte_length
    call    GenesisCrc64_Compute

    cmp     rax, QWORD PTR [rdi + 20h]
    jne     v4l_checksum

    ; Section 7 data is in g_CreativePropertyArena (global); no candidate buffer
    mov     rax, r12
    imul    rax, 8
    lea     rax, [rsp + rax + 0190h]
    mov     QWORD PTR [rax], 0            ; no candidate for section 7

    add     rdi, RAMF_SECTION_DESC_SIZE
    inc     r12d
    jmp     v4l_section_loop

v4l_sec_next:
    add     rdi, RAMF_SECTION_DESC_SIZE
    inc     r12d
    jmp     v4l_section_loop

v4l_section_done:

    ; ------------------------------------------------------------------
    ; Step 9: Verify file CRC64
    ; ------------------------------------------------------------------
    mov     rdi, [rsp + 0178h]
    mov     r14, QWORD PTR [rdi + 28h]
    mov     QWORD PTR [rdi + 28h], 0
    mov     rcx, [rsp + 0178h]
    mov     rdx, QWORD PTR [rsp + 0180h]
    call    GenesisCrc64_Compute

    mov     rdi, [rsp + 0178h]
    mov     QWORD PTR [rdi + 28h], r14
    cmp     rax, r14
    jne     v4l_checksum

    ; ------------------------------------------------------------------
    ; Step 10: Commit candidate arenas to live context
    ; ------------------------------------------------------------------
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
    mov     rax, QWORD PTR [rdi + 38h]
    mov     QWORD PTR [rbx].GENESIS_CTX.authoritative_generation, rax

    ; Commit candidate buffers to live arena pointers
    mov     rax, QWORD PTR [rsp + 0190h]  ; cand_concepts
    mov     QWORD PTR [rbx].GENESIS_CTX.pConcepts, rax
    mov     rax, QWORD PTR [rsp + 0198h]  ; cand_rowptr
    mov     QWORD PTR [rbx].GENESIS_CTX.pRowPtr, rax
    mov     rax, QWORD PTR [rsp + 01A0h]  ; cand_edges
    mov     QWORD PTR [rbx].GENESIS_CTX.pEdges, rax
    mov     rax, QWORD PTR [rsp + 01A8h]  ; cand_prov
    mov     QWORD PTR [rbx].GENESIS_CTX.pProvenance, rax
    mov     rax, QWORD PTR [rsp + 01B0h]  ; cand_lexicon
    mov     QWORD PTR [rbx].GENESIS_CTX.pLexicon, rax
    mov     rax, QWORD PTR [rsp + 01B8h]  ; cand_triples
    mov     QWORD PTR [rbx].GENESIS_CTX.pTriples, rax

    ; Rebuild hash table
    mov     r14, [rbx].GENESIS_CTX.pConceptHashTab
    mov     ecx, [rbx].GENESIS_CTX.hash_cap
    dec     ecx
    mov     eax, -1
    mov     rdi, r14
    rep     stosd
    xor     r12d, r12d
v4l_rehash:
    cmp     r12d, [rbx].GENESIS_CTX.concept_count
    jae     v4l_rehash_done
    mov     rax, r12
    imul    rax, SIZEOF CONCEPT_REC
    mov     r13, [rbx].GENESIS_CTX.pConcepts
    add     r13, rax
    mov     eax, DWORD PTR [r13 + CONCEPT_REC.hash64]
    mov     ecx, [rbx].GENESIS_CTX.hash_cap
    dec     ecx
    and     eax, ecx
v4l_rehash_probe:
    cmp     DWORD PTR [r14 + rax*4], 0FFFFFFFFh
    je      v4l_rehash_slot
    inc     eax
    and     eax, ecx
    jmp     v4l_rehash_probe
v4l_rehash_slot:
    mov     DWORD PTR [r14 + rax*4], r12d
    inc     r12d
    jmp     v4l_rehash
v4l_rehash_done:

    xor     eax, eax
    jmp     v4l_done

; ----- error paths -----
v4l_oom_cand:
    ; OOM during candidate allocation: free previously allocated candidates,
    ; then file image, then close handle
    mov     DWORD PTR [rsp + 01D0h], eax      ; save error code (GEN_ERR_OOM)
    jmp     v4l_cleanup_all

v4l_checksum:
    mov     eax, GEN_ERR_CHECKSUM
    ; fall through to cleanup with candidates
v4l_cleanup_all:
    mov     DWORD PTR [rsp + 01D0h], eax      ; save error code
    ; Free candidate buffers (sections 0..6)
    xor     r13d, r13d
v4l_free_cands:
    cmp     r13d, 7
    jae     v4l_free_cands_done
    mov     rax, r13
    imul    rax, 8
    mov     rcx, [rsp + rax + 0190h]
    test    rcx, rcx
    jz      v4l_cand_free_next
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
v4l_cand_free_next:
    inc     r13d
    jmp     v4l_free_cands
v4l_free_cands_done:
    ; Free file image buffer
    mov     rcx, [rsp + 0178h]
    test    rcx, rcx
    jz      v4l_close_handle_only
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
v4l_close_handle_only:
    mov     rcx, [rsp + 0170h]
    test    rcx, rcx
    jz      v4l_return_err
    call    CloseHandle
v4l_return_err:
    mov     eax, DWORD PTR [rsp + 01D0h]
    jmp     v4l_done

v4l_open_err:
    mov     eax, GEN_ERR_IO
    jmp     v4l_done

v4l_close_io:
    mov     rcx, [rsp + 0170h]
    call    CloseHandle
    mov     eax, GEN_ERR_IO
    jmp     v4l_done

v4l_free_io:
    mov     rcx, [rsp + 0178h]
    call    VirtualFree
    mov     rcx, [rsp + 0170h]
    call    CloseHandle
    mov     eax, GEN_ERR_IO
    jmp     v4l_done

v4l_oom:
    mov     rcx, [rsp + 0178h]
    call    VirtualFree
    mov     rcx, [rsp + 0170h]
    call    CloseHandle
    mov     eax, GEN_ERR_OOM
    jmp     v4l_done

v4l_magic:
    mov     eax, GEN_ERR_MAGIC
    jmp     v4l_cleanup_all

v4l_version:
    mov     eax, GEN_ERR_VERSION
    jmp     v4l_cleanup_all

v4l_corrupt:
    mov     eax, GEN_ERR_CORRUPT
    jmp     v4l_cleanup_all

v4l_align:
    mov     eax, GEN_ERR_ALIGN
    jmp     v4l_cleanup_all

v4l_overflow:
    mov     eax, GEN_ERR_CAPACITY
    jmp     v4l_cleanup_all

v4l_bad:
    mov     eax, GEN_ERR_ARGS
    jmp     v4l_done

v4l_done:
    mov     DWORD PTR [rsp + 0178h], eax
    add     rsp, 0700h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_RamfV4Load ENDP

END

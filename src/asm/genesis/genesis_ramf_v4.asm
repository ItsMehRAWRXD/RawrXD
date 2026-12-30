; ==============================================================================
; genesis_ramf_v4.asm - RAMF v4 Save/Load with Creative Property Section
; Pure MASM x64 | Zero-CRT | Windows x64 ABI | Transactional publication
; ==============================================================================

INCLUDE genesis_g19.inc

V4_MAX_FILE EQU 04000000h
V4_PATH_MAX EQU 260

; Frame layout
F_IO        EQU 38h
F_SIZE      EQU 40h
F_HANDLE    EQU 48h
F_IMAGE     EQU 50h
F_PATH      EQU 58h
F_STATUS    EQU 60h
F_TMP       EQU 80h                     ; 2*(V4_PATH_MAX+8)
F_CAND      EQU 2A0h                    ; GENESIS_CTX candidate view
V4_FRAME    EQU 3E0h
.ERRNZ (F_CAND + SIZEOF GENESIS_CTX) GT V4_FRAME

ENTERV MACRO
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
    sub     rsp, V4_FRAME
    .ALLOCSTACK V4_FRAME
    .ENDPROLOG
    cld
    mov     rbx, rcx
    mov     QWORD PTR [rsp + F_PATH], rdx
    mov     QWORD PTR [rsp + F_HANDLE], INVALID_HANDLE_VALUE
    mov     QWORD PTR [rsp + F_IMAGE], 0
ENDM

LEAVEV MACRO
    add     rsp, V4_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
ENDM

.CONST
ALIGN 4
; Per section: ctx pointer offset, header count offset, stride, extra records.
V4_SECTIONS LABEL DWORD
    DD 00h, 0Ch, SIZEOF CONCEPT_REC, 0
    DD 08h, 0Ch, 4, 1
    DD 10h, 10h, SIZEOF CSR_EDGE, 0
    DD 18h, 14h, SIZEOF PROVENANCE_REC, 0
    DD 20h, 1Ch, 1, 0
    DD 28h, 18h, SIZEOF TRIPLE_REC, 0
szTmpSuffixV4 DW '.', 't', 'm', 'p', 0

.CODE

; CtxReady: RBX = ctx -> EAX = 1 when every graph arena exists
CtxReady PROC
    xor     eax, eax
    xor     ecx, ecx
cr_loop:
    cmp     QWORD PTR [rbx + rcx], 0
    je      cr_ret
    add     ecx, 8
    cmp     ecx, 38h
    jb      cr_loop
    mov     eax, 1
cr_ret:
    ret
CtxReady ENDP

; Alloc: RCX = bytes -> RAX
Alloc PROC
    mov     rdx, rcx
    xor     ecx, ecx
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    jmp     VirtualAlloc
Alloc ENDP

; Free: RCX = pointer or NULL
Free PROC
    test    rcx, rcx
    jz      fr_ret
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    jmp     VirtualFree
fr_ret:
    ret
Free ENDP

; CountsToHeader: RCX = ctx, RDX = header
CountsToHeader PROC
    mov     eax, [rcx].GENESIS_CTX.concept_count
    mov     [rdx].RAMF_HDR.concept_count, eax
    mov     eax, [rcx].GENESIS_CTX.edge_count
    mov     [rdx].RAMF_HDR.edge_count, eax
    mov     eax, [rcx].GENESIS_CTX.prov_count
    mov     [rdx].RAMF_HDR.prov_count, eax
    mov     eax, [rcx].GENESIS_CTX.triple_count
    mov     [rdx].RAMF_HDR.triple_count, eax
    mov     eax, [rcx].GENESIS_CTX.lexicon_used
    mov     [rdx].RAMF_HDR.lexicon_bytes, eax
    mov     rax, [rcx].GENESIS_CTX.authoritative_generation
    mov     QWORD PTR [rdx + 38h], rax
    ret
CountsToHeader ENDP

; HeaderToCounts: RCX = ctx, RDX = header
HeaderToCounts PROC
    mov     eax, [rdx].RAMF_HDR.concept_count
    mov     [rcx].GENESIS_CTX.concept_count, eax
    mov     eax, [rdx].RAMF_HDR.edge_count
    mov     [rcx].GENESIS_CTX.edge_count, eax
    mov     eax, [rdx].RAMF_HDR.prov_count
    mov     [rcx].GENESIS_CTX.prov_count, eax
    mov     eax, [rdx].RAMF_HDR.triple_count
    mov     [rcx].GENESIS_CTX.triple_count, eax
    mov     eax, [rdx].RAMF_HDR.lexicon_bytes
    mov     [rcx].GENESIS_CTX.lexicon_used, eax
    mov     rax, QWORD PTR [rdx + 38h]
    mov     [rcx].GENESIS_CTX.authoritative_generation, rax
    mov     DWORD PTR [rcx].GENESIS_CTX.csr_dirty, 0
    ret
HeaderToCounts ENDP

; Genesis_RamfV4Save: RCX = pCtx, RDX = pPathW -> EAX = GEN_OK / err
PUBLIC Genesis_RamfV4Save
Genesis_RamfV4Save PROC FRAME
    ENTERV
    mov     r12d, GEN_ERR_ARGS
    test    rbx, rbx
    jz      s_done
    test    rdx, rdx
    jz      s_done
    call    CtxReady
    test    eax, eax
    jz      s_done

    mov     rcx, QWORD PTR [rsp + F_PATH]
    call    WStrLenW
    test    rax, rax
    jz      s_done
    cmp     rax, V4_PATH_MAX
    ja      s_done
    mov     rcx, rax
    mov     rsi, QWORD PTR [rsp + F_PATH]
    lea     rdi, [rsp + F_TMP]
    rep     movsw
    lea     rsi, szTmpSuffixV4
    mov     ecx, 5
    rep     movsw

    cmp     DWORD PTR [rbx].GENESIS_CTX.csr_dirty, 0
    je      s_compact
    mov     rcx, rbx
    call    Genesis_CompactCsr
    mov     r12d, eax
    test    eax, eax
    jnz     s_done
s_compact:
    mov     rcx, rbx
    call    Genesis_Verify
    mov     r12d, eax
    test    eax, eax
    jnz     s_done

    ; Measure the image.
    lea     rdx, [rsp + F_CAND]
    mov     rcx, rbx
    call    CountsToHeader
    mov     r13d, RAMF_FIRST_PAYLOAD_OFFSET_V4
    lea     r8, V4_SECTIONS
    mov     ecx, 6
s_measure:
    mov     eax, DWORD PTR [r8 + 4]
    mov     eax, DWORD PTR [rsp + F_CAND + rax]
    add     eax, DWORD PTR [r8 + 12]
    mov     edx, DWORD PTR [r8 + 8]
    imul    rax, rdx
    add     r13, rax
    add     r13, 63
    and     r13, -64
    add     r8, 16
    dec     ecx
    jnz     s_measure
    call    Genesis_CreativeSectionMeasure
    mov     r14d, eax
    add     r13, r14
    add     r13, 63
    and     r13, -64
    mov     r12d, GEN_ERR_CAPACITY
    cmp     r13, V4_MAX_FILE
    ja      s_done

    mov     rcx, r13
    call    Alloc
    mov     r12d, GEN_ERR_OOM
    test    rax, rax
    jz      s_done
    mov     QWORD PTR [rsp + F_IMAGE], rax
    mov     r15, rax

    mov     DWORD PTR [r15].RAMF_HDR.magic, RAMF_MAGIC_V2
    mov     WORD PTR [r15].RAMF_HDR.version, RAMF_VERSION_V4
    mov     WORD PTR [r15].RAMF_HDR.section_count, RAMF_SECTION_COUNT_V4
    mov     QWORD PTR [r15].RAMF_HDR.total_file_size, r13
    mov     DWORD PTR [r15].RAMF_HDR.first_payload_off, RAMF_FIRST_PAYLOAD_OFFSET_V4
    mov     rcx, rbx
    mov     rdx, r15
    call    CountsToHeader

    ; Copy the six graph sections.
    xor     r12d, r12d
    mov     QWORD PTR [rsp + F_SIZE], RAMF_FIRST_PAYLOAD_OFFSET_V4
s_section:
    mov     r8, r12
    shl     r8, 4
    lea     rax, V4_SECTIONS
    add     r8, rax
    imul    r9, r12, RAMF_SECTION_DESC_SIZE
    lea     r9, [r15 + r9 + RAMF_HEADER_SIZE]
    lea     eax, [r12 + 1]
    mov     [r9].RAMF_SEC_DESC.sec_id, eax
    mov     eax, DWORD PTR [r8 + 4]
    mov     eax, DWORD PTR [r15 + rax]
    add     eax, DWORD PTR [r8 + 12]
    mov     [r9].RAMF_SEC_DESC.record_count, eax
    mov     edx, DWORD PTR [r8 + 8]
    mov     [r9].RAMF_SEC_DESC.record_stride, edx
    imul    rax, rdx
    mov     [r9].RAMF_SEC_DESC.byte_length, rax
    mov     r10, QWORD PTR [rsp + F_SIZE]
    mov     [r9].RAMF_SEC_DESC.file_offset, r10
    mov     edx, DWORD PTR [r8]
    mov     rsi, QWORD PTR [rbx + rdx]
    lea     rdi, [r15 + r10]
    mov     rcx, rax
    rep     movsb
    lea     rcx, [r15 + r10]
    mov     rdx, rax
    add     r10, rax
    add     r10, 63
    and     r10, -64
    mov     QWORD PTR [rsp + F_SIZE], r10
    call    GenesisCrc64_Compute
    imul    r9, r12, RAMF_SECTION_DESC_SIZE
    mov     QWORD PTR [r15 + r9 + RAMF_HEADER_SIZE + 20h], rax
    inc     r12d
    cmp     r12d, 6
    jb      s_section

    ; Creative property section.
    lea     rsi, [r15 + RAMF_HEADER_SIZE + 6*RAMF_SECTION_DESC_SIZE]
    mov     r10, QWORD PTR [rsp + F_SIZE]
    mov     DWORD PTR [rsi].RAMF_SEC_DESC.sec_id, SEC_ID_CREATIVE_PROPERTIES
    mov     [rsi].RAMF_SEC_DESC.file_offset, r10
    mov     [rsi].RAMF_SEC_DESC.byte_length, r14
    mov     DWORD PTR [rsi].RAMF_SEC_DESC.record_stride, SIZEOF CREATIVE_PROPERTY_REC
    lea     rdi, [r15 + r10]
    mov     rcx, rdi
    mov     rdx, r14
    call    Genesis_CreativeSectionSerialize
    mov     r12d, GEN_ERR_CAPACITY
    cmp     eax, r14d
    jne     s_done
    mov     eax, DWORD PTR [rdi].CREATIVE_SECTION_HDR.RecordCount
    mov     [rsi].RAMF_SEC_DESC.record_count, eax
    mov     rcx, rdi
    mov     rdx, r14
    call    GenesisCrc64_Compute
    mov     [rsi].RAMF_SEC_DESC.sec_crc64, rax

    mov     rcx, r15
    mov     rdx, r13
    call    GenesisCrc64_Compute
    mov     [r15].RAMF_HDR.file_crc64, rax

    ; Write to a temporary file and publish atomically.
    mov     r12d, GEN_ERR_IO
    lea     rcx, [rsp + F_TMP]
    mov     edx, GENERIC_WRITE
    xor     r8d, r8d
    xor     r9d, r9d
    mov     QWORD PTR [rsp + 20h], CREATE_ALWAYS
    mov     QWORD PTR [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp + 30h], 0
    call    CreateFileW
    cmp     rax, INVALID_HANDLE_VALUE
    je      s_done
    mov     rsi, rax
    mov     rcx, rsi
    mov     rdx, r15
    mov     r8d, r13d
    lea     r9, [rsp + F_IO]
    mov     DWORD PTR [rsp + F_IO], 0
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile
    test    eax, eax
    jz      s_abort
    cmp     DWORD PTR [rsp + F_IO], r13d
    jne     s_abort
    mov     rcx, rsi
    call    FlushFileBuffers
    test    eax, eax
    jz      s_abort
    mov     rcx, rsi
    call    CloseHandle
    test    eax, eax
    jz      s_unlink
    lea     rcx, [rsp + F_TMP]
    mov     rdx, QWORD PTR [rsp + F_PATH]
    mov     r8d, MOVEFILE_REPLACE_EXISTING or MOVEFILE_WRITE_THROUGH
    call    MoveFileExW
    test    eax, eax
    jz      s_unlink
    xor     r12d, r12d
    jmp     s_done
s_abort:
    mov     rcx, rsi
    call    CloseHandle
s_unlink:
    lea     rcx, [rsp + F_TMP]
    call    DeleteFileW
s_done:
    mov     rcx, QWORD PTR [rsp + F_IMAGE]
    call    Free
    mov     eax, r12d
    LEAVEV
Genesis_RamfV4Save ENDP

; Genesis_RamfV4Load: RCX = pCtx, RDX = pPathW -> EAX = GEN_OK / err
; The live context changes only after the whole image validates.
PUBLIC Genesis_RamfV4Load
Genesis_RamfV4Load PROC FRAME
    ENTERV
    mov     r12d, GEN_ERR_ARGS
    test    rbx, rbx
    jz      l_done
    test    rdx, rdx
    jz      l_done
    call    CtxReady
    test    eax, eax
    jz      l_done

    mov     r12d, GEN_ERR_IO
    mov     rcx, QWORD PTR [rsp + F_PATH]
    mov     edx, GENERIC_READ
    mov     r8d, FILE_SHARE_READ
    xor     r9d, r9d
    mov     QWORD PTR [rsp + 20h], OPEN_EXISTING
    mov     QWORD PTR [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp + 30h], 0
    call    CreateFileW
    cmp     rax, INVALID_HANDLE_VALUE
    je      l_done
    mov     QWORD PTR [rsp + F_HANDLE], rax
    mov     rcx, rax
    lea     rdx, [rsp + F_SIZE]
    call    GetFileSizeEx
    test    eax, eax
    jz      l_done
    mov     r13, QWORD PTR [rsp + F_SIZE]
    mov     r12d, GEN_ERR_CORRUPT
    cmp     r13, RAMF_FIRST_PAYLOAD_OFFSET_V4
    jb      l_done
    mov     r12d, GEN_ERR_CAPACITY
    cmp     r13, V4_MAX_FILE
    ja      l_done
    mov     rcx, r13
    call    Alloc
    mov     r12d, GEN_ERR_OOM
    test    rax, rax
    jz      l_done
    mov     QWORD PTR [rsp + F_IMAGE], rax
    mov     r15, rax
    mov     r12d, GEN_ERR_IO
    mov     rcx, QWORD PTR [rsp + F_HANDLE]
    mov     rdx, r15
    mov     r8d, r13d
    lea     r9, [rsp + F_IO]
    mov     DWORD PTR [rsp + F_IO], 0
    mov     QWORD PTR [rsp + 20h], 0
    call    ReadFile
    test    eax, eax
    jz      l_done
    cmp     DWORD PTR [rsp + F_IO], r13d
    jne     l_done

    mov     r12d, GEN_ERR_MAGIC
    cmp     DWORD PTR [r15].RAMF_HDR.magic, RAMF_MAGIC_V2
    jne     l_done
    mov     r12d, GEN_ERR_VERSION
    cmp     WORD PTR [r15].RAMF_HDR.version, RAMF_VERSION_V4
    jne     l_done
    mov     r12d, GEN_ERR_CORRUPT
    cmp     WORD PTR [r15].RAMF_HDR.section_count, RAMF_SECTION_COUNT_V4
    jne     l_done
    cmp     QWORD PTR [r15].RAMF_HDR.total_file_size, r13
    jne     l_done
    cmp     DWORD PTR [r15].RAMF_HDR.first_payload_off, RAMF_FIRST_PAYLOAD_OFFSET_V4
    jne     l_done
    cmp     DWORD PTR [r15].RAMF_HDR.flags, 0
    jne     l_done
    cmp     DWORD PTR [r15].RAMF_HDR.reserved0, 0
    jne     l_done

    mov     r14, [r15].RAMF_HDR.file_crc64
    mov     QWORD PTR [r15].RAMF_HDR.file_crc64, 0
    mov     rcx, r15
    mov     rdx, r13
    call    GenesisCrc64_Compute
    mov     r12d, GEN_ERR_CHECKSUM
    cmp     rax, r14
    jne     l_done

    lea     rcx, [r15 + RAMF_HEADER_SIZE]
    mov     rdx, r13
    mov     r8d, RAMF_FIRST_PAYLOAD_OFFSET_V4
    call    Genesis_RamfV4ValidateDirectory
    mov     r12d, eax
    test    eax, eax
    jnz     l_done

    ; Candidate view over the image for structural validation.
    mov     rsi, rbx
    lea     rdi, [rsp + F_CAND]
    mov     ecx, SIZEOF GENESIS_CTX
    rep     movsb
    lea     rcx, [rsp + F_CAND]
    mov     rdx, r15
    call    HeaderToCounts

    xor     r14d, r14d
l_section:
    imul    rsi, r14, RAMF_SECTION_DESC_SIZE
    lea     rsi, [r15 + rsi + RAMF_HEADER_SIZE]
    mov     r12d, GEN_ERR_CORRUPT
    lea     eax, [r14 + 1]
    cmp     [rsi].RAMF_SEC_DESC.sec_id, eax
    jne     l_done
    cmp     DWORD PTR [rsi].RAMF_SEC_DESC.sec_flags, 0
    jne     l_done
    cmp     QWORD PTR [rsi].RAMF_SEC_DESC.reserved0, 0
    jne     l_done
    mov     rdi, [rsi].RAMF_SEC_DESC.file_offset
    mov     r12d, GEN_ERR_ALIGN
    test    rdi, 3Fh
    jnz     l_done
    add     rdi, r15
    mov     rcx, rdi
    mov     rdx, [rsi].RAMF_SEC_DESC.byte_length
    call    GenesisCrc64_Compute
    mov     r12d, GEN_ERR_CHECKSUM
    cmp     rax, [rsi].RAMF_SEC_DESC.sec_crc64
    jne     l_done
    cmp     r14d, 6
    je      l_sections_done

    mov     r12d, GEN_ERR_CORRUPT
    mov     r8, r14
    shl     r8, 4
    lea     rax, V4_SECTIONS
    add     r8, rax
    mov     eax, DWORD PTR [r8 + 4]
    mov     eax, DWORD PTR [r15 + rax]
    add     eax, DWORD PTR [r8 + 12]
    jc      l_done
    cmp     [rsi].RAMF_SEC_DESC.record_count, eax
    jne     l_done
    mov     edx, DWORD PTR [r8 + 8]
    cmp     [rsi].RAMF_SEC_DESC.record_stride, edx
    jne     l_done
    imul    rax, rdx
    cmp     [rsi].RAMF_SEC_DESC.byte_length, rax
    jne     l_done
    mov     edx, DWORD PTR [r8]
    mov     QWORD PTR [rsp + F_CAND + rdx], rdi
    inc     r14d
    jmp     l_section
l_sections_done:
    mov     r12d, GEN_ERR_CORRUPT
    cmp     DWORD PTR [rsi].RAMF_SEC_DESC.record_stride, SIZEOF CREATIVE_PROPERTY_REC
    jne     l_done
    mov     ecx, [rsi].RAMF_SEC_DESC.record_count
    cmp     ecx, 16
    ja      l_done
    call    Genesis_CreativeSectionMeasureCount
    cmp     rax, [rsi].RAMF_SEC_DESC.byte_length
    jne     l_done

    lea     rcx, [rsp + F_CAND]
    call    Genesis_Verify
    mov     r12d, eax
    test    eax, eax
    jnz     l_done

    ; The creative codec validates fully before replacing its arena.
    mov     rcx, rdi
    mov     rdx, [rsi].RAMF_SEC_DESC.byte_length
    call    Genesis_CreativeSectionDeserialize
    mov     r12d, eax
    test    eax, eax
    jnz     l_done

    ; Commit into the context's own arenas.
    xor     r14d, r14d
l_commit:
    imul    r9, r14, RAMF_SECTION_DESC_SIZE
    lea     r9, [r15 + r9 + RAMF_HEADER_SIZE]
    mov     r8, r14
    shl     r8, 4
    lea     rax, V4_SECTIONS
    mov     eax, DWORD PTR [rax + r8]
    mov     rdi, QWORD PTR [rbx + rax]
    mov     rsi, [r9].RAMF_SEC_DESC.file_offset
    add     rsi, r15
    mov     rcx, [r9].RAMF_SEC_DESC.byte_length
    rep     movsb
    inc     r14d
    cmp     r14d, 6
    jb      l_commit
    mov     rcx, rbx
    mov     rdx, r15
    call    HeaderToCounts

    mov     r14, [rbx].GENESIS_CTX.pConceptHashTab
    mov     rdi, r14
    mov     ecx, [rbx].GENESIS_CTX.hash_cap
    mov     eax, -1
    rep     stosd
    mov     edx, [rbx].GENESIS_CTX.hash_cap
    dec     edx
    xor     ecx, ecx
l_rehash:
    cmp     ecx, [rbx].GENESIS_CTX.concept_count
    jae     l_ok
    mov     r8, rcx
    shl     r8, 5
    add     r8, [rbx].GENESIS_CTX.pConcepts
    mov     eax, DWORD PTR [r8].CONCEPT_REC.hash64
    and     eax, edx
l_probe:
    cmp     DWORD PTR [r14 + rax*4], INVALID_ID
    je      l_slot
    inc     eax
    and     eax, edx
    jmp     l_probe
l_slot:
    mov     DWORD PTR [r14 + rax*4], ecx
    inc     ecx
    jmp     l_rehash
l_ok:
    xor     r12d, r12d
l_done:
    mov     rcx, QWORD PTR [rsp + F_IMAGE]
    call    Free
    mov     rcx, QWORD PTR [rsp + F_HANDLE]
    cmp     rcx, INVALID_HANDLE_VALUE
    je      l_ret
    call    CloseHandle
l_ret:
    mov     eax, r12d
    LEAVEV
Genesis_RamfV4Load ENDP

END

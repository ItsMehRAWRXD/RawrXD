; ==============================================================================
; genesis_runtime.asm — Genesis context lifecycle and arena ownership
; Windows x64 MASM64 | Zero-CRT | Kernel32 only
;
; Genesis_Create receives a caller-owned GENESIS_CTX pointer.  It preserves the
; CLI configuration already parsed into that context, initializes all runtime
; arenas, and returns GEN_OK/GEN_ERR_OOM.  Every arena is released by
; Genesis_Destroy, including the creative section owned by Genesis_CreativeInit.
; ==============================================================================

OPTION CASEMAP:NONE

EXTERNDEF VirtualAlloc:PROC
EXTERNDEF VirtualFree:PROC

INCLUDE genesis_g19.inc
INCLUDE genesis_creative.inc

.CODE

; ------------------------------------------------------------------------------
; AllocateArena
;   RCX = byte count
;   RDX = requested protection (currently normalized to PAGE_READWRITE)
;   RAX = committed base address or NULL
; ------------------------------------------------------------------------------
AllocateArena PROC FRAME
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     r10, rcx
    xor     ecx, ecx
    mov     rdx, r10
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc

    add     rsp, 28h
    ret
AllocateArena ENDP

; ------------------------------------------------------------------------------
; FreeArena
;   RCX = arena base address (not a pointer-to-pointer)
; ------------------------------------------------------------------------------
FreeArena PROC FRAME
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    test    rcx, rcx
    jz      fa_done
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree

fa_done:
    add     rsp, 20h
    ret
FreeArena ENDP

; ------------------------------------------------------------------------------
; Genesis_Create
;   RCX = caller-owned GENESIS_CTX
;   RAX = GEN_OK or GEN_ERR_*
; ------------------------------------------------------------------------------
PUBLIC Genesis_Create
Genesis_Create PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rdi
    .PUSHREG rdi
    sub     rsp, 68h
    .ALLOCSTACK 68h
    .ENDPROLOG

    mov     rbx, rcx
    test    rbx, rbx
    jz      gc_bad

    ; ParseCliArgs has already populated these fields.  Genesis_Create must not
    ; erase them while clearing the mutable runtime state.
    mov     rax, [rbx].GENESIS_CTX.hStdOut
    mov     [rsp + 20h], rax
    mov     rax, [rbx].GENESIS_CTX.hStdErr
    mov     [rsp + 28h], rax
    mov     eax, [rbx].GENESIS_CTX.mode_flags
    mov     [rsp + 30h], eax
    mov     rax, [rbx].GENESIS_CTX.pLearnPathW
    mov     [rsp + 38h], rax
    mov     rax, [rbx].GENESIS_CTX.pLearnSourcePathW
    mov     [rsp + 40h], rax
    mov     rax, [rbx].GENESIS_CTX.pSavePathW
    mov     [rsp + 48h], rax
    mov     rax, [rbx].GENESIS_CTX.pLoadPathW
    mov     [rsp + 50h], rax
    mov     rax, [rbx].GENESIS_CTX.pAskQueryW
    mov     [rsp + 58h], rax

    ; Clear the complete caller-owned descriptor before publishing arenas.
    xor     eax, eax
    mov     ecx, SIZEOF GENESIS_CTX
    mov     rdi, rbx
    cld
    rep     stosb

    ; Restore CLI configuration and diagnostic handles.
    mov     rax, [rsp + 20h]
    mov     [rbx].GENESIS_CTX.hStdOut, rax
    mov     rax, [rsp + 28h]
    mov     [rbx].GENESIS_CTX.hStdErr, rax
    mov     eax, [rsp + 30h]
    mov     [rbx].GENESIS_CTX.mode_flags, eax
    mov     rax, [rsp + 38h]
    mov     [rbx].GENESIS_CTX.pLearnPathW, rax
    mov     rax, [rsp + 40h]
    mov     [rbx].GENESIS_CTX.pLearnSourcePathW, rax
    mov     rax, [rsp + 48h]
    mov     [rbx].GENESIS_CTX.pSavePathW, rax
    mov     rax, [rsp + 50h]
    mov     [rbx].GENESIS_CTX.pLoadPathW, rax
    mov     rax, [rsp + 58h]
    mov     [rbx].GENESIS_CTX.pAskQueryW, rax

    ; Publish capacities before any subsystem can consume the context.
    mov     DWORD PTR [rbx].GENESIS_CTX.cap_concepts, INIT_CAP_CONCEPTS
    mov     DWORD PTR [rbx].GENESIS_CTX.cap_edges, INIT_CAP_EDGES
    mov     DWORD PTR [rbx].GENESIS_CTX.cap_prov, INIT_CAP_PROVENANCE
    mov     DWORD PTR [rbx].GENESIS_CTX.cap_lexicon, INIT_CAP_LEXICON_BYTES
    mov     DWORD PTR [rbx].GENESIS_CTX.cap_triples, INIT_CAP_TRIPLES
    mov     DWORD PTR [rbx].GENESIS_CTX.hash_cap, INIT_HASH_BUCKETS

    ; Core concept arena.
    mov     rcx, INIT_CAP_CONCEPTS * SIZEOF CONCEPT_REC
    call    AllocateArena
    mov     [rbx].GENESIS_CTX.pConcepts, rax
    test    rax, rax
    jz      gc_oom

    ; CSR row pointers.
    mov     rcx, (INIT_CAP_CONCEPTS + 1) * 4
    call    AllocateArena
    mov     [rbx].GENESIS_CTX.pRowPtr, rax
    test    rax, rax
    jz      gc_oom

    ; CSR edges.
    mov     rcx, INIT_CAP_EDGES * SIZEOF CSR_EDGE
    call    AllocateArena
    mov     [rbx].GENESIS_CTX.pEdges, rax
    test    rax, rax
    jz      gc_oom

    ; Provenance records.
    mov     rcx, INIT_CAP_PROVENANCE * SIZEOF PROVENANCE_REC
    call    AllocateArena
    mov     [rbx].GENESIS_CTX.pProvenance, rax
    test    rax, rax
    jz      gc_oom

    ; Lexicon and triples.
    mov     rcx, INIT_CAP_LEXICON_BYTES
    call    AllocateArena
    mov     [rbx].GENESIS_CTX.pLexicon, rax
    test    rax, rax
    jz      gc_oom

    mov     rcx, INIT_CAP_TRIPLES * SIZEOF TRIPLE_REC
    call    AllocateArena
    mov     [rbx].GENESIS_CTX.pTriples, rax
    test    rax, rax
    jz      gc_oom

    ; Hash buckets use INVALID_ID, not zero, as the empty sentinel.
    mov     rcx, INIT_HASH_BUCKETS * 4
    call    AllocateArena
    mov     [rbx].GENESIS_CTX.pConceptHashTab, rax
    test    rax, rax
    jz      gc_oom
    mov     rdi, rax
    mov     ecx, INIT_HASH_BUCKETS
    mov     eax, INVALID_ID
    rep     stosd

    ; Temporary CSR construction tables.
    mov     rcx, INIT_CAP_CONCEPTS * 4
    call    AllocateArena
    mov     [rbx].GENESIS_CTX.pEdgeBuildHead, rax
    test    rax, rax
    jz      gc_oom

    mov     rcx, INIT_CAP_TRIPLES * 4
    call    AllocateArena
    mov     [rbx].GENESIS_CTX.pEdgeBuildNext, rax
    test    rax, rax
    jz      gc_oom

    ; Creative arenas: scene, relations, geometry, paths, HTML.
    ; These are allocated here rather than through a second lifecycle entry so
    ; conversation-only hosts can link the Genesis runtime without the renderer.
    mov     DWORD PTR [rbx + CR_off_scene_count], 0
    mov     DWORD PTR [rbx + CR_off_scene_cap], CR_MAX_SCENE_OBJECTS
    mov     DWORD PTR [rbx + CR_off_rel_count], 0
    mov     DWORD PTR [rbx + CR_off_rel_cap], CR_MAX_SCENE_OBJECTS
    mov     DWORD PTR [rbx + CR_off_parts_count], 0
    mov     DWORD PTR [rbx + CR_off_parts_cap], CR_MAX_PARTS
    mov     DWORD PTR [rbx + CR_off_path_off], 0
    mov     DWORD PTR [rbx + CR_off_path_cap], CR_MAX_PATH_BYTES
    mov     DWORD PTR [rbx + CR_off_html_len], 0
    mov     DWORD PTR [rbx + CR_off_html_cap], CR_MAX_HTML_BYTES
    mov     DWORD PTR [rbx + CR_off_canvas_w], CR_DEFAULT_CANVAS_W
    mov     DWORD PTR [rbx + CR_off_canvas_h], CR_DEFAULT_CANVAS_H
    mov     DWORD PTR [rbx + CR_off_draw_flags], DRAW_ANIMATE or DRAW_SCENE_BG
    mov     QWORD PTR [rbx + CR_off_generation], 1

    mov     rcx, CR_MAX_SCENE_OBJECTS * SCENE_OBJECT_STRIDE
    call    AllocateArena
    mov     [rbx + CR_off_pScene], rax
    test    rax, rax
    jz      gc_oom

    mov     rcx, CR_MAX_SCENE_OBJECTS * SCENE_REL_STRIDE
    call    AllocateArena
    mov     [rbx + CR_off_pRels], rax
    test    rax, rax
    jz      gc_oom

    mov     rcx, CR_MAX_PARTS * GEOM_PART_STRIDE
    call    AllocateArena
    mov     [rbx + CR_off_pParts], rax
    test    rax, rax
    jz      gc_oom

    mov     rcx, CR_MAX_PATH_BYTES
    call    AllocateArena
    mov     [rbx + CR_off_pPathStr], rax
    test    rax, rax
    jz      gc_oom

    mov     rcx, CR_MAX_HTML_BYTES
    call    AllocateArena
    mov     [rbx + CR_off_pHtmlBuf], rax
    test    rax, rax
    jz      gc_oom

    xor     eax, eax
    jmp     gc_done

gc_oom:
    mov     rcx, rbx
    call    Genesis_Destroy
    mov     eax, GEN_ERR_OOM
    jmp     gc_done

gc_bad:
    mov     eax, GEN_ERR_ARGS

gc_done:
    add     rsp, 68h
    pop     rdi
    pop     rbx
    ret
Genesis_Create ENDP

; ------------------------------------------------------------------------------
; Genesis_Destroy
;   RCX = caller-owned GENESIS_CTX
; ------------------------------------------------------------------------------
PUBLIC Genesis_Destroy
Genesis_Destroy PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    mov     rbx, rcx
    test    rbx, rbx
    jz      gd_done

    ; Release creative arenas and the normalized prompt.
    mov     rcx, [rbx + CR_off_pPromptA]
    call    FreeArena
    mov     QWORD PTR [rbx + CR_off_pPromptA], 0

    mov     rcx, [rbx + CR_off_pHtmlBuf]
    call    FreeArena
    mov     QWORD PTR [rbx + CR_off_pHtmlBuf], 0

    mov     rcx, [rbx + CR_off_pPathStr]
    call    FreeArena
    mov     QWORD PTR [rbx + CR_off_pPathStr], 0

    mov     rcx, [rbx + CR_off_pParts]
    call    FreeArena
    mov     QWORD PTR [rbx + CR_off_pParts], 0

    mov     rcx, [rbx + CR_off_pRels]
    call    FreeArena
    mov     QWORD PTR [rbx + CR_off_pRels], 0

    mov     rcx, [rbx + CR_off_pScene]
    call    FreeArena
    mov     QWORD PTR [rbx + CR_off_pScene], 0

    mov     rcx, [rbx].GENESIS_CTX.pEdgeBuildNext
    call    FreeArena
    mov     QWORD PTR [rbx].GENESIS_CTX.pEdgeBuildNext, 0

    mov     rcx, [rbx].GENESIS_CTX.pEdgeBuildHead
    call    FreeArena
    mov     QWORD PTR [rbx].GENESIS_CTX.pEdgeBuildHead, 0

    mov     rcx, [rbx].GENESIS_CTX.pConceptHashTab
    call    FreeArena
    mov     QWORD PTR [rbx].GENESIS_CTX.pConceptHashTab, 0

    mov     rcx, [rbx].GENESIS_CTX.pTriples
    call    FreeArena
    mov     QWORD PTR [rbx].GENESIS_CTX.pTriples, 0

    mov     rcx, [rbx].GENESIS_CTX.pLexicon
    call    FreeArena
    mov     QWORD PTR [rbx].GENESIS_CTX.pLexicon, 0

    mov     rcx, [rbx].GENESIS_CTX.pProvenance
    call    FreeArena
    mov     QWORD PTR [rbx].GENESIS_CTX.pProvenance, 0

    mov     rcx, [rbx].GENESIS_CTX.pEdges
    call    FreeArena
    mov     QWORD PTR [rbx].GENESIS_CTX.pEdges, 0

    mov     rcx, [rbx].GENESIS_CTX.pRowPtr
    call    FreeArena
    mov     QWORD PTR [rbx].GENESIS_CTX.pRowPtr, 0

    mov     rcx, [rbx].GENESIS_CTX.pConcepts
    call    FreeArena
    mov     QWORD PTR [rbx].GENESIS_CTX.pConcepts, 0

gd_done:
    add     rsp, 20h
    pop     rbx
    ret
Genesis_Destroy ENDP

END

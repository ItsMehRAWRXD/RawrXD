; genesis_runtime.asm — native Genesis context lifecycle and runtime guards
; The lifecycle owns every arena referenced by GENESIS_CTX and is deliberately
; fail-closed: a partial allocation is released before returning GEN_ERR_OOM.

INCLUDE genesis_g19.inc

.DATA
ALIGN 8
szMkCreateStart   DB "CREATE_START", 13, 10, 0
szMkCreateConcepts DB "CREATE_CONCEPTS", 13, 10, 0
szMkCreateRowPtr  DB "CREATE_ROWPTR", 13, 10, 0
szMkCreateEdges   DB "CREATE_EDGES", 13, 10, 0
szMkCreateProv    DB "CREATE_PROV", 13, 10, 0
szMkCreateLexicon DB "CREATE_LEXICON", 13, 10, 0
szMkCreateTriples DB "CREATE_TRIPLES", 13, 10, 0
szMkCreateHashTab DB "CREATE_HASHTAB", 13, 10, 0
szMkCreateEdgeHead DB "CREATE_EDGEHEAD", 13, 10, 0
szMkCreateEdgeNext DB "CREATE_EDGENEXT", 13, 10, 0
szMkCreateDone    DB "CREATE_DONE", 13, 10, 0
szMkAllocStart    DB "ALLOC_START", 13, 10, 0
szMkAllocDone     DB "ALLOC_DONE", 13, 10, 0
szMkCreateZero    DB "CREATE_ZEROED", 13, 10, 0
szMkAllocConcepts DB "ALLOC_CONCEPTS", 13, 10, 0
szMkAllocRowPtr   DB "ALLOC_ROWPTR", 13, 10, 0
szMkAllocEdges    DB "ALLOC_EDGES", 13, 10, 0
szMkAllocProv     DB "ALLOC_PROV", 13, 10, 0
szMkAllocLexicon  DB "ALLOC_LEXICON", 13, 10, 0
szMkAllocTriples  DB "ALLOC_TRIPLES", 13, 10, 0
szMkAllocHashTab  DB "ALLOC_HASHTAB", 13, 10, 0
szMkAllocEdgeHead DB "ALLOC_EDGEHEAD", 13, 10, 0
szMkAllocEdgeNext DB "ALLOC_EDGENEXT", 13, 10, 0

.CODE

AllocateArena PROC FRAME
    ; RCX = byte count, RDX = protection -> RAX = base or NULL
    push    rbx
    .PUSHREG rbx
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov     r10, rcx
    xor     ecx, ecx
    mov     rdx, r10
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    mov     rbx, rax           ; save allocation result in non-volatile RBX
    mov     rax, rbx           ; return allocation result
    add     rsp, 28h
    pop     rbx
    ret
AllocateArena ENDP

FreeArena PROC FRAME
    ; RCX = base; NULL is accepted.
    push    rbx
    .PUSHREG rbx
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    test    rcx, rcx
    jz      @F
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
@@:
    add     rsp, 28h
    pop     rbx
    ret
FreeArena ENDP

PUBLIC Genesis_Create
Genesis_Create PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rdi
    .PUSHREG rdi
    sub     rsp, 78h
    .ALLOCSTACK 78h
    .ENDPROLOG

    mov     rbx, rcx                      ; rbx = pCtx
    test    rbx, rbx
    jz      create_bad                    ; validate BEFORE any dereference

    ; Save caller-provided configuration before zeroing context.  The CLI parser
    ; stores mode bits and wide-string pointers in this same context; preserve
    ; them along with both diagnostic handles so Genesis_Create is non-destructive
    ; to the caller's selected pipeline.
    mov     rax, [rbx].GENESIS_CTX.hStdOut
    mov     QWORD PTR [rsp + 0020h], rax   ; stdout handle
    mov     rax, [rbx].GENESIS_CTX.hStdErr
    mov     QWORD PTR [rsp + 0028h], rax   ; stderr handle
    mov     eax, [rbx].GENESIS_CTX.mode_flags
    mov     DWORD PTR [rsp + 0030h], eax   ; mode bits
    mov     rax, [rbx].GENESIS_CTX.pLearnPathW
    mov     QWORD PTR [rsp + 0038h], rax
    mov     rax, [rbx].GENESIS_CTX.pLearnSourcePathW
    mov     QWORD PTR [rsp + 0040h], rax
    mov     rax, [rbx].GENESIS_CTX.pSavePathW
    mov     QWORD PTR [rsp + 0048h], rax
    mov     rax, [rbx].GENESIS_CTX.pLoadPathW
    mov     QWORD PTR [rsp + 0050h], rax
    mov     rax, [rbx].GENESIS_CTX.pAskQueryW
    mov     QWORD PTR [rsp + 0058h], rax

    ; CREATE_START marker (before zeroing, handles still valid)
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [szMkCreateStart]
    call    PrintA

    xor     eax, eax
    mov     ecx, SIZEOF GENESIS_CTX
    mov     rdi, rbx
    cld
    rep stosb                               ; zero entire context (clears handles!)

    ; POST-ZERO marker (after rep stosb, before handle restore)
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [szMkCreateZero]
    call    PrintA
    mov     rax, QWORD PTR [rsp + 0020h]
    mov     [rbx].GENESIS_CTX.hStdOut, rax
    mov     rax, QWORD PTR [rsp + 0028h]
    mov     [rbx].GENESIS_CTX.hStdErr, rax
    mov     eax, DWORD PTR [rsp + 0030h]
    mov     [rbx].GENESIS_CTX.mode_flags, eax
    mov     rax, QWORD PTR [rsp + 0038h]
    mov     [rbx].GENESIS_CTX.pLearnPathW, rax
    mov     rax, QWORD PTR [rsp + 0040h]
    mov     [rbx].GENESIS_CTX.pLearnSourcePathW, rax
    mov     rax, QWORD PTR [rsp + 0048h]
    mov     [rbx].GENESIS_CTX.pSavePathW, rax
    mov     rax, QWORD PTR [rsp + 0050h]
    mov     [rbx].GENESIS_CTX.pLoadPathW, rax
    mov     rax, QWORD PTR [rsp + 0058h]
    mov     [rbx].GENESIS_CTX.pAskQueryW, rax

    mov     DWORD PTR [rbx].GENESIS_CTX.cap_concepts, INIT_CAP_CONCEPTS
    mov     DWORD PTR [rbx].GENESIS_CTX.cap_edges, INIT_CAP_EDGES
    mov     DWORD PTR [rbx].GENESIS_CTX.cap_prov, INIT_CAP_PROVENANCE
    mov     DWORD PTR [rbx].GENESIS_CTX.cap_lexicon, INIT_CAP_LEXICON_BYTES
    mov     DWORD PTR [rbx].GENESIS_CTX.cap_triples, INIT_CAP_TRIPLES
    mov     DWORD PTR [rbx].GENESIS_CTX.hash_cap, INIT_HASH_BUCKETS

    ; Creative context capacities (genesis_creative.inc)
    mov     DWORD PTR [rbx + 0CCh], 64        ; scene_cap = CR_MAX_SCENE_OBJECTS
    mov     DWORD PTR [rbx + 0FCh], 512       ; rel_cap = CR_MAX_PARTS (rel uses same cap)
    mov     DWORD PTR [rbx + 010Ch], 512      ; parts_cap = CR_MAX_PARTS
    mov     DWORD PTR [rbx + 0ECh], 1048576   ; html_cap = CR_MAX_HTML_BYTES
    mov     DWORD PTR [rbx + 0120h], 800      ; canvas_w = CR_DEFAULT_CANVAS_W
    mov     DWORD PTR [rbx + 0124h], 600      ; canvas_h = CR_DEFAULT_CANVAS_H

    ; PRE-ALLOC marker (about to call first VirtualAlloc)
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [szMkAllocStart]
    call    PrintA

    ; Re-set AllocateArena args after PrintA clobbers volatile RCX/RDX
    mov     rcx, INIT_CAP_CONCEPTS * SIZEOF CONCEPT_REC
    mov     edx, PAGE_READWRITE
    call    AllocateArena
    mov     [rbx].GENESIS_CTX.pConcepts, rax
    test    rax, rax
    jz      create_fail

    ; Concepts allocated
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [szMkCreateConcepts]
    call    PrintA

    mov     rcx, (INIT_CAP_CONCEPTS + 1) * 4
    call    AllocateArena
    mov     [rbx].GENESIS_CTX.pRowPtr, rax
    test    rax, rax
    jz      create_fail

    ; CREATE_ROWPTR marker
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [szMkCreateRowPtr]
    call    PrintA

    mov     rcx, INIT_CAP_EDGES * SIZEOF CSR_EDGE
    call    AllocateArena
    mov     [rbx].GENESIS_CTX.pEdges, rax
    test    rax, rax
    jz      create_fail

    ; CREATE_EDGES marker
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [szMkCreateEdges]
    call    PrintA

    mov     rcx, INIT_CAP_PROVENANCE * SIZEOF PROVENANCE_REC
    call    AllocateArena
    mov     [rbx].GENESIS_CTX.pProvenance, rax
    test    rax, rax
    jz      create_fail

    ; CREATE_PROV marker
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [szMkCreateProv]
    call    PrintA

    mov     rcx, INIT_CAP_LEXICON_BYTES
    call    AllocateArena
    mov     [rbx].GENESIS_CTX.pLexicon, rax
    test    rax, rax
    jz      create_fail

    ; CREATE_LEXICON marker
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [szMkCreateLexicon]
    call    PrintA

    mov     rcx, INIT_CAP_TRIPLES * SIZEOF TRIPLE_REC
    call    AllocateArena
    mov     [rbx].GENESIS_CTX.pTriples, rax
    test    rax, rax
    jz      create_fail

    ; CREATE_TRIPLES marker
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [szMkCreateTriples]
    call    PrintA

    mov     rcx, INIT_HASH_BUCKETS * 4
    call    AllocateArena
    mov     [rbx].GENESIS_CTX.pConceptHashTab, rax
    test    rax, rax
    jz      create_fail

    ; VirtualAlloc returns zeroed pages, but hash buckets use -1 as the empty
    ; sentinel.  Initialize every bucket before the first InternConcept call.
    mov     rdi, rax
    mov     ecx, INIT_HASH_BUCKETS
    mov     eax, -1
    rep     stosd

    ; CREATE_HASHTAB marker
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [szMkCreateHashTab]
    call    PrintA

    mov     rcx, INIT_CAP_CONCEPTS * 4
    call    AllocateArena
    mov     [rbx].GENESIS_CTX.pEdgeBuildHead, rax
    test    rax, rax
    jz      create_fail

    ; CREATE_EDGEHEAD marker
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [szMkCreateEdgeHead]
    call    PrintA

    mov     rcx, INIT_CAP_TRIPLES * 4
    call    AllocateArena
    mov     [rbx].GENESIS_CTX.pEdgeBuildNext, rax
    test    rax, rax
    jz      create_fail

    ; Allocate pScene arena (offset 0C0h) — SCENE_OBJECT[CR_MAX_SCENE_OBJECTS]
    mov     rcx, 64 * 56
    mov     edx, PAGE_READWRITE
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, 0
    call    AllocateArena
    test    rax, rax
    jz      create_fail
    mov     [rbx + 0C0h], rax

    ; Allocate pParts arena (offset 0100h) — GEOM_PART[CR_MAX_PARTS]
    mov     rcx, 512 * 84
    mov     edx, PAGE_READWRITE
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, 0
    call    AllocateArena
    test    rax, rax
    jz      create_fail
    mov     [rbx + 0100h], rax

    ; Allocate pHtmlBuf arena (offset 0E0h) — CR_MAX_HTML_BYTES
    mov     rcx, 65536
    mov     edx, PAGE_READWRITE
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, 0
    call    AllocateArena
    test    rax, rax
    jz      create_fail
    mov     [rbx + 0E0h], rax

    ; CREATE_EDGENEXT marker
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [szMkCreateEdgeNext]
    call    PrintA

    mov     eax, GEN_OK
    jmp     create_done
create_fail:
    mov     rcx, rbx
    call    Genesis_Destroy
    mov     eax, GEN_ERR_OOM
    jmp     create_done
create_bad:
    mov     eax, GEN_ERR_ARGS
create_done:
    add     rsp, 78h
    pop     rdi
    pop     rbx
    ret
Genesis_Create ENDP

PUBLIC Genesis_Destroy
Genesis_Destroy PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    test    rcx, rcx
    jz      destroy_done

    mov     rbx, rcx

    ; Free pEdgeBuildNext (offset 40h)
    mov     rcx, [rbx + 40h]
    test    rcx, rcx
    jz      skip_free_edge_next
    call    FreeArena
skip_free_edge_next:

    ; Free pEdgeBuildHead (offset 38h)
    mov     rcx, [rbx + 38h]
    test    rcx, rcx
    jz      skip_free_edge_head
    call    FreeArena
skip_free_edge_head:

    ; Free pConceptHashTab (offset 30h)
    mov     rcx, [rbx + 30h]
    test    rcx, rcx
    jz      skip_free_hash_tab
    call    FreeArena
skip_free_hash_tab:

    ; Free pTriples (offset 28h)
    mov     rcx, [rbx + 28h]
    test    rcx, rcx
    jz      skip_free_triples
    call    FreeArena
skip_free_triples:

    ; Free pLexicon (offset 20h)
    mov     rcx, [rbx + 20h]
    test    rcx, rcx
    jz      skip_free_lexicon
    call    FreeArena
skip_free_lexicon:

    ; Free pProvenance (offset 18h)
    mov     rcx, [rbx + 18h]
    test    rcx, rcx
    jz      skip_free_prov
    call    FreeArena
skip_free_prov:

    ; Free pEdges (offset 10h)
    mov     rcx, [rbx + 10h]
    test    rcx, rcx
    jz      skip_free_edges
    call    FreeArena
skip_free_edges:

    ; Free pRowPtr (offset 08h)
    mov     rcx, [rbx + 08h]
    test    rcx, rcx
    jz      skip_free_rowptr
    call    FreeArena
skip_free_rowptr:

    ; Free pConcepts (offset 00h)
    mov     rcx, [rbx + 00h]
    test    rcx, rcx
    jz      skip_free_concepts
    call    FreeArena
skip_free_concepts:

    ; Free pScene (offset 0C0h)
    mov     rcx, [rbx + 0C0h]
    test    rcx, rcx
    jz      skip_free_scene
    call    FreeArena
skip_free_scene:

    ; Free pParts (offset 0100h)
    mov     rcx, [rbx + 0100h]
    test    rcx, rcx
    jz      skip_free_parts
    call    FreeArena
skip_free_parts:

    ; Free pHtmlBuf (offset 0E0h)
    mov     rcx, [rbx + 0E0h]
    test    rcx, rcx
    jz      skip_free_html
    call    FreeArena
skip_free_html:

destroy_done:
    add     rsp, 28h
    pop     rbx
    ret
Genesis_Destroy ENDP

END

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
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov     r10, rcx
    xor     ecx, ecx
    mov     rdx, r10
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc

    ; Return VirtualAlloc's RAX directly.  Do not call diagnostics here: RCX is
    ; volatile across VirtualAlloc and is not a valid output handle.
    add     rsp, 28h
    ret
AllocateArena ENDP

FreeArena PROC FRAME
    ; RCX = base; NULL is accepted.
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
    mov     rax, [rbx].GENESIS_CTX.pLoadV4PathW
    mov     QWORD PTR [rsp + 0058h], rax
    mov     rax, [rbx].GENESIS_CTX.pAskQueryW
    mov     QWORD PTR [rsp + 0060h], rax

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
    mov     [rbx].GENESIS_CTX.pLoadV4PathW, rax
    mov     rax, QWORD PTR [rsp + 0060h]
    mov     [rbx].GENESIS_CTX.pAskQueryW, rax

    ; Generation zero is reserved for an uncommitted/invalid context.
    mov     QWORD PTR [rbx].GENESIS_CTX.authoritative_generation, 1

    mov     DWORD PTR [rbx].GENESIS_CTX.cap_concepts, INIT_CAP_CONCEPTS
    mov     DWORD PTR [rbx].GENESIS_CTX.cap_edges, INIT_CAP_EDGES
    mov     DWORD PTR [rbx].GENESIS_CTX.cap_prov, INIT_CAP_PROVENANCE
    mov     DWORD PTR [rbx].GENESIS_CTX.cap_lexicon, INIT_CAP_LEXICON_BYTES
    mov     DWORD PTR [rbx].GENESIS_CTX.cap_triples, INIT_CAP_TRIPLES
    mov     DWORD PTR [rbx].GENESIS_CTX.hash_cap, INIT_HASH_BUCKETS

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

    ; CREATE_CONCEPTS marker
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
    push    rdi
    .PUSHREG rdi
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    test    rcx, rcx
    jz      destroy_done
    mov     rbx, rcx
    mov     rcx, [rbx].GENESIS_CTX.pConcepts
    call    FreeArena
    mov     rcx, [rbx].GENESIS_CTX.pRowPtr
    call    FreeArena
    mov     rcx, [rbx].GENESIS_CTX.pEdges
    call    FreeArena
    mov     rcx, [rbx].GENESIS_CTX.pProvenance
    call    FreeArena
    mov     rcx, [rbx].GENESIS_CTX.pLexicon
    call    FreeArena
    mov     rcx, [rbx].GENESIS_CTX.pTriples
    call    FreeArena
    mov     rcx, [rbx].GENESIS_CTX.pConceptHashTab
    call    FreeArena
    mov     rcx, [rbx].GENESIS_CTX.pEdgeBuildHead
    call    FreeArena
    mov     rcx, [rbx].GENESIS_CTX.pEdgeBuildNext
    call    FreeArena
    xor     eax, eax
    mov     ecx, SIZEOF GENESIS_CTX
    mov     rdi, rbx
    cld
    rep stosb
destroy_done:
    add     rsp, 28h
    pop     rdi
    pop     rbx
    ret
Genesis_Destroy ENDP

END

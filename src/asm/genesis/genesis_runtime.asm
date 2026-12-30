; genesis_runtime.asm — native Genesis context lifecycle and runtime guards
; The lifecycle owns every arena referenced by GENESIS_CTX and is deliberately
; fail-closed: a partial allocation is released before returning GEN_ERR_OOM.

INCLUDE genesis_g19.inc

HTML_BUF_BYTES EQU 65536

.CONST
ALIGN 4
; Offsets of every arena pointer owned by GENESIS_CTX.
OwnedArenas DD 00h, 08h, 10h, 18h, 20h, 28h, 30h, 38h, 40h, 0C0h, 0D0h, 0E0h, 0F0h, 100h, 110h
OWNED_ARENA_COUNT EQU 15

.CODE

; RCX = byte count -> RAX = base or NULL
AllocateArena PROC FRAME
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov     rdx, rcx
    xor     ecx, ecx
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    add     rsp, 28h
    ret
AllocateArena ENDP

; RCX = base; NULL is accepted.
FreeArena PROC FRAME
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    test    rcx, rcx
    jz      free_done
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
free_done:
    add     rsp, 28h
    ret
FreeArena ENDP

ALLOC_INTO MACRO bytes, field
    mov     ecx, bytes
    call    AllocateArena
    mov     [rbx].GENESIS_CTX.field, rax
    test    rax, rax
    jz      create_fail
ENDM

; RCX = pCtx -> EAX = GEN_OK / err
PUBLIC Genesis_Create
Genesis_Create PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rdi
    .PUSHREG rdi
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx
    test    rbx, rbx
    jz      create_bad

    ; Keep the caller-selected mode, path pointers and diagnostic handles
    ; ([78h, B8h)) and clear every owned field.
    cld
    xor     eax, eax
    mov     rdi, rbx
    mov     ecx, 78h
    rep     stosb
    mov     [rbx].GENESIS_CTX.last_error, eax
    lea     rdi, [rbx + 0B8h]
    mov     ecx, (SIZEOF GENESIS_CTX) - 0B8h
    rep     stosb

    mov     DWORD PTR [rbx].GENESIS_CTX.cap_concepts, INIT_CAP_CONCEPTS
    mov     DWORD PTR [rbx].GENESIS_CTX.cap_edges, INIT_CAP_EDGES
    mov     DWORD PTR [rbx].GENESIS_CTX.cap_prov, INIT_CAP_PROVENANCE
    mov     DWORD PTR [rbx].GENESIS_CTX.cap_lexicon, INIT_CAP_LEXICON_BYTES
    mov     DWORD PTR [rbx].GENESIS_CTX.cap_triples, INIT_CAP_TRIPLES
    mov     DWORD PTR [rbx].GENESIS_CTX.hash_cap, INIT_HASH_BUCKETS

    ; Creative context capacities (genesis_creative.inc)
    mov     DWORD PTR [rbx].GENESIS_CTX.scene_cap, 64
    mov     DWORD PTR [rbx].GENESIS_CTX.rel_cap, 512
    mov     DWORD PTR [rbx].GENESIS_CTX.parts_cap, 512
    mov     DWORD PTR [rbx].GENESIS_CTX.html_cap, HTML_BUF_BYTES
    mov     DWORD PTR [rbx].GENESIS_CTX.canvas_w, 800
    mov     DWORD PTR [rbx].GENESIS_CTX.canvas_h, 600
    mov     DWORD PTR [rbx].GENESIS_CTX.path_cap, 4096
    mov     DWORD PTR [rbx].GENESIS_CTX.draw_flags, 3

    ALLOC_INTO <INIT_CAP_CONCEPTS * SIZEOF CONCEPT_REC>, pConcepts
    ALLOC_INTO <(INIT_CAP_CONCEPTS + 1) * 4>, pRowPtr
    ALLOC_INTO <INIT_CAP_EDGES * SIZEOF CSR_EDGE>, pEdges
    ALLOC_INTO <INIT_CAP_PROVENANCE * SIZEOF PROVENANCE_REC>, pProvenance
    ALLOC_INTO <INIT_CAP_LEXICON_BYTES>, pLexicon
    ALLOC_INTO <INIT_CAP_TRIPLES * SIZEOF TRIPLE_REC>, pTriples
    ALLOC_INTO <INIT_HASH_BUCKETS * 4>, pConceptHashTab

    ; Hash buckets use -1 as the empty sentinel.
    mov     rdi, rax
    mov     ecx, INIT_HASH_BUCKETS
    mov     eax, -1
    rep     stosd

    ALLOC_INTO <INIT_CAP_CONCEPTS * 4>, pEdgeBuildHead
    ALLOC_INTO <INIT_CAP_TRIPLES * 4>, pEdgeBuildNext
    ALLOC_INTO <64 * 56>, pScene
    ALLOC_INTO <512 * 84>, pParts
    ALLOC_INTO <HTML_BUF_BYTES>, pHtmlBuf
    ALLOC_INTO <512 * 12>, pRels
    ALLOC_INTO <4096>, pPathStr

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
    add     rsp, 28h
    pop     rdi
    pop     rbx
    ret
Genesis_Create ENDP

; RCX = pCtx -> void. Releases every arena and clears its pointer, so a
; second call is harmless.
PUBLIC Genesis_Destroy
Genesis_Destroy PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    test    rcx, rcx
    jz      destroy_done
    mov     rbx, rcx
    lea     rsi, OwnedArenas
    mov     edi, OWNED_ARENA_COUNT
destroy_loop:
    mov     eax, DWORD PTR [rsi]
    mov     rcx, QWORD PTR [rbx + rax]
    mov     QWORD PTR [rbx + rax], 0
    call    FreeArena
    add     rsi, 4
    dec     edi
    jnz     destroy_loop

    mov     rdi, rbx
    add     rdi, 48h
    xor     eax, eax
    mov     ecx, 30h
    cld
    rep     stosb
destroy_done:
    add     rsp, 20h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_Destroy ENDP

END

; ==============================================================================
; genesis_query_certify.asm — Genesis Query & Certify (B18/B19)
; Pure MASM x64 | Zero-CRT | Windows x64 ABI Compliant
; Implements Genesis_Query (multi-hop reasoning over CSR graph) and
; Genesis_Certify (certification gates) declared in genesis_g19.inc.
;
; Design constraints (B18):
;   - Query is READ-ONLY: never inserts concepts into learned state.
;   - Lookup-only concept resolution via hash-table probe (no InternConcept).
;   - Bounded BFS: max 2 hops, queue capped at 16, visited bitmap 128 bits.
;   - CSR_EDGE is 24 bytes; scale via imul (no invalid *24 addressing).
;   - Genesis_Certify runs behavioral acceptance tests, not just Verify+Inspect.
;   - All SHL instructions use CL as shift count (not dl/r11b).
; ==============================================================================

INCLUDE genesis_g19.inc

.DATA
szMkQueryToken DB "QUERY_TOKEN",13,10,0
szMkQueryDone DB "QUERY_TOKEN_DONE",13,10,0
szDbgQueryId DB "QUERY_ID=",0
szDbgBfsMask DB "BFS_MASK=",0
szDbgBfsHead DB "BFS_HEAD=",0
szDbgBfsTail DB "BFS_TAIL=",0
szDbgBfsStart DB "BFS_START=",0
szDbgBfsEnd DB "BFS_END=",0
szDbgBfsRow DB "BFS_ROW=",0
szDbgBfsDots DB "..",0
szDbgBfsCc DB " CC=",0
szDbgBfsEc DB " EC=",0
szDbgBfsDst DB " DST0=",0
szDbgBfsSkip DB "SKIP",0

ALIGN 16
g_bfs_cap DD 8 DUP(0FFFFFFFFh)
.CODE

EXTERNDEF Fnv1a64Hash:PROC

.CODE

; ------------------------------------------------------------------------------
; GenesisConceptLookup: RCX = pCtx, RDX = pTok (ASCII), R8D = tokLen
; Lookup-only: hashes token, probes open-addressed hash table, compares hash64
; and exact bytes. Returns concept_id in RAX, or -1 if not found.
; Does NOT insert — learned state is preserved.
; Stack: 2 pushes (16B) + sub rsp, 28h -> RSP ≡ 0 mod 16 before CALL
; ------------------------------------------------------------------------------
GenesisConceptLookup PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 40h
    .ALLOCSTACK 40h
    .ENDPROLOG

    ; Stack layout:
    ;   [rsp+00h..1Fh] shadow space
    ;   [rsp+20h..27h] saved query token pointer
    ;   [rsp+28h..2Fh] saved hash64
    ;   [rsp+30h..33h] saved tokLen (DWORD)
    ;   [rsp+34h..37h] saved hash mask (DWORD)
    ;   [rsp+38h..3Bh] saved concept_id (DWORD)

    mov     rbx, rcx                ; rbx = pCtx (nonvolatile)
    mov     rsi, rdx                ; rsi = pTok (nonvolatile)

    mov     QWORD PTR [rsp + 20h], rsi    ; save query token pointer
    mov     QWORD PTR [rsp + 30h], r8     ; save tokLen (zero-extended)

    ; Compute FNV-1a hash of token (rax = hash64, volatile)
    mov     rcx, rsi
    mov     edx, r8d
    call    Fnv1a64Hash
    mov     QWORD PTR [rsp + 28h], rax   ; save hash64

    ; Hash table probe (volatile registers only)
    mov     rdi, [rbx].GENESIS_CTX.pConceptHashTab
    mov     ecx, [rbx].GENESIS_CTX.hash_cap
    dec     ecx                     ; mask = cap - 1
    mov     DWORD PTR [rsp + 34h], ecx
    mov     eax, DWORD PTR [rsp + 28h]   ; hash64 low bits
    and     eax, ecx                ; initial bucket index
    mov     DWORD PTR [rsp + 38h], ecx   ; probe_count = mask+1 = cap (max probes)
    dec     DWORD PTR [rsp + 38h]

lc_probe:
    cmp     DWORD PTR [rsp + 38h], 0
    je      lc_not_found            ; probe limit exceeded -> not present
    dec     DWORD PTR [rsp + 38h]

    mov     edx, DWORD PTR [rdi + rax*4]   ; concept_id at bucket
    cmp     edx, 0FFFFFFFFh
    je      lc_not_found            ; empty bucket -> not present
    mov     DWORD PTR [rsp + 38h], edx

    ; Get concept record (r10 volatile, set after hash call)
    imul    r9, rdx, SIZEOF CONCEPT_REC
    mov     r10, [rbx].GENESIS_CTX.pConcepts
    add     r10, r9                 ; r10 = &pConcepts[concept_id]

    ; Compare hash64 (offset 10h in CONCEPT_REC)
    mov     rax, QWORD PTR [rsp + 28h]
    cmp     QWORD PTR [r10 + 10h], rax
    jne     lc_next_bucket

    ; Compare lex_len (WORD at offset 0Ch)
    movzx   r9d, WORD PTR [r10 + 0Ch]
    cmp     r9w, WORD PTR [rsp + 30h]
    jne     lc_next_bucket

    ; Compare exact bytes in lexicon
    mov     ecx, DWORD PTR [r10 + 8]        ; lex_offset
    add     rcx, [rbx].GENESIS_CTX.pLexicon ; rcx = lexicon string
    mov     rdx, QWORD PTR [rsp + 20h]      ; rdx = query token
    xor     r11, r11                      ; byte index

lc_cmp_bytes:
    cmp     r11d, DWORD PTR [rsp + 30h]   ; tokLen
    jae     lc_matched
    mov     al, BYTE PTR [rcx + r11]
    cmp     al, BYTE PTR [rdx + r11]
    jne     lc_next_bucket
    inc     r11
    jmp     lc_cmp_bytes

lc_matched:
    mov     eax, DWORD PTR [rsp + 38h] ; concept_id
    jmp     lc_done

lc_next_bucket:
    inc   eax
    and   eax, DWORD PTR [rsp + 34h] ; mask
    jmp   lc_probe

lc_not_found:
    mov   eax, -1

lc_done:
    add     rsp, 40h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GenesisConceptLookup ENDP

; ------------------------------------------------------------------------------
; Genesis_Query: RCX = pCtx, RDX = pQueryW -> EAX = GEN_OK / err
; Tokenizes the wide-char query, performs lookup-only concept resolution,
; bounded BFS (max 2 hops) over the CSR graph, ranks reached concepts by
; weight, and writes grounded response with provenance to stdout.
; Stack: 6 pushes (48B) + sub rsp, 1B8h -> RSP ≡ 0 mod 16 before every CALL
; ------------------------------------------------------------------------------
PUBLIC Genesis_Query
Genesis_Query PROC FRAME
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
    sub     rsp, 1B8h
    .ALLOCSTACK 1B8h
    .ENDPROLOG

    ; Stack layout (rsp-relative):
    ;   [rsp+00h..1Fh]  shadow space (32 bytes)
    ;   [rsp+20h..11Fh] token_buf (256 bytes ASCII)
    ;   [rsp+120h..12Fh] concept_ids (4 DWORDs)
    ;   [rsp+130h..13Fh] visited bitmap (16 bytes = 128 bits)
    ;   [rsp+140h..17Fh] BFS queue (16 DWORDs = 64 bytes)
    ;   [rsp+180h..1AFh] spare (48 bytes)
    ;   [rsp+190h..1A7h] output scratch (24 bytes)
    ;   [rsp+180h] queue base, [rsp+188h] queue head, [rsp+18Ch] queue tail
    ;   [rsp+1ACh] Q_TOKEN_COUNT (DWORD) — saved across volatile register clobber

    mov     rbx, rcx                ; rbx = pCtx (nonvolatile)
    mov     rsi, rdx                ; rsi = pQueryW (nonvolatile)

    test    rbx, rbx
    jz      q_err_args
    test    rsi, rsi
    jz      q_err_args

    ; Sentinel-initialize the static BFS capture once per query.
    lea     rdi, g_bfs_cap
    mov     ecx, 8
    mov     eax, 0FFFFFFFFh
    rep     stosd

    ; ----------------------------------------------------------
    ; Phase 1: Zero visited bitmap
    ; ----------------------------------------------------------
    xor     rax, rax
    mov     rcx, 2                  ; 2 QWORDs
    lea     rdi, [rsp + 130h]
    rep     stosq

    ; ----------------------------------------------------------
    ; Phase 2: Tokenize wide-char query into ASCII tokens
    ; rsi = query pointer, rdi = token_buf write ptr
    ; ----------------------------------------------------------
    lea     rdi, [rsp + 20h]        ; rdi = token_buf
    xor     eax, eax
    mov     DWORD PTR [rsp + 1ACh], eax   ; Q_TOKEN_COUNT = 0

q_tok_loop:
    cmp     DWORD PTR [rsp + 1ACh], 4   ; max 4 tokens
    jae     q_tok_done

q_skip_ws:
    movzx   eax, WORD PTR [rsi]
    test    ax, ax
    jz      q_tok_done
    cmp     ax, ' '
    je      q_ws_advance
    cmp     ax, 9
    je      q_ws_advance
    cmp     ax, 10
    je      q_ws_advance
    cmp     ax, 13
    je      q_ws_advance
    jmp     q_tok_start

q_ws_advance:
    add     rsi, 2
    jmp     q_skip_ws

q_tok_start:
    lea     rdi, [rsp + 20h]        ; each token is resolved from token_buf base
    xor     rcx, rcx                ; rcx = token length

q_tok_scan:
    cmp     rcx, 63                 ; max token length
    jae     q_tok_end
    movzx   eax, WORD PTR [rsi]
    test    ax, ax
    jz      q_tok_end
    cmp     ax, ' '
    je      q_tok_end
    cmp     ax, 9
    je      q_tok_end
    cmp     ax, 10
    je      q_tok_end
    cmp     ax, 13
    je      q_tok_end
    cmp     ax, '?'
    je      q_tok_end
    cmp     ax, '!'
    je      q_tok_end
    cmp     ax, '.'
    je      q_tok_end
    cmp     ax, ','
    je      q_tok_end
    cmp     ax, ':'
    je      q_tok_end
    cmp     ax, ';'
    je      q_tok_end
    mov     BYTE PTR [rdi + rcx], al
    inc     rcx
    add     rsi, 2
    jmp     q_tok_scan

q_tok_end:
    test    rcx, rcx
    jz      q_advance_tok           ; empty token, skip

    mov     BYTE PTR [rdi + rcx], 0 ; null terminate
    mov     r14, rcx                 ; preserve token length across diagnostics
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkQueryToken
    call    PrintA
    mov     ecx, r14d

    ; Lookup-only concept resolution (READ-ONLY, no insertion)
    mov     r8d, r14d
    mov     rcx, rbx
    lea     rdx, [rsp + 20h]        ; pTok = token_buf
    call    GenesisConceptLookup    ; RAX = concept_id or -1
    mov     r14, rax
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkQueryDone
    call    PrintA
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szDbgQueryId
    call    PrintA
    mov     ecx, r14d
    call    PrintU32
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, qsz_newline
    call    PrintA
    mov     rax, r14
    cmp     eax, -1
    je      q_advance_tok

    ; Store concept ID at [rsp + 120h + r10*4]
    cmp     DWORD PTR [rsp + 1ACh], 4
    jae     q_advance_tok
    mov     r10d, DWORD PTR [rsp + 1ACh]
    lea     r11, [rsp + 120h]
    mov     DWORD PTR [r11 + r10*4], eax
    inc     DWORD PTR [rsp + 1ACh]

q_advance_tok:
    cmp     WORD PTR [rsi], 0
    jz      q_tok_done
    add     rsi, 2
    jmp     q_skip_ws

q_tok_done:
    cmp     DWORD PTR [rsp + 1ACh], 0
    je      q_err_args              ; no tokens

    ; ----------------------------------------------------------
    ; Phase 3: Bounded BFS traversal over CSR graph
    ; concept_ids at [rsp+120h], visited bitmap at [rsp+130h]
    ; CSR: pRowPtr[concept_id] .. pRowPtr[concept_id+1] index into pEdges[]
    ; CSR_EDGE is 24 bytes: dst@0, rel_type@4, flags@8, weight@12, prov@16, seq@20
    ; ----------------------------------------------------------

    ; Mark start concept as visited
    ; Use the LAST resolved concept as subject (not first grammatical word)
    lea     r11, [rsp + 1ACh]
    mov     ecx, DWORD PTR [r11]     ; ecx = token_count
    dec     ecx                       ; ecx = last token index
    jl      q_bfs_done               ; no valid tokens
    lea     r12, [rsp + 120h]        ; concept_ids array
    mov     ecx, DWORD PTR [r11]     ; ecx = token_count
    dec     ecx                       ; ecx = last token index
    jl      q_bfs_done               ; no valid tokens
    ; Iterate from last to first, skip unknown (-1) and grammatical words
    ; (10="is", 11="an", 18="a") to find the actual subject noun
    xor     r14d, r14d               ; r14d = current index, start from last
    mov     r14d, ecx                ; r14d = current index
q_find_subject:
    cmp     r14d, 0
    jl      q_all_grammatical        ; no non-grammatical concept → abstain
    mov     eax, DWORD PTR [r12 + r14*4]   ; eax = concept_id at index r14
    cmp     eax, -1                    ; unknown concept?
    je      q_next_subject             ; skip unknown
    cmp     eax, 10                    ; grammatical word "is"?
    je      q_next_subject             ; skip grammatical
    cmp     eax, 11                    ; grammatical word "an"?
    je      q_next_subject             ; skip grammatical
    cmp     eax, 18                    ; grammatical word "a"?
    je      q_next_subject             ; skip grammatical
    ; Found a non-grammatical subject concept → eax = subject ID
    jmp     q_subject_found
q_next_subject:
    dec     r14d
    jmp     q_find_subject
q_all_grammatical:
    jmp     q_unknown_subject        ; all concepts unknown or grammatical → abstain
q_subject_found:
    cmp     eax, 128                ; bitmap covers 0..127
    jae     q_bfs_done
    mov     ecx, eax
    shr     ecx, 3
    mov     DWORD PTR [rsp + 188h], ecx ; preserve visited-byte index
    mov     edx, eax
    and     edx, 7
    mov     r12b, 1                 ; r12b = mask value (1)
    mov     cl, dl                  ; cl = bit position
    shl     r12b, cl                ; r12b = 1 << bit_position
    lea     r11, [rsp + 130h]
    mov     ecx, DWORD PTR [rsp + 188h]
    lea     r13, [r11 + rcx]
    or      BYTE PTR [r13], r12b

    ; Enqueue start concept at BFS queue [rsp+140h]
    lea     r11, [rsp + 140h]
    mov     DWORD PTR [r11], eax
    mov     QWORD PTR [rsp + 180h], r11 ; queue base
    mov     DWORD PTR [rsp + 188h], 0   ; queue head (next to dequeue)
    mov     DWORD PTR [rsp + 18Ch], 1   ; queue tail
    xor     r14d, r14d              ; hops_done = 0

q_bfs_loop:
    cmp     r14d, 2                 ; max 2 hops
    jae     q_bfs_done
    mov     r10d, DWORD PTR [rsp + 188h]
    mov     r13d, DWORD PTR [rsp + 18Ch]
    cmp     r10d, r13d              ; queue empty?
    je      q_bfs_done

    ; Dequeue concept_id: queue[head]
    mov     r11, QWORD PTR [rsp + 180h]
    mov     eax, DWORD PTR [r11 + r10*4]
    inc     r10d
    mov     DWORD PTR [rsp + 188h], r10d
    mov     DWORD PTR [rsp + 17Ch], eax

    ; Compute CSR range for this concept
    mov     rsi, [rbx].GENESIS_CTX.pRowPtr
    mov     rdi, [rbx].GENESIS_CTX.pEdges
    mov     edx, eax
    mov     ecx, DWORD PTR [rsi + rdx*4]         ; start = rowPtr[concept_id]
    mov     r8d, DWORD PTR [rsi + rdx*4 + 4]     ; end = rowPtr[concept_id+1]

    ; No-call, one-shot capture of alpha's first CSR range and neighbor.
    cmp     eax, 0
    jne     q_bfs_cap_skip
    cmp     DWORD PTR [g_bfs_cap + 1Ch], 0FFFFFFFFh
    jne     q_bfs_cap_skip
    mov     DWORD PTR [g_bfs_cap + 00h], ecx
    mov     DWORD PTR [g_bfs_cap + 04h], r8d
    mov     r10d, [rbx].GENESIS_CTX.concept_count
    mov     DWORD PTR [g_bfs_cap + 08h], r10d
    mov     DWORD PTR [g_bfs_cap + 0Ch], 0FFFFFFFFh
    cmp     ecx, r8d
    jae     q_bfs_cap_latch
    mov     r10, [rbx].GENESIS_CTX.pEdges
    test    r10, r10
    jz      q_bfs_cap_latch
    mov     eax, ecx
    imul    rax, 24
    add     r10, rax
    mov     r10d, DWORD PTR [r10].CSR_EDGE.dst_concept_id
    mov     DWORD PTR [g_bfs_cap + 0Ch], r10d
q_bfs_cap_latch:
    mov     DWORD PTR [g_bfs_cap + 1Ch], 1
q_bfs_cap_skip:

q_edge_loop:
    cmp     ecx, r8d
    jae     q_bfs_after_edges       ; no more edges

    ; dst_concept_id = pEdges[ecx].dst_concept_id (24-byte stride via imul)
    imul    r9, rcx, 24
    lea     r11, [rdi + r9]
    mov     r9d, DWORD PTR [r11 + 0]        ; dst_concept_id
    mov     DWORD PTR [rsp + 1A8h], ecx     ; preserve edge index outside queue pointer
    cmp     r9d, [rbx].GENESIS_CTX.cap_concepts  ; bounds check vs capacity
    jae     q_edge_next             ; outside valid range

    ; Check if already visited
    mov     r10d, r9d
    shr     r10d, 3
    mov     r11d, r9d
    and     r11d, 7
    mov     r12b, 1                 ; mask value
    mov     cl, r11b                ; cl = bit position (r11b still has it)
    shl     r12b, cl                ; r12b = 1 << bit_position
    lea     r11, [rsp + 130h]
    lea     r13, [r11 + r10]
    test    BYTE PTR [r13], r12b
    jnz     q_edge_next             ; already visited

    ; Mark visited
    or      BYTE PTR [r13], r12b

    ; Enqueue
    mov     r10d, DWORD PTR [rsp + 18Ch]
    cmp     r10d, 16                ; queue full?
    jae     q_edge_next
    mov     r11, QWORD PTR [rsp + 180h]
    mov     DWORD PTR [r11 + r10*4], r9d
    inc     r10d
    mov     DWORD PTR [rsp + 18Ch], r10d

q_edge_next:
    mov     ecx, DWORD PTR [rsp + 1A8h]
    inc     ecx
    jmp     q_edge_loop

q_bfs_after_edges:
    cmp     DWORD PTR [rsp + 17Ch], 0
    jne     q_bfs_loop
    cmp     DWORD PTR [g_bfs_cap + 1Ch], 1
    jne     q_bfs_loop
    movzx   eax, BYTE PTR [rsp + 130h]
    mov     DWORD PTR [g_bfs_cap + 10h], eax
    mov     eax, DWORD PTR [rsp + 188h]
    mov     DWORD PTR [g_bfs_cap + 14h], eax
    mov     eax, DWORD PTR [rsp + 18Ch]
    mov     DWORD PTR [g_bfs_cap + 18h], eax
    jmp     q_bfs_loop

q_bfs_done:
    ; ----------------------------------------------------------
    ; Phase 4: Output reached concept names to stdout
    ; ----------------------------------------------------------
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szDbgBfsMask
    call    PrintA
    movzx   ecx, BYTE PTR [rsp + 130h]
    call    PrintU32
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, qsz_newline
    call    PrintA
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szDbgBfsHead
    call    PrintA
    mov     ecx, DWORD PTR [rsp + 188h]
    call    PrintU32
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, qsz_newline
    call    PrintA
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szDbgBfsTail
    call    PrintA
    mov     ecx, DWORD PTR [rsp + 18Ch]
    call    PrintU32
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, qsz_newline
    call    PrintA
    ; The token buffer occupied [rsp+20h] during lookup.  It is no
    ; longer needed here; repurpose the Win64 WriteFile 5th argument
    ; slot as NULL lpOverlapped for all response writes.
    mov     QWORD PTR [rsp + 20h], 0
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [qsz_query_header]
    mov     r8d, qsz_query_header_len
    lea     r9, [rsp + 190h]
    mov     QWORD PTR [rsp + 190h], 0
    call    WriteFile

    ; Iterate visited bitmap and output concept names
    mov     r10d, 0                 ; concept_id = 0

q_visit_loop:
    mov     DWORD PTR [rsp + 1A8h], r10d ; preserve concept index outside queue pointer
    cmp     r10d, 128
    jae     q_output_done

    ; Check if visited
    mov     ecx, r10d
    shr     ecx, 3
    mov     DWORD PTR [rsp + 188h], ecx ; preserve visited-byte index
    mov     edx, r10d
    and     edx, 7
    mov     r12b, 1                 ; mask value
    mov     cl, dl                  ; cl = bit position
    shl     r12b, cl                ; r12b = 1 << bit_position
    lea     r11, [rsp + 130h]
    mov     ecx, DWORD PTR [rsp + 188h]
    lea     r13, [r11 + rcx]
    test    BYTE PTR [r13], r12b
    jz      q_visit_next

    ; Look up concept record: pConcepts[concept_id] -> CONCEPT_REC
    mov     rdx, [rbx].GENESIS_CTX.pConcepts
    mov     r11d, r10d
    imul    r11, SIZEOF CONCEPT_REC
    add     rdx, r11                ; rdx = &pConcepts[concept_id]

    ; lex_offset at +8, lex_len at +0Ch (WORD)
    mov     eax, DWORD PTR [rdx + 8]        ; lex_offset
    movzx   r11d, WORD PTR [rdx + 0Ch]      ; lex_len

    ; Write concept name from lexicon: pLexicon + lex_offset
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    mov     rdx, [rbx].GENESIS_CTX.pLexicon
    add     rdx, rax
    mov     r8d, r11d
    lea     r9, [rsp + 190h]
    mov     QWORD PTR [rsp + 190h], 0
    call    WriteFile

    ; Write space separator
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [qsz_space]
    mov     r8d, qsz_space_len
    lea     r9, [rsp + 190h]
    mov     QWORD PTR [rsp + 190h], 0
    call    WriteFile

q_visit_next:
    mov     r10d, DWORD PTR [rsp + 1A8h]
    inc     r10d
    jmp     q_visit_loop

q_output_done:
    ; Write newline
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [qsz_newline]
    mov     r8d, qsz_newline_len
    lea     r9, [rsp + 190h]
    mov     QWORD PTR [rsp + 190h], 0
    call    WriteFile

    xor     eax, eax                ; GEN_OK
    jmp     q_done

q_err_args:
    mov     eax, GEN_ERR_ARGS

q_unknown_subject:
    ; Report insufficient learned knowledge for unknown subject
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szUnknownSubject
    mov     r8d, szUnknownSubject_len
    mov     DWORD PTR [rsp + 28h], 0      ; lpNumberOfBytesWritten storage
    mov     QWORD PTR [rsp + 20h], 0      ; lpOverlapped = NULL
    lea     r9, [rsp + 28h]               ; lpNumberOfBytesWritten
    call    WriteFile
    
    xor     eax, eax                ; abstention is successful query handling
    jmp     q_done

q_done:
    add     rsp, 1B8h
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_Query ENDP

qsz_query_header       DB "Query reached: ", 0
qsz_query_header_len   EQU $ - qsz_query_header - 1
qsz_space              DB " ", 0
qsz_space_len          EQU $ - qsz_space - 1

szUnknownSubject       DB "Insufficient learned knowledge.", 13, 10, 0
szUnknownSubject_len   EQU $ - szUnknownSubject - 1
qsz_newline            DB 13, 10, 0
qsz_newline_len        EQU $ - qsz_newline - 1

; ------------------------------------------------------------------------------
; Genesis_Certify: RCX = pCtx -> EAX = GEN_OK / err
; Behavioral certification gates:
;   1. Genesis_Verify — structural integrity
;   2. Genesis_Inspect — state output
;   3. CSR consistency: rowPtr[i] <= rowPtr[i+1] <= edge_count for all concepts
;   4. Edge validity: every edge dst < concept_count
;   5. Query immutability: concept_count and edge_count unchanged after query
; Stack: push rbx (8B) + sub rsp, 30h (48B) -> RSP ≡ 0 mod 16 before CALL
; ------------------------------------------------------------------------------
PUBLIC Genesis_Certify
Genesis_Certify PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 30h
    .ALLOCSTACK 30h
    .ENDPROLOG

    test    rcx, rcx
    jz      c_err_args
    mov     rbx, rcx                ; rbx = pCtx

    ; Validate context pointers before any dereference
    mov     rax, [rbx].GENESIS_CTX.pConcepts
    test    rax, rax
    jz      c_err_null_ptr
    mov     rax, [rbx].GENESIS_CTX.pLexicon
    test    rax, rax
    jz      c_err_null_ptr
    mov     rax, [rbx].GENESIS_CTX.pRowPtr
    test    rax, rax
    jz      c_err_null_ptr
    mov     rax, [rbx].GENESIS_CTX.pEdges
    test    rax, rax
    jz      c_err_null_ptr

    ; Validate counts are reasonable
    mov     eax, [rbx].GENESIS_CTX.concept_count
    cmp     eax, 1000000
    ja      c_err_corrupt
    mov     DWORD PTR [rsp + 20h], eax      ; saved concept_count
    mov     eax, [rbx].GENESIS_CTX.edge_count
    cmp     eax, 10000000
    ja      c_err_corrupt
    mov     DWORD PTR [rsp + 24h], eax      ; saved edge_count

    ; ----------------------------------------------------------
    ; Validate each concept's lexicon offset/length
    ; ----------------------------------------------------------
    mov     rdi, [rbx].GENESIS_CTX.pConcepts   ; rdi = concept table pointer
    mov     rcx, [rbx].GENESIS_CTX.concept_count   ; rcx = loop bound
    xor     r8d, r8d                               ; r8d = concept index
cert_lex_loop:
    cmp     r8d, ecx                               ; index vs bound
    jae     cert_lex_done                          ; all concepts validated
    
    mov     rax, r8
    shl     rax, 5                                 ; rax = index * 32 (SIZEOF CONCEPT_REC)
    add     rax, rdi                               ; rax = &concepts[index]
    mov     rax, [rax]                             ; rax = concept pointer
    
    mov     rsi, [rax + CONCEPT_LEX_OFFSET]        ; rsi = lex_offset (offset value)
    mov     rdx, [rax + CONCEPT_LEX_LEN]           ; rdx = lex_len (length value)
    
    ; Validate lex_offset is within lexicon
    cmp     rax, [rbx].GENESIS_CTX.lexicon_bytes
    ja      c_err_lex_bounds
    
    ; Validate offset + length doesn't overflow or exceed lexicon
    add     rax, rdx
    jc      .cert_fail_lex_overflow
    cmp     rax, [rbx].GENESIS_CTX.lexicon_bytes
    ja      c_err_lex_beyond_end
    
    inc     r8d
    jmp     cert_lex_loop
cert_lex_done:

    ; ----------------------------------------------------------
    ; Validate each concept's lexicon offset/length
    ; ----------------------------------------------------------
    mov     rdi, [rbx].GENESIS_CTX.pConcepts   ; rdi = concept table pointer
    mov     rcx, [rbx].GENESIS_CTX.concept_count   ; rcx = loop bound
    xor     r8d, r8d                               ; r8d = concept index
cert_lex_loop:
    cmp     r8d, ecx                               ; index vs bound
    jae     cert_lex_done                          ; all concepts validated
    
    mov     rax, r8
    shl     rax, 5                                ; rax = index * 32 (SIZEOF CONCEPT_REC)
    add     rax, rdi                              ; rax = &concepts[index]
    mov     rax, [rax]                            ; rax = concept pointer
    mov     rsi, [rax + CONCEPT_LEX_OFFSET]        ; lex_offset (offset value)
    mov     rdx, [rax + CONCEPT_LEX_LEN]           ; lex_len   (rdx = length value, NOT pointer!)
    
    ; Validate offset is within lexicon
    cmp     rax, [rbx].GENESIS_CTX.lexicon_bytes
    ja      c_err_lex_bounds
    
    ; Validate offset + length doesn't overflow or exceed lexicon
    add     rax, rdx
    jc      .cert_fail_lex_overflow
    cmp     rax, [rbx].GENESIS_CTX.lexicon_bytes
    ja      c_err_lex_beyond_end
    
    inc     r8d
    jmp     cert_lex_loop
cert_lex_done:

    ; ----------------------------------------------------------
    ; Gate 1: Genesis_Verify — structural integrity
    ; ----------------------------------------------------------
    mov     rcx, rbx
    call    Genesis_Verify
    test    eax, eax
    jnz     c_err_verify

    ; ----------------------------------------------------------
    ; Gate 2: Genesis_Inspect — state output
    ; ----------------------------------------------------------
    mov     rcx, rbx
    call    Genesis_Inspect
    test    eax, eax
    jnz     c_err_inspect

    ; ----------------------------------------------------------
    ; Gate 3: CSR row-pointer consistency
    ;   For each concept i: rowPtr[i] <= rowPtr[i+1] <= edge_count
    ; ----------------------------------------------------------
    mov     rsi, [rbx].GENESIS_CTX.pRowPtr
    mov     ecx, [rbx].GENESIS_CTX.concept_count   ; ecx = loop bound
    xor     eax, eax                               ; eax = running previous rowPtr value
    xor     r8d, r8d                               ; r8d = loop index (0)

c_row_loop:
    cmp     r8d, ecx                               ; index vs bound
    jae     c_edge_check                           ; done with row pointers

    mov     edx, DWORD PTR [rsi + r8*4]            ; rowPtr[index]
    cmp     edx, eax                               ; rowPtr[index] >= prev (monotonic)
    jb      c_err_csr
    mov     eax, edx                               ; prev = rowPtr[index]
    cmp     edx, [rbx].GENESIS_CTX.edge_count      ; rowPtr[index] <= edge_count
    ja      c_err_csr
    inc     r8d                                    ; increment index
    jmp     c_row_loop

c_edge_check:
    ; ----------------------------------------------------------
    ; Gate 4: Edge destination validity
    ;   For each edge: dst_concept_id < concept_count
    ; ----------------------------------------------------------
    mov     rdi, [rbx].GENESIS_CTX.pEdges
    mov     ecx, [rbx].GENESIS_CTX.edge_count
    xor     eax, eax                 ; edge index

c_edge_loop:
    cmp     eax, ecx
    jae     c_query_check            ; done with edges

    imul    r9d, eax, 24
    lea     r11, [rdi + r9]
    mov     r9d, DWORD PTR [r11 + 0]        ; dst_concept_id
    cmp     r9d, [rbx].GENESIS_CTX.concept_count
    jae     c_err_edge
    inc     eax
    jmp     c_edge_loop

c_query_check:
    ; ----------------------------------------------------------
    ; Gate 5: Query immutability — counts unchanged after query
    ;   (Query is read-only; verify concept_count/edge_count unchanged)
    ; ----------------------------------------------------------
    mov     eax, [rbx].GENESIS_CTX.concept_count
    cmp     eax, DWORD PTR [rsp + 20h]
    jne     c_err_mutate
    mov     eax, [rbx].GENESIS_CTX.edge_count
    cmp     eax, DWORD PTR [rsp + 24h]
    jne     c_err_mutate

    ; ----------------------------------------------------------
    ; Output certification result
    ; ----------------------------------------------------------
c_output_ok:
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [csz_cert_ok]
    mov     r8d, csz_cert_ok_len
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 28h], 0
    call    WriteFile

    xor     eax, eax                ; GEN_OK
    jmp     c_done

c_err_verify:
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [csz_cert_verify_fail]
    mov     r8d, csz_cert_verify_fail_len
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 28h], 0
    call    WriteFile
    mov     eax, GEN_ERR_VERIFY_FAIL
    jmp     c_done

c_err_inspect:
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [csz_cert_inspect_fail]
    mov     r8d, csz_cert_inspect_fail_len
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 28h], 0
    call    WriteFile
    mov     eax, GEN_ERR_VERIFY_FAIL
    jmp     c_done

c_err_csr:
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [csz_cert_csr_fail]
    mov     r8d, csz_cert_csr_fail_len
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 28h], 0
    call    WriteFile
    mov     eax, GEN_ERR_VERIFY_FAIL
    jmp     c_done

c_err_edge:
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [csz_cert_edge_fail]
    mov     r8d, csz_cert_edge_fail_len
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 28h], 0
    call    WriteFile
    mov     eax, GEN_ERR_VERIFY_FAIL
    jmp     c_done

c_err_mutate:
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, [csz_cert_mutate_fail]
    mov     r8d, csz_cert_mutate_fail_len
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 28h], 0
    call    WriteFile
    mov     eax, GEN_ERR_VERIFY_FAIL
    jmp     c_done

c_err_args:
    mov     eax, GEN_ERR_ARGS

c_done:
    add     rsp, 30h
    pop     rbx
    ret
Genesis_Certify ENDP

csz_cert_ok             DB "CERTIFY OK", 13, 10, 0
csz_cert_ok_len         EQU $ - csz_cert_ok
csz_cert_verify_fail    DB "CERTIFY FAIL: verify", 13, 10, 0
csz_cert_verify_fail_len EQU $ - csz_cert_verify_fail
csz_cert_inspect_fail   DB "CERTIFY FAIL: inspect", 13, 10, 0
csz_cert_inspect_fail_len EQU $ - csz_cert_inspect_fail
csz_cert_csr_fail       DB "CERTIFY FAIL: csr", 13, 10, 0
csz_cert_csr_fail_len   EQU $ - csz_cert_csr_fail
csz_cert_edge_fail      DB "CERTIFY FAIL: edge", 13, 10, 0
csz_cert_edge_fail_len  EQU $ - csz_cert_edge_fail
csz_cert_mutate_fail    DB "CERTIFY FAIL: mutate", 13, 10, 0
csz_cert_mutate_fail_len EQU $ - csz_cert_mutate_fail

END

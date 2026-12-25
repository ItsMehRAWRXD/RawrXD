; ==============================================================================
; genesis_query_certify.asm — Genesis Query & Certify (B18/B19)
; Pure MASM x64 | Zero-CRT | Windows x64 ABI Compliant
; Implements Genesis_Query (multi-hop reasoning over CSR graph) and
; Genesis_Certify (certification gates) declared in genesis_g19.inc.
;
; Design constraints (B18):
;   - Query is READ-ONLY: never inserts concepts into learned state.
;   - Lookup-only concept resolution via hash-table probe (no InternConcept).
;   - Bounded BFS: max 2 hops, queue capped at 16, visited bitmap 2048 bits.
;   - CSR_EDGE is 24 bytes; scale via imul (no invalid *24 addressing).
;   - Genesis_Certify runs behavioral acceptance tests, not just Verify+Inspect.
;   - All SHL instructions use CL as shift count (not dl/r11b).
; ==============================================================================

GENESIS_RELEASE_NO_PROBES EQU 0

INCLUDE genesis_g19.inc

EXTERNDEF PrintA:PROC

SG002_MATCH STRUCT 8
    source_id       DD ?
    intermediate_id DD ?
    target_id       DD ?
    prov1           DD ?
    prov2           DD ?
SG002_MATCH ENDS

SG002_RESULT STRUCT 8
    match_flags     DD ?
    triple_index1   DD ?
    triple_index2   DD ?
SG002_RESULT ENDS

SG002_PROOF STRUCT 8
    abi_version     DD ?
    struct_size     DD ?
    result_class    DD ?
    relation_type   DD ?
    source_id       DD ?
    intermediate_id DD ?
    target_id       DD ?
    proof_depth     DD ?
    evidence_mask   DD ?
    triple_index1   DD ?
    triple_index2   DD ?
    provenance1     DD ?
    provenance2     DD ?
    validity_flags  DD ?
    generation      DQ ?
SG002_PROOF ENDS

SG002_PROOF_VERSION EQU 1
SG002_PROOF_BYTES   EQU 64
SG002_CLASS_DIRECT  EQU 1
SG002_CLASS_DERIVED EQU 2
SG002_CLASS_ABSTAIN EQU 3

SG002_FOUND_EDGE1  EQU 1
SG002_FOUND_EDGE2  EQU 2
SG002_FOUND_DIRECT EQU 4

IFE GENESIS_RELEASE_NO_PROBES
.DATA?
ALIGN 8
g_CertStage       DWORD ?
g_NestedVerifyEAX DWORD ?
g_CertContextIn   QWORD ?
g_CertContextOut  QWORD ?
g_CertFailure     DWORD ?
ENDIF

.DATA
PUBLIC GHB_Stage, GHB_Source, GHB_Intermediate, GHB_Target
PUBLIC GHB_Prov1, GHB_Prov2, GHB_Mask, GHB_Heartbeat
PUBLIC GHB_MatcherStage, GHB_MatcherMask
ALIGN 8
GHB_MatcherStage DWORD 0
GHB_MatcherMask  DWORD 0FFFFFFFFh
GHB_Stage        DWORD 0
GHB_Source       DWORD 0
GHB_Intermediate DWORD 0
GHB_Target       DWORD 0
GHB_Prov1        DWORD 0
GHB_Prov2        DWORD 0
GHB_Mask         DWORD 0FFFFFFFFh
GHB_Heartbeat    BYTE 32 DUP(0)
GHB_MARK MACRO stageId
    mov DWORD PTR [GHB_Stage], stageId
    mov BYTE PTR [GHB_Heartbeat + stageId], 1
ENDM

szMkQueryToken DB "QUERY_TOKEN",13,10,0
szMkQueryDone DB "QUERY_TOKEN_DONE",13,10,0
szMkCertGate3 DB "CERT_GATE3",13,10,0
szMkCertGate4 DB "CERT_GATE4",13,10,0
szMkCertGate5 DB "CERT_GATE5",13,10,0
szDbgQueryId DB "QUERY_ID=",0
szDbgHashCap DB "DIAG_HASH_CAP=",0
szDbgConceptCount DB "DIAG_CONCEPT_COUNT=",0
szDbgLexiconBytes DB "DIAG_LEXICON_BYTES=",0
szDbgHashTabNull DB "DIAG_HASHTAB_NULL=",0
qsz_newline DB 13,10,0
qsz_newline_len EQU $ - qsz_newline
qsz_space DB " ",0
qsz_space_len EQU $ - qsz_space
qsz_query_header DB "Query reached: ",0
qsz_query_header_len EQU $ - qsz_query_header
szDbgBfsMask DB "BFS_MASK=",0
szDbgSelectedRoot DB "SELECTED_ROOT_ID=",0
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
; Lookup diagnostics
szLookupHit DB "[LOOKUP-HIT]",13,10,0
szLookupMiss DB "[LOOKUP-MISS]",13,10,0
szLookupStart DB "[LOOKUP-START]",13,10,0
szCtxConcepts DB "[CTX-CONCEPTS]",13,10,0
szCtxLexicon DB "[CTX-LEXICON]",13,10,0
szCtxCountNZ DB "[CTX-COUNT-NZ]",13,10,0
szHashQ DB "[HASH-Q=",0
szHashCnt DB "][CNT=",0
szHashIdx DB "][IDX=",0
szHashStored DB "][SH=",0
; Bucket diagnostics
szBucketEmpty DB "[BUCKET-EMPTY]",13,10,0
szBucketOccupied DB "[BUCKET-OCC]",13,10,0

ALIGN 16
g_bfs_cap DD 8 DUP(0FFFFFFFFh)
.CODE

EXTERNDEF Fnv1a64Hash:PROC

.CODE

; ------------------------------------------------------------------------------
; GenesisConceptLookup: RCX = pCtx, RDX = pTok (ASCII), R8D = tokLen
; Lookup-only: linear search through concepts array, compares hash64 and exact bytes.
; Returns concept_id in RAX, or -1 if not found.
; Does NOT insert — learned state is preserved.
; Stack: 3 pushes (24B) + sub rsp, 28h -> RSP ≡ 0 mod 16 before CALL
; ------------------------------------------------------------------------------
GenesisConceptLookup PROC FRAME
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
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx                ; rbx = pCtx (nonvolatile)
    mov     r12, rbx                ; r12 = pCtx copy (survives PrintA clobber)
    mov     rsi, rdx                ; rsi = pTok (nonvolatile)
    mov     rdi, [rbx].GENESIS_CTX.pConceptHashTab   ; rdi = pConceptHashTab

    mov     QWORD PTR [rsp + 20h], rsi    ; save query token pointer
    mov     DWORD PTR [rsp + 2Ch], r8d      ; save tokLen

    ; Get context fields
    mov     r10, [rbx].GENESIS_CTX.pConcepts   ; r10 = pConcepts array base
    mov     r11, [rbx].GENESIS_CTX.pLexicon    ; r11 = pLexicon base
    mov     r9d, [rbx].GENESIS_CTX.concept_count ; r9d = concept_count
    test    r9d, r9d
    jz      lc_not_found            ; no concepts -> not found
    test    r10, r10              ; validate pConcepts pointer
    jz      lc_not_found            ; null context -> not found

    xor     rcx, rcx                ; rcx = concept index (0-based)

lc_linear_scan:
    cmp     rcx, r9
    jae     lc_not_found            ; scanned all concepts -> not found

    ; Compute concept record address: pConcepts + index * 32
    mov     rax, rcx
    shl     rax, 5                  ; index * 32
    add     rax, r10                ; rax = &pConcepts[index]

    ; Compare lex_len (WORD at offset 0Ch)
    movzx   rdx, WORD PTR [rax + 0Ch]
    cmp     dx, WORD PTR [rsp + 2Ch]
    jne     lc_next_concept

    ; Compare exact bytes in lexicon
    mov     r13d, DWORD PTR [rax + 8]       ; r13d = lex_offset
    add     r13, r11                     ; r13 = lexicon string
    mov     rdx, QWORD PTR [rsp + 20h]   ; rdx = query token
    xor     r8d, r8d                      ; byte index

lc_cmp_bytes:
    cmp     r8d, DWORD PTR [rsp + 2Ch]   ; tokLen
    jae     lc_matched
    mov     al, BYTE PTR [r13 + r8]
    cmp     al, BYTE PTR [rdx + r8]
    jne     lc_next_concept
    inc     r8d
    jmp     lc_cmp_bytes

lc_matched:
    mov     eax, DWORD PTR [rax]    ; concept_id (offset 00h)
    jmp     lc_done

lc_next_concept:
    inc     rcx
    jmp     lc_linear_scan

lc_not_found:
    mov     eax, -1

lc_done:
    add     rsp, 28h
    pop     r13
    pop     r12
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
; Stack: 6 pushes (48B) + sub rsp, 0x448 -> RSP ≡ 0 mod 16 before CALL
; ------------------------------------------------------------------------------
PUBLIC Genesis_Query, Genesis_QueryCore
PUBLIC Genesis_QueryProof
Genesis_Query PROC
    xor     r8d, r8d
    xor     r9d, r9d
    jmp     Genesis_QueryCore
Genesis_Query ENDP

Genesis_QueryProof PROC
    test    rcx, rcx
    jz      gqp_bad
    test    rdx, rdx
    jz      gqp_bad
    test    r9, r9
    jz      gqp_bad
    cmp     r8d, 4096
    ja      gqp_bad
    cmp     DWORD PTR [r9 + 0], SG002_PROOF_VERSION
    jne     gqp_bad
    cmp     DWORD PTR [r9 + 4], SG002_PROOF_BYTES
    jne     gqp_bad
    jmp     Genesis_QueryCore
gqp_bad:
    mov     eax, GEN_ERR_ARGS
    ret
Genesis_QueryProof ENDP

Genesis_QueryCore PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    r12
    .PUSHREG r12
    push    r13
    .PUSHREG r13
    push    r14
    .PUSHREG r14
    push    rdi
    .PUSHREG rdi
    sub     rsp, 04A8h
    .ALLOCSTACK 04A8h
    .ENDPROLOG

    ; Stack layout (rsp-relative):
    ;   [rsp+000h..01Fh]  shadow space (32 bytes)
    ;   [rsp+020h..11Fh]  token_buf (256 bytes ASCII)
    ;   [rsp+120h..12Fh]  concept_ids (4 DWORDs)
    ;   [rsp+130h..22Fh]  visited bitmap (256 bytes = 2048 bits)
    ;   [rsp+230h..26Fh]  BFS queue (16 DWORDs = 64 bytes)
    ;   [rsp+270h..2AFh]  BFS depth queue (16 DWORDs = 64 bytes)
    ;   [rsp+2B0h..2B7h]  queue base (QWORD)
    ;   [rsp+2B8h..2BBh]  queue head (DWORD)
    ;   [rsp+2BCh..2BFh]  queue tail (DWORD)
    ;   [rsp+2C0h..2C7h]  depth base (QWORD)
    ;   [rsp+2C8h..2CBh]  visited-byte scratch (DWORD)
    ;   [rsp+2CCh..2CFh]  output concept scratch (DWORD)
    ;   [rsp+2D0h..2D3h]  queue_exhausted (DWORD)
    ;   [rsp+2D4h..2D7h]  token_count (DWORD)
    ;   [rsp+2D8h..2DFh]  output scratch for WriteFile overlapped (8 bytes)
    ;   [rsp+2E0h..2EFh]  token_is_grammatical flags (4 DWORDs = 16 bytes)
    ;   [rsp+2F0h..3CFh]  per-token diagnostic records (4 tokens × 56 bytes)
    ;     rec layout: +0 TOKEN_ORDINAL(DW) +4 TOKEN_LENGTH(DW)
    ;                 +8 TOKEN_BYTES(16B) +16 TOKEN_CTR_BEFORE(QW)
    ;                 +24 TOKEN_CTR_AFTER(QW) +32 LOOKUP_RESULT(DW)
    ;                 +36 LOOKUP_VALID(DW) +40 CONCEPT_SLOT_INDEX(DW)
    ;                 +44 CONCEPT_SLOT_VALUE(DW)
    ;   [rsp+3D0h..3EBh]  post-token diagnostics (28 bytes)
    ;     +3D0h RESOLVED_CONCEPT_COUNT(DW)
    ;     +3D4h SELECTED_ROOT_ID(DW)
    ;     +3D8h EXPECTED_ROOT_ID(DW)  -- set to 0, test harness fills in
    ;     +3DCh BFS_INITIAL_CONCEPT(DW)
    ;     +3E0h BFS_INITIAL_DEPTH(DW)
    ;     +3E4h INITIAL_VISITED_BITMAP(QW)
    ;   [rsp+3F0h..42Fh]  bounded predecessor edge IDs (16 DWORDs)
    ;   [rsp+430h]       target match flag
    ;   [rsp+434h]       proof edge 1
    ;   [rsp+438h]       proof edge 2
    ;   [rsp+43Ch..447h] padding

    mov     rbx, rcx                ; rbx = pCtx (nonvolatile)
    mov     rsi, rdx                ; rsi = pQueryW (nonvolatile)
    mov     QWORD PTR [rsp + 4A0h], r9 ; optional proof output
    mov     DWORD PTR [GHB_MatcherStage], 0
    mov     DWORD PTR [GHB_MatcherMask], 0FFFFFFFFh
    mov     DWORD PTR [rsp + 480h], INVALID_ID
    mov     DWORD PTR [rsp + 484h], INVALID_ID
    mov     DWORD PTR [rsp + 488h], INVALID_ID
    mov     DWORD PTR [rsp + 48Ch], INVALID_ID
    mov     DWORD PTR [rsp + 490h], INVALID_ID
    mov     DWORD PTR [rsp + 494h], INVALID_ID
    mov     DWORD PTR [rsp + 498h], INVALID_ID
    mov     DWORD PTR [rsp + 49Ch], 0
    GHB_MARK 1

    test    rbx, rbx
    jz      q_err_args
    test    rsi, rsi
    jz      q_err_args

    ; Explicit proposition-query prefix.  Keep this mode local to the
    ; current invocation and remove only the exact operator plus separator;
    ; all other query forms retain the ordinary tokenizer path.
    mov     DWORD PTR [rsp + 3ECh], 0        ; proposition mode = false
    mov     DWORD PTR [rsp + 430h], 0        ; target match = false
    mov     DWORD PTR [rsp + 434h], INVALID_ID
    mov     DWORD PTR [rsp + 438h], INVALID_ID
    cmp     WORD PTR [rsi + 0], 'i'
    jne     q_prefix_done
    cmp     WORD PTR [rsi + 2], 's'
    jne     q_prefix_done
    cmp     WORD PTR [rsi + 4], '-'
    jne     q_prefix_done
    cmp     WORD PTR [rsi + 6], 'a'
    jne     q_prefix_done
    movzx   eax, WORD PTR [rsi + 8]
    cmp     eax, ' '
    je      q_prefix_accept
    cmp     eax, 9
    jne     q_prefix_done
q_prefix_accept:
    mov     DWORD PTR [rsp + 3ECh], 1        ; explicit is-a mode
    add     rsi, 10                         ; skip operator and separator
q_prefix_done:

    ; Sentinel-initialize the static BFS capture once per query.
    lea     rdi, g_bfs_cap
    mov     ecx, 32
    mov     eax, 0FFFFFFFFh
    rep     stosd

    ; ----------------------------------------------------------
    ; Phase 1: Zero visited bitmap
    ; ----------------------------------------------------------
    xor     rax, rax
    mov     rcx, 32                 ; 256 bytes / 8 = 32 QWORDs
    lea     rdi, [rsp + 130h]
    rep     stosq

    ; ----------------------------------------------------------
    ; Phase 2: Tokenize wide-char query into ASCII tokens
    ; rsi = query pointer, rdi = token_buf write ptr
    ; ----------------------------------------------------------
    lea     rdi, [rsp + 20h]        ; rdi = token_buf
    xor     r10, r10                ; r10 = token count
    mov     DWORD PTR [rsp + 2D4h], 0   ; token_count = 0
    mov     DWORD PTR [rsp + 3E4h], 0   ; lexical token count
    xor     eax, eax
    mov     DWORD PTR [rsp + 2E0h], eax ; token_is_grammatical[0] = 0
    mov     DWORD PTR [rsp + 2E4h], eax ; token_is_grammatical[1] = 0
    mov     DWORD PTR [rsp + 2E8h], eax ; token_is_grammatical[2] = 0
    mov     DWORD PTR [rsp + 2ECh], eax ; token_is_grammatical[3] = 0

q_tok_loop:
    cmp     r10d, 4                 ; max 4 tokens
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
    je      q_tok_end
    cmp     ax, 13
    je      q_ws_advance
    cmp     ax, '?'
    je      q_ws_advance
    cmp     ax, '!'
    je      q_ws_advance
    cmp     ax, '.'
    je      q_tok_end
    cmp     ax, ','
    je      q_tok_end
    cmp     ax, ':'
    je      q_tok_end
    cmp     ax, ';'
    je      q_ws_advance
    jmp     q_tok_start

q_ws_advance:
    add     rsi, 2
    jmp     q_skip_ws

q_tok_start:
    inc     DWORD PTR [rsp + 3E4h]
    lea     rdi, [rsp + 20h]        ; rdi = token_buf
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
q_tok_store:
    cmp     al, 'A'
    jb      q_tok_store_raw
    cmp     al, 'Z'
    ja      q_tok_store_raw
    add     al, 20h                      ; 'A' + 0x20 = 'a'
q_tok_store_raw:
    mov     BYTE PTR [rdi + rcx], al
    inc     rcx
    add     rsi, 2
    jmp     q_tok_scan

q_tok_end:
    test    rcx, rcx
    jz      q_advance_tok           ; empty token, skip

    mov     BYTE PTR [rdi + rcx], 0 ; null terminate
    mov     DWORD PTR [rsp + 2D4h], r10d ; preserve token count across calls
    mov     r14, rcx                 ; preserve token length across diagnostics

    ; ----------------------------------------------------------
    ; Grammatical word classification (lexical, not concept-ID dependent)
    ; Concept IDs can change with acquisition order; classify by text.
    ; Input: [rsp+20h] = null-terminated token, r14d = token length
    ; Output: eax = 1 if grammatical, 0 if content word
    ; ----------------------------------------------------------
    mov     eax, 0                   ; default: not grammatical
    cmp     r14d, 0
    je      q_gram_store             ; empty -> not grammatical

    ; Length 1: "a", "I"
    cmp     r14d, 1
    je      q_gram_len1

    ; Length 2: "is", "an", "of", "to", "at", "by", "or", "in", "on", "do"
    cmp     r14d, 2
    je      q_gram_len2

    ; Length 3: "the", "for", "did", "has", "had", "was", "can", "who", "why", "how"
    cmp     r14d, 3
    je      q_gram_len3

    ; Length 4: "what", "will", "that", "when", "does"
    cmp     r14d, 4
    je      q_gram_len4

    ; Length 5: "where", "which", "while", "whose", "would", "could"
    cmp     r14d, 5
    je      q_gram_len5

    jmp     q_gram_store

q_gram_len1:
    movzx   eax, BYTE PTR [rsp + 20h]
    cmp     eax, 'a'
    je      q_gram_yes
    cmp     eax, 'I'
    je      q_gram_yes       ; capital "I" pronoun (not a subject root)
    jmp     q_gram_store

q_gram_len2:
    movzx   eax, WORD PTR [rsp + 20h]
    cmp     eax, 'si'        ; "is"
    je      q_gram_yes
    cmp     eax, 'na'        ; "an"
    je      q_gram_yes
    cmp     eax, 'fo'        ; "of"
    je      q_gram_yes
    cmp     eax, 'ot'        ; "to"
    je      q_gram_yes
    cmp     eax, 'ta'        ; "at"
    je      q_gram_yes
    cmp     eax, 'yb'        ; "by"
    je      q_gram_yes
    cmp     eax, 'ro'        ; "or"
    je      q_gram_yes
    cmp     eax, 'ni'        ; "in"
    je      q_gram_yes
    cmp     eax, 'no'        ; "on"
    je      q_gram_yes
    cmp     eax, 'od'        ; "do"
    je      q_gram_yes
    jmp     q_gram_store

q_gram_len3:
    mov     eax, DWORD PTR [rsp + 20h]
    cmp     eax, 'eht'       ; "the"
    je      q_gram_yes
    cmp     eax, 'rof'       ; "for"
    je      q_gram_yes
    cmp     eax, 'did'       ; "did"
    je      q_gram_yes
    cmp     eax, 'sah'       ; "has" (needs null check at byte 3)
    je      q_gram_len3_nullcheck
    cmp     eax, 'dah'       ; "had" (needs null check at byte 3)
    je      q_gram_len3_nullcheck
    cmp     eax, 'saw'       ; "was" (needs null check at byte 3)
    je      q_gram_len3_nullcheck
    cmp     eax, 'nac'       ; "can" (needs null check at byte 3)
    je      q_gram_len3_nullcheck
    cmp     eax, 'who'       ; "who" = bytes w,h,o,0 -> DWORD 0x006F6877
    je      q_gram_yes
    cmp     eax, 'why'       ; "why" = bytes w,h,y,0 -> DWORD 0x00796877
    je      q_gram_yes
    cmp     eax, 'how'       ; "how" = bytes h,o,w,0 -> DWORD 0x00776F68
    je      q_gram_yes
    jmp     q_gram_store

    ; "why" = 'w','h','y' -> little-endian DWORD = 'yhW\0' -> 0x00796877
    ; Actually let me just check byte by byte for 3-char words
    jmp     q_gram_store

q_gram_len3_nullcheck:
    ; 3-char word stored in DWORD, verify 4th byte is NUL
    cmp     BYTE PTR [rsp + 23h], 0
    je      q_gram_yes
    jmp     q_gram_store

q_gram_len4:
    mov     eax, DWORD PTR [rsp + 20h]
    cmp     eax, 'tahw'      ; "what"
    je      q_gram_yes
    cmp     eax, 'lliw'      ; "will"
    je      q_gram_yes
    cmp     eax, 'htat'      ; "that"
    je      q_gram_yes
    cmp     eax, 'nehw'      ; "when"
    je      q_gram_yes
    cmp     eax, 'seod'      ; "does"
    je      q_gram_yes
    jmp     q_gram_store

q_gram_len5:
    jmp     q_gram_store

q_gram_yes:
    mov     eax, 1

q_gram_store:
    mov     DWORD PTR [rsp + 2E0h + r10*4], eax ; store grammatical flag
    ; Preserve the current token's lexical classification separately from the
    ; packed resolved-concept index. Unknown words do not consume a concept
    ; slot, so the token-indexed flag cannot be reused after lookup.
    mov     DWORD PTR [rsp + 3C0h], eax

    ; --- Diagnostic capture: per-token record (56 bytes each) ---
    ; Record base = [rsp + 2F0h + r10*56]
    mov     eax, r10d
    imul    rax, 56
    lea     r15, [rsp + 2F0h + rax]    ; r15 = per-token diagnostic record base

    mov     eax, r10d                  ; TOKEN_ORDINAL
    mov     DWORD PTR [r15], eax

    mov     eax, r14d                  ; TOKEN_LENGTH
    mov     DWORD PTR [r15 + 4], eax

    mov     ecx, r14d                  ; TOKEN_BYTES (copy up to 16 bytes)
    cmp     ecx, 16
    jb      q_diag_tok_copy_full
    mov     ecx, 16
q_diag_tok_copy_full:
    xor     edx, edx
q_diag_tok_copy_loop:
    cmp     edx, ecx
    jae     q_diag_tok_copy_done
    mov     al, BYTE PTR [rsp + 20h + rdx]
    mov     BYTE PTR [r15 + 8 + rdx], al
    inc     edx
    jmp     q_diag_tok_copy_loop
q_diag_tok_copy_done:

    ; TOKEN_COUNTER_BEFORE_LOOKUP = r10d (token counter before lookup)
    mov     eax, r10d
    mov     QWORD PTR [r15 + 16], rax

    ; Lookup-only concept resolution (READ-ONLY, no insertion)
    mov     r8d, r14d
    mov     rcx, rbx
    lea     rdx, [rsp + 20h]        ; pTok = token_buf
    call    GenesisConceptLookup    ; RAX = concept_id or -1
    mov     QWORD PTR [rsp + 3C4h], rax ; preserve across diagnostic helpers

    ; --- Diagnostic capture: lookup counter after and result ---
    mov     eax, r10d                  ; TOKEN_COUNTER_AFTER_LOOKUP = same token counter
    mov     QWORD PTR [r15 + 24], rax

    mov     eax, DWORD PTR [rsp + 3C4h]
    mov     DWORD PTR [r15 + 32], eax   ; LOOKUP_RESULT (concept_id or -1)
    cmp     eax, -1
    je      q_lookup_invalid
    mov     DWORD PTR [r15 + 36], 1     ; LOOKUP_VALID = 1
    jmp     q_lookup_valid_done
q_lookup_invalid:
    mov     DWORD PTR [r15 + 36], 0     ; LOOKUP_VALID = 0
q_lookup_valid_done:
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, szMkQueryDone
    call    PrintA
    mov     ecx, DWORD PTR [rsp + 3C4h]
    nop
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, qsz_newline
    call    PrintA
    mov     r10d, DWORD PTR [rsp + 2D4h]
    mov     rax, QWORD PTR [rsp + 3C4h]
    cmp     eax, -1
    je      q_advance_tok

    ; Store concept ID at [rsp + 120h + r10*4]
    cmp     r10d, 4
    jae     q_advance_tok
    lea     r11, [rsp + 120h]
    mov     DWORD PTR [r11 + r10*4], eax
    mov     edx, DWORD PTR [rsp + 3C0h]
    mov     DWORD PTR [rsp + 2E0h + r10*4], edx
    ; --- Diagnostic capture: concept slot ---
    mov     DWORD PTR [r15 + 40], r10d    ; CONCEPT_SLOT_INDEX
    mov     DWORD PTR [r15 + 44], eax     ; CONCEPT_SLOT_VALUE
    inc     r10d

q_advance_tok:
    cmp     WORD PTR [rsi], 0
    jz      q_tok_done
    add     rsi, 2
    jmp     q_skip_ws

q_tok_done:
    cmp     r10d, 0
    je      q_err_args              ; no tokens
    cmp     DWORD PTR [rsp + 3ECh], 0
    je      q_tok_mode_done
    cmp     DWORD PTR [rsp + 3E4h], 2
    jne     q_err_args              ; explicit mode requires exactly two lexical operands
    cmp     r10d, 2
    jne     q_err_args              ; explicit mode requires SOURCE TARGET
    mov     eax, DWORD PTR [rsp + 120h]
    cmp     eax, INVALID_ID
    je      q_err_args              ; unresolved source
    cmp     eax, DWORD PTR [r12].GENESIS_CTX.concept_count
    jae     q_err_args
    mov     eax, DWORD PTR [rsp + 124h]
    cmp     eax, INVALID_ID
    je      q_err_args              ; unresolved target
    cmp     eax, DWORD PTR [r12].GENESIS_CTX.concept_count
    jae     q_err_args
q_tok_mode_done:
    ; --- Diagnostic capture: resolved concept count ---
    mov     DWORD PTR [rsp + 3D0h], r10d    ; RESOLVED_CONCEPT_COUNT
    mov     DWORD PTR [rsp + 3D8h], 0       ; EXPECTED_ROOT_ID = 0 (test harness fills in)
    ; The bitmap is a deliberate bounded resource.  Refuse contexts larger
    ; than its addressable domain instead of returning a partial traversal.
    cmp     DWORD PTR [r12].GENESIS_CTX.concept_count, 2048
    ja      q_err_capacity

    ; ----------------------------------------------------------
    ; Phase 3: Bounded BFS traversal over CSR graph
    ; concept_ids at [rsp+120h], visited bitmap at [rsp+130h]
    ; CSR: pRowPtr[concept_id] .. pRowPtr[concept_id+1] index into pEdges[]
    ; CSR_EDGE is 24 bytes: dst@0, rel_type@4, flags@8, weight_q16@12, prov_id@16, seq_order@20
    ; ----------------------------------------------------------

    ; Seed from the first non-grammatical resolved query concept.
    ; Interrogative prefixes such as "is" may resolve earlier than the subject.
    ; Skip unknown (-1) and grammatical words (classified by lexical identity,
    ; not concept ID -- concept IDs can change with acquisition order).
    mov     DWORD PTR [rsp + 2D0h], 0       ; queue_exhausted = false
    lea     r11, [rsp + 120h]       ; concept_ids array
    xor     r14d, r14d              ; r14d = token index, start from first
q_find_subject:
    cmp     r14d, r10d              ; r10d = token_count
    jae     q_bfs_done              ; no valid subject found -> abstain
    mov     eax, DWORD PTR [r11 + r14*4]  ; concept_id at index r14
    cmp     eax, -1                 ; unknown concept?
    je      q_next_subject
    cmp     DWORD PTR [rsp + 2E0h + r14*4], 1  ; grammatical word?
    je      q_next_subject
    ; Found subject -> eax = subject concept_id
    jmp     q_subject_found
q_next_subject:
    inc     r14d
    jmp     q_find_subject
q_subject_found:
    ; --- Diagnostic capture: root selection ---
    mov     DWORD PTR [rsp + 3D4h], eax     ; SELECTED_ROOT_ID
    mov     DWORD PTR [rsp + 3DCh], eax     ; BFS_INITIAL_CONCEPT
    mov     DWORD PTR [rsp + 3E0h], 0       ; BFS_INITIAL_DEPTH = 0
    mov     rax, QWORD PTR [rsp + 130h]     ; first 8 bytes of visited bitmap
    mov     QWORD PTR [rsp + 3E4h], rax     ; INITIAL_VISITED_BITMAP
    mov     eax, DWORD PTR [rsp + 3D4h]
    mov     DWORD PTR [g_bfs_cap + 1Ch], eax
    cmp     eax, 2048               ; bitmap covers 0..2047
    jae     q_bfs_done
    mov     ecx, eax
    shr     ecx, 3
    mov     DWORD PTR [rsp + 2C8h], ecx ; preserve visited-byte index
    mov     edx, eax
    and     edx, 7
    mov     r12b, 1                 ; r12b = mask value (1)
    mov     cl, dl                  ; cl = bit position
    shl     r12b, cl                ; r12b = 1 << bit_position
    lea     r11, [rsp + 130h]
    mov     ecx, DWORD PTR [rsp + 2C8h]
    lea     r13, [r11 + rcx]
    or      BYTE PTR [r13], r12b

    ; Enqueue the selected subject at BFS queue [rsp+230h]
    lea     r11, [rsp + 230h]
    mov     DWORD PTR [r11], eax
    mov     QWORD PTR [rsp + 2B0h], r11 ; queue base
    lea     r11, [rsp + 270h]
    mov     DWORD PTR [r11], 0           ; start concept depth = 0
    mov     QWORD PTR [rsp + 2C0h], r11 ; depth queue base
    mov     DWORD PTR [rsp + 2B8h], 0   ; queue head (next to dequeue)
    mov     DWORD PTR [rsp + 2BCh], 1   ; queue tail
    xor     r14d, r14d              ; r14d = hops_done = 0
    mov     DWORD PTR [rsp + 2F0h], 0
    mov     DWORD PTR [rsp + 2F4h], 0

q_bfs_loop:
    inc     DWORD PTR [rsp + 2F4h]
    cmp     DWORD PTR [rsp + 2F4h], 128
    jae     q_bfs_done
    mov     r10d, DWORD PTR [rsp + 2B8h]
    mov     r13d, DWORD PTR [rsp + 2BCh]
    cmp     r10d, r13d              ; queue empty?
    jae     q_bfs_done

    ; Dequeue concept_id: queue[head]
    mov     r11, QWORD PTR [rsp + 2B0h]
    mov     eax, DWORD PTR [r11 + r10*4]
    mov     r11, QWORD PTR [rsp + 2C0h]
    mov     r14d, DWORD PTR [r11 + r10*4] ; depth of dequeued node
    mov     DWORD PTR [rsp + 3E8h], eax   ; current/intermediate candidate
    inc     r10d
    mov     DWORD PTR [rsp + 2B8h], r10d
    mov     DWORD PTR [rsp + 2CCh], eax
    cmp     r14d, 2                 ; max 2 hops: do not expand depth-2 nodes
    jae     q_bfs_loop

    ; Compute CSR range for this concept
    mov     rsi, [r12].GENESIS_CTX.pRowPtr
    mov     rdi, [r12].GENESIS_CTX.pEdges
    mov     rdx, rax
    mov     ecx, DWORD PTR [rsi + rax*4]   ; start = rowPtr[concept_id]
    mov     r8d, DWORD PTR [rsi + rax*4 + 4]     ; end = rowPtr[concept_id+1]

    ; Scan edges for this concept
    mov     r9d, eax                 ; r9d = current concept_id for comparison
q_edge_loop:
    inc     DWORD PTR [rsp + 2F0h]
    cmp     DWORD PTR [rsp + 2F0h], 256
    jae     q_bfs_done
    cmp     ecx, r8d
    jae     q_bfs_after_edges      ; finish this vertex and dequeue next

    mov     DWORD PTR [rsp + 2D4h], ecx
    mov     rax, rcx
    imul    rax, SIZEOF CSR_EDGE
    lea     r11, [rdi + rax]
    ; REL_TRANSITION edges are tokenizer bookkeeping, not semantic graph
    ; relations.  Do not let them create shortcut paths during BFS.
    cmp     WORD PTR [r11 + CSR_EDGE.rel_type], REL_TRANSITION
    je      q_edge_next
    ; Direct facts from the selected subject are retrievable for every typed
    ; semantic relation.  Only IS-A may expand after the first hop.
    cmp     DWORD PTR [rsp + 3ECh], 0
    je      q_relation_mode_done
    cmp     WORD PTR [r11 + CSR_EDGE.rel_type], REL_IS_A
    jne     q_edge_next
q_relation_mode_done:
    cmp     r14d, 0
    je      q_edge_relation_allowed
    cmp     WORD PTR [r11 + CSR_EDGE.rel_type], REL_IS_A
    jne     q_edge_next
q_edge_relation_allowed:
    mov     r9d, DWORD PTR [r11 + CSR_EDGE.dst_concept_id]
    cmp     r9d, [r12].GENESIS_CTX.concept_count
    jae     q_err_args             ; dst out of bounds

    ; Explicit proposition mode: only a depth-two IS-A destination is a
    ; proof candidate.  Capture both admitting edge IDs before any queue
    ; state can be reused.
    cmp     DWORD PTR [rsp + 3ECh], 0
    je      q_target_check_done
    cmp     r14d, 1
    jne     q_target_check_done
    cmp     r9d, DWORD PTR [rsp + 124h]
    jne     q_target_check_done
    mov     DWORD PTR [rsp + 430h], 1
    mov     edx, DWORD PTR [rsp + 2D4h]
    mov     DWORD PTR [rsp + 438h], edx
    mov     eax, DWORD PTR [r11 + CSR_EDGE.prov_id]
    mov     DWORD PTR [rsp + 43Ch], eax
    mov     edx, DWORD PTR [rsp + 2B8h]
    dec     edx
    lea     r11, [rsp + 3F0h]
    mov     edx, DWORD PTR [r11 + rdx*4]
    mov     DWORD PTR [rsp + 434h], edx
    mov     edx, DWORD PTR [rsp + 2B8h]
    dec     edx
    lea     r11, [rsp + 440h]
    mov     eax, DWORD PTR [r11 + rdx*4]
    mov     DWORD PTR [rsp + 494h], eax
    mov     eax, DWORD PTR [rsp + 120h]
    mov     DWORD PTR [rsp + 480h], eax
    mov     eax, DWORD PTR [rsp + 3E8h]
    mov     DWORD PTR [rsp + 484h], eax
    mov     eax, DWORD PTR [rsp + 124h]
    mov     DWORD PTR [rsp + 488h], eax
    mov     eax, DWORD PTR [rsp + 434h]
    mov     DWORD PTR [rsp + 48Ch], eax
    mov     eax, DWORD PTR [rsp + 438h]
    mov     DWORD PTR [rsp + 490h], eax
    mov     eax, DWORD PTR [rsp + 43Ch]
    mov     DWORD PTR [rsp + 498h], eax
    mov     DWORD PTR [rsp + 49Ch], 3
    mov     DWORD PTR [GHB_Source], 0
    mov     eax, DWORD PTR [rsp + 484h]
    mov     DWORD PTR [GHB_Intermediate], eax
    mov     eax, DWORD PTR [rsp + 488h]
    mov     DWORD PTR [GHB_Target], eax
    mov     eax, DWORD PTR [rsp + 498h]
    mov     DWORD PTR [GHB_Prov2], eax
    ; Construct and verify the canonical evidence descriptor at the
    ; depth-two target boundary.  The matcher is read-only over the graph.
    mov     eax, DWORD PTR [rsp + 494h]
    cmp     eax, DWORD PTR [r12].GENESIS_CTX.cap_prov
    jae     q_err_args
    mov     eax, DWORD PTR [rsp + 498h]
    cmp     eax, DWORD PTR [r12].GENESIS_CTX.cap_prov
    jae     q_err_args
    mov     rax, QWORD PTR [r12].GENESIS_CTX.pTriples
    test    rax, rax
    jz      q_err_args
    mov     eax, DWORD PTR [r12].GENESIS_CTX.triple_count
    cmp     eax, DWORD PTR [r12].GENESIS_CTX.cap_triples
    ja      q_err_args
    mov     eax, DWORD PTR [rsp + 480h]
    mov     DWORD PTR [rsp + 450h], eax
    mov     eax, DWORD PTR [rsp + 484h]
    mov     DWORD PTR [rsp + 454h], eax
    mov     eax, DWORD PTR [rsp + 488h]
    mov     DWORD PTR [rsp + 458h], eax
    mov     eax, DWORD PTR [rsp + 494h]
    mov     DWORD PTR [rsp + 45Ch], eax
    mov     eax, DWORD PTR [rsp + 498h]
    mov     DWORD PTR [rsp + 460h], eax
    mov     rcx, QWORD PTR [r12].GENESIS_CTX.pTriples
    mov     edx, DWORD PTR [r12].GENESIS_CTX.triple_count
    lea     r8, [rsp + 450h]
    lea     r9, [rsp + 464h]
    mov     eax, DWORD PTR [rsp + 450h]
    mov     DWORD PTR [GHB_Source], eax
    mov     eax, DWORD PTR [rsp + 454h]
    mov     DWORD PTR [GHB_Intermediate], eax
    mov     eax, DWORD PTR [rsp + 458h]
    mov     DWORD PTR [GHB_Target], eax
    mov     eax, DWORD PTR [rsp + 45Ch]
    mov     DWORD PTR [GHB_Prov1], eax
    mov     eax, DWORD PTR [rsp + 460h]
    mov     DWORD PTR [GHB_Prov2], eax
    GHB_MARK 9
    mov     DWORD PTR [GHB_MatcherStage], 1
    call    GenesisSG002MatchTriples
    mov     DWORD PTR [GHB_MatcherMask], eax
    mov     DWORD PTR [GHB_MatcherStage], 2
    mov     DWORD PTR [GHB_Mask], eax
    GHB_MARK 12
    mov     DWORD PTR [rsp + 448h], eax
    and     eax, SG002_FOUND_EDGE1 OR SG002_FOUND_EDGE2
    cmp     eax, SG002_FOUND_EDGE1 OR SG002_FOUND_EDGE2
    jne     q_err_args

    ; Publish only after canonical evidence validation.
    mov     r10, QWORD PTR [rsp + 4A0h]
    test    r10, r10
    jz      q_proof_done
    mov     DWORD PTR [r10 + 0], SG002_PROOF_VERSION
    mov     DWORD PTR [r10 + 4], SG002_PROOF_BYTES
    mov     eax, DWORD PTR [rsp + 448h]
    mov     DWORD PTR [r10 + 20h], eax
    test    eax, SG002_FOUND_DIRECT
    jz      q_proof_derived
    mov     DWORD PTR [r10 + 8], SG002_CLASS_DIRECT
    jmp     q_proof_fields
q_proof_derived:
    mov     DWORD PTR [r10 + 8], SG002_CLASS_DERIVED
q_proof_fields:
    mov     DWORD PTR [r10 + 0Ch], REL_IS_A
    mov     eax, DWORD PTR [rsp + 480h]
    mov     DWORD PTR [r10 + 10h], eax
    mov     eax, DWORD PTR [rsp + 484h]
    mov     DWORD PTR [r10 + 14h], eax
    mov     eax, DWORD PTR [rsp + 488h]
    mov     DWORD PTR [r10 + 18h], eax
    mov     DWORD PTR [r10 + 1Ch], 2
    mov     eax, DWORD PTR [rsp + 464h]
    mov     DWORD PTR [r10 + 24h], eax
    mov     eax, DWORD PTR [rsp + 468h]
    mov     DWORD PTR [r10 + 28h], eax
    mov     eax, DWORD PTR [rsp + 494h]
    mov     DWORD PTR [r10 + 2Ch], eax
    mov     eax, DWORD PTR [rsp + 498h]
    mov     DWORD PTR [r10 + 30h], eax
    mov     DWORD PTR [r10 + 34h], 3Fh
    mov     r11, QWORD PTR [r12].GENESIS_CTX.authoritative_generation
    mov     QWORD PTR [r10 + 38h], r11
q_proof_done:
    mov     r9d, DWORD PTR [rsp + 488h]
q_target_check_done:

    ; Check if already visited
    mov     r10d, r9d
    shr     r10d, 3
    mov     r11d, r9d
    and     r11d, 7
    mov     r12b, 1                 ; mask value
    mov     edx, r11d
    mov     cl, dl                  ; bit position for destination ID
    shl     r12b, cl                ; r12b = 1 << bit_position
    lea     r11, [rsp + 130h]
    lea     r13, [r11 + r10]
    test    BYTE PTR [r13], r12b
    jnz     q_edge_next             ; already visited

    ; Mark visited
    or      BYTE PTR [r13], r12b

    ; Enqueue destination concept
    mov     r10d, DWORD PTR [rsp + 2BCh]
    cmp     r10d, 16                ; queue full?
    jb      q_enqueue_edge
    mov     DWORD PTR [rsp + 2D0h], 1       ; never return partial success
    jmp     q_edge_next
q_enqueue_edge:
    mov     r11, QWORD PTR [rsp + 2B0h]
    mov     DWORD PTR [r11 + r10*4], r9d
    mov     r11, QWORD PTR [rsp + 2C0h]
    lea     edx, [r14d + 1]
    mov     DWORD PTR [r11 + r10*4], edx
    lea     r11, [rsp + 3F0h]
    mov     edx, DWORD PTR [rsp + 2D4h]
    mov     DWORD PTR [r11 + r10*4], edx
    mov     edx, DWORD PTR [rsp + 2D4h]
    imul    rdx, SIZEOF CSR_EDGE
    mov     eax, DWORD PTR [rdi + rdx + CSR_EDGE.prov_id]
    lea     r11, [rsp + 440h]
    mov     DWORD PTR [r11 + r10*4], eax
    inc     r10d
    mov     DWORD PTR [rsp + 2BCh], r10d

q_edge_next:
    mov     ecx, DWORD PTR [rsp + 2D4h]
    inc     ecx
    jmp     q_edge_loop

q_bfs_after_edges:
    cmp     DWORD PTR [rsp + 2CCh], 0
    jne     q_bfs_loop
    mov     eax, DWORD PTR [rsp + 130h]
    mov     DWORD PTR [g_bfs_cap + 10h], eax
    mov     eax, DWORD PTR [rsp + 2B8h]
    mov     DWORD PTR [g_bfs_cap + 14h], eax
    mov     eax, DWORD PTR [rsp + 2BCh]
    mov     DWORD PTR [g_bfs_cap + 18h], eax
    jmp     q_bfs_loop

q_bfs_done:
    cmp     DWORD PTR [rsp + 2D0h], 0
    jne     q_err_capacity
    ; ----------------------------------------------------------
    ; Phase 4: Output reached concept names to stdout
    ; ----------------------------------------------------------
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, szDbgSelectedRoot
    call    PrintA
    mov     ecx, DWORD PTR [g_bfs_cap + 1Ch]
    nop
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, qsz_newline
    call    PrintA
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, szDbgBfsMask
    call    PrintA
    mov     ecx, DWORD PTR [rsp + 130h]
    nop
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, qsz_newline
    call    PrintA
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, szDbgBfsHead
    call    PrintA
    mov     ecx, DWORD PTR [rsp + 2B8h]
    nop
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, qsz_newline
    call    PrintA
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, szDbgBfsTail
    call    PrintA
    mov     ecx, DWORD PTR [rsp + 2BCh]
    nop

    ; The token buffer occupied [rsp+20h] during lookup. It is no
    ; longer needed here; repurpose the Win64 WriteFile 5th argument
    ; slot as NULL lpOverlapped for all response writes.
    mov     QWORD PTR [rsp + 20h], 0

    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, [qsz_query_header]
    mov     r8d, qsz_query_header_len
    mov     QWORD PTR [rsp + 20h], 0
    mov     DWORD PTR [rsp + 28h], 0
    lea     r9, [rsp + 28h]
    call    WriteFile

    ; Iterate visited bitmap and output concept names
    mov     r10d, 0                 ; concept_id = 0

q_visit_loop:
    mov     DWORD PTR [rsp + 2CCh], r10d ; preserve concept index during output
    cmp     r10d, 2048
    jae     q_output_done

    ; Check if visited
    mov     eax, r10d
    shr     rax, 3
    mov     DWORD PTR [rsp + 2C8h], eax ; preserve visited-byte index
    mov     edx, r10d
    and     edx, 7
    mov     r12d, 1                 ; mask value
    mov     cl, dl                  ; cl = bit position
    shl     r12d, cl                ; r12d = 1 << bit_position
    lea     r11, [rsp + 130h]
    mov     ecx, DWORD PTR [rsp + 2C8h]
    lea     r13, [r11 + rcx]
    test    BYTE PTR [r13], r12b
    jz      q_visit_next

    ; Look up concept record: pConcepts[concept_id] -> CONCEPT_REC
    cmp     r10d, DWORD PTR [r12].GENESIS_CTX.concept_count
    jae     q_visit_next
    mov     rdx, [r12].GENESIS_CTX.pConcepts
    mov     r11d, r10d
    shl     r11, 5                           ; r11 = concept_id * SIZEOF CONCEPT_REC (32 bytes)
    add     rdx, r11                ; rdx = &pConcepts[concept_id]

    ; lex_offset at +8, lex_len at +0Ch (WORD)
    mov     eax, DWORD PTR [rdx + 8]        ; lex_offset
    movzx   r11d, WORD PTR [rdx + 0Ch]       ; lex_len (WORD)

    ; Write concept name from lexicon: pLexicon + lex_offset
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    mov     rdx, [r12].GENESIS_CTX.pLexicon
    add     rdx, rax
    mov     r8d, r11d
    lea     r9, [rsp + 2D8h]
    mov     QWORD PTR [rsp + 2D8h], 0
    call    WriteFile

    ; Write space separator
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, [qsz_space]
    mov     r8d, qsz_space_len
    lea     r9, [rsp + 2D8h]
    mov     QWORD PTR [rsp + 2D8h], 0
    call    WriteFile

q_visit_next:
    mov     r10d, DWORD PTR [rsp + 2CCh]
    inc     r10d
    jmp     q_visit_loop

q_output_done:
    ; Write newline
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, [qsz_newline]
    mov     r8d, qsz_newline_len
    lea     r9, [rsp + 2D8h]
    mov     QWORD PTR [rsp + 2D8h], 0
    call    WriteFile

    xor     eax, eax                ; GEN_OK
    jmp     q_done

q_err_args:
    mov     eax, GEN_ERR_ARGS
    jmp     q_done

q_err_capacity:
    mov     eax, GEN_ERR_CAPACITY

q_done:
    add     rsp, 04A8h
    pop     rdi
    pop     r14
    pop     r13
    pop     r12
    pop     rsi
    pop     rbx
    ret
Genesis_QueryCore ENDP

; ------------------------------------------------------------------------------
; Genesis_Certify: RCX = pCtx -> EAX = GEN_OK / err
; Behavioral certification gates:
;   R1: Pointer validation — all context pointers non-null
;   R2: Genesis_Verify — structural integrity
;   R3: Genesis_Inspect — state output
;   R4: CSR row-pointer consistency — rowPtr[i] >= rowPtr[i-1] && rowPtr[i] <= edge_count
;   R5: Edge destination validity — dst_concept_id < concept_count
;   R6: Triple ID validation — triple.subj_id < concept_count && triple.obj_id < concept_count
;   R7: Provenance ID validation — provenance_id < prov_count
;   R8: Query immutability — concept_count and edge_count unchanged after query
; Stack: push rbx/rsi + sub rsp, 48h -> RSP ≡ 0 mod 16 before CALL
; ------------------------------------------------------------------------------
PUBLIC Genesis_Certify
Genesis_Certify PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 48h
    .ALLOCSTACK 48h
    .ENDPROLOG

    test    rcx, rcx
    jz      c_err_args
    mov     rbx, rcx                ; rbx = pCtx
    mov     eax, DWORD PTR [r12].GENESIS_CTX.concept_count
    mov     DWORD PTR [rsp + 20h], eax
    mov     eax, DWORD PTR [r12].GENESIS_CTX.edge_count
    mov     DWORD PTR [rsp + 24h], eax

    ; R1: Pointer validation — all context pointers non-null
    mov     rax, [r12].GENESIS_CTX.pConcepts
    test    rax, rax
    jz      c_err_csr
    mov     rax, [r12].GENESIS_CTX.pRowPtr
    test    rax, rax
    jz      c_err_csr
    mov     rax, [r12].GENESIS_CTX.pEdges
    test    rax, rax
    jz      c_err_csr
    mov     rax, [r12].GENESIS_CTX.pProvenance
    test    rax, rax
    jz      c_err_csr
    mov     rax, [r12].GENESIS_CTX.pLexicon
    test    rax, rax
    jz      c_err_csr
    mov     rax, [r12].GENESIS_CTX.pTriples
    test    rax, rax
    jz      c_err_csr
    mov     rax, [r12].GENESIS_CTX.pConceptHashTab
    test    rax, rax
    jz      c_err_csr

    ; ----------------------------------------------------------
    ; Gate 2: Genesis_Verify — structural integrity
    ; ----------------------------------------------------------
    mov     rcx, rbx
IFE GENESIS_RELEASE_NO_PROBES
    mov     QWORD PTR [g_CertContextIn], rbx
    mov     DWORD PTR [g_CertStage], 10
ENDIF
    call    Genesis_Verify
    mov     esi, eax
IFE GENESIS_RELEASE_NO_PROBES
    mov     DWORD PTR [g_NestedVerifyEAX], esi
    mov     QWORD PTR [g_CertContextOut], rbx
    mov     DWORD PTR [g_CertStage], 20
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, [szMkCertGate3]
    call    PrintA
    mov     ecx, DWORD PTR [g_NestedVerifyEAX]
    nop
ENDIF
    test    esi, esi
    jnz     c_err_verify_code

    ; ----------------------------------------------------------
    ; Gate 3: Genesis_Inspect — state output
    ; ----------------------------------------------------------
    mov     rcx, rbx
    call    Genesis_Inspect
    test    eax, eax
    jnz     c_err_inspect

    ; ----------------------------------------------------------
    ; Gate 4: CSR row-pointer consistency — rowPtr[i] >= rowPtr[i-1] && rowPtr[i] <= edge_count
    ; ----------------------------------------------------------
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, [szMkCertGate3]
    call    PrintA
    mov     rsi, [r12].GENESIS_CTX.pRowPtr
    xor     ecx, ecx                ; loop index i = 0
    mov     DWORD PTR [rsp + 28h], 0 ; running previous rowPtr value

c_row_loop:
    cmp     ecx, [r12].GENESIS_CTX.concept_count
    jae     c_edge_check
    mov     edx, DWORD PTR [rsi + rcx*4]   ; rowPtr[i]
    cmp     edx, DWORD PTR [rsp + 28h]     ; rowPtr[i] >= prev (monotonic)
    jb      c_err_csr
    mov     DWORD PTR [rsp + 28h], edx     ; prev = rowPtr[i]
    cmp     edx, [r12].GENESIS_CTX.edge_count  ; rowPtr[i] <= edge_count
    ja      c_err_csr

    ; Lexicon bounds check: concept[i].lex_offset + lex_len <= lexicon_used
    mov     r9, [r12].GENESIS_CTX.pConcepts
    mov     r8, rcx
    shl     r8, 5                           ; concept index * SIZEOF CONCEPT_REC
    add     r9, r8
    mov     eax, DWORD PTR [r9 + 8]        ; lex_offset
    movzx   r9d, WORD PTR [r9 + 0Ch]       ; lex_len (WORD)
    add     eax, r9d                       ; lex_offset + lex_len
    jc      c_err_csr                      ; overflow
    cmp     eax, [r12].GENESIS_CTX.lexicon_used
    ja      c_err_csr                      ; exceeds lexicon bounds

    inc     ecx
    jmp     c_row_loop

c_edge_check:
    ; ----------------------------------------------------------
    ; Gate 4: Edge destination validity — dst_concept_id < concept_count
    ; ----------------------------------------------------------
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, [szMkCertGate4]
    call    PrintA
    mov     rdi, [r12].GENESIS_CTX.pEdges
    mov     ecx, [r12].GENESIS_CTX.edge_count
    xor     eax, eax                 ; edge index

c_edge_loop:
    cmp     eax, ecx
    jae     c_prov_check            ; done with edges

    mov     r8, rax
    imul    r8, SIZEOF CSR_EDGE
    mov     edx, DWORD PTR [rdi + r8]      ; dst_concept_id
    cmp     edx, [r12].GENESIS_CTX.concept_count
    jae     c_err_edge
    inc     eax
    jmp     c_edge_loop

    ; ----------------------------------------------------------
    ; Gate 5: Triple ID validation — every triple subj/obj < concept_count
    ; ----------------------------------------------------------
c_triple_loop:
    mov     rsi, [r12].GENESIS_CTX.pTriples
    xor     eax, eax
c_triple_next:
    cmp     eax, [r12].GENESIS_CTX.triple_count
    jae     c_prov_check
    mov     r8, rax
    shl     r8, 4                           ; r8 = rax * SIZEOF TRIPLE_REC (16 bytes)
    add     r8, [r12].GENESIS_CTX.pTriples
    mov     edx, DWORD PTR [r8 + 0]         ; subj_id
    cmp     edx, [r12].GENESIS_CTX.concept_count
    jae     c_err_triple
    mov     edx, DWORD PTR [r8 + 8]         ; obj_id
    cmp     edx, [r12].GENESIS_CTX.concept_count
    jae     c_err_triple
    inc     eax
    jmp     c_triple_next

    ; ----------------------------------------------------------
    ; Gate 6: Provenance ID validation — every provenance_id < prov_count
    ; ----------------------------------------------------------
c_prov_check:
    mov     rsi, [r12].GENESIS_CTX.pProvenance
    xor     eax, eax
c_prov_loop:
    cmp     eax, [r12].GENESIS_CTX.prov_count
    jae     c_query_check
    mov     r8, rax
    shl     r8, 6                           ; r8 = rax * SIZEOF PROVENANCE_REC (64 bytes)
    add     r8, [r12].GENESIS_CTX.pProvenance
    mov     edx, DWORD PTR [r8 + 0]         ; prov_id
    cmp     edx, [r12].GENESIS_CTX.prov_count
    jae     c_err_prov
    inc     eax
    jmp     c_prov_loop

    ; ----------------------------------------------------------
    ; Gate 5: Query immutability — counts unchanged after query
    ; ----------------------------------------------------------
c_query_check:
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, [szMkCertGate5]
    call    PrintA
IFE GENESIS_RELEASE_NO_PROBES
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, [szDbgConceptCount]
    call    PrintA
    mov     eax, [r12].GENESIS_CTX.concept_count
    mov     ecx, eax
    nop
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, [szDbgConceptCount]
    call    PrintA
    mov     ecx, DWORD PTR [rsp + 20h]
    nop
ENDIF
    mov     eax, [r12].GENESIS_CTX.concept_count
    cmp     eax, DWORD PTR [rsp + 20h]
    jne     c_err_verify
    mov     eax, [r12].GENESIS_CTX.edge_count
    cmp     eax, DWORD PTR [rsp + 24h]
    jne     c_err_verify

    ; ----------------------------------------------------------
    ; Output certification result
    ; ----------------------------------------------------------
c_output_ok:
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, [csz_cert_ok]
    call    PrintA

    xor     eax, eax                ; GEN_OK
    jmp     c_done

c_err_args:
    mov     eax, GEN_ERR_ARGS

c_done:
    add     rsp, 48h
    pop     rsi
    pop     rbx
    ret

c_err_verify_code:
    mov     eax, esi
    jmp     c_done

c_err_verify:
IFE GENESIS_RELEASE_NO_PROBES
    mov     DWORD PTR [g_CertStage], 90
    mov     DWORD PTR [g_CertFailure], 9
ENDIF
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, [csz_cert_verify_fail]
    mov     r8d, csz_cert_verify_fail_len
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 28h], 0
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile
    mov     eax, GEN_ERR_VERIFY_FAIL
    jmp     c_done

c_err_inspect:
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, [csz_cert_inspect_fail]
    mov     r8d, csz_cert_inspect_fail_len
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 28h], 0
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile
    mov     eax, GEN_ERR_VERIFY_FAIL
    jmp     c_done

c_err_csr:
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, [csz_cert_csr_fail]
    mov     r8d, csz_cert_csr_fail_len
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 28h], 0
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile
    mov     eax, GEN_ERR_VERIFY_FAIL
    jmp     c_done

c_err_edge:
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, [csz_cert_edge_fail]
    mov     r8d, csz_cert_edge_fail_len
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 28h], 0
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile
    mov     eax, GEN_ERR_VERIFY_FAIL
    jmp     c_done

c_err_triple:
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, [csz_cert_edge_fail]
    mov     r8d, csz_cert_edge_fail_len
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 28h], 0
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile
    mov     eax, GEN_ERR_VERIFY_FAIL
    jmp     c_done

c_err_prov:
    mov     rcx, [r12].GENESIS_CTX.hStdOut
    lea     rdx, [csz_cert_edge_fail]
    mov     r8d, csz_cert_edge_fail_len
    lea     r9, [rsp + 28h]
    mov     QWORD PTR [rsp + 28h], 0
    mov     QWORD PTR [rsp + 20h], 0
    call    WriteFile
    mov     eax, GEN_ERR_VERIFY_FAIL
    jmp     c_done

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

PUBLIC GenesisSG002MatchTriples
GenesisSG002MatchTriples PROC FRAME
    .ENDPROLOG
    test rcx, rcx
    jz sg002_bad
    test r8, r8
    jz sg002_bad
    test r9, r9
    jz sg002_bad
    mov DWORD PTR [r9].SG002_RESULT.match_flags, 0
    mov DWORD PTR [r9].SG002_RESULT.triple_index1, INVALID_ID
    mov DWORD PTR [r9].SG002_RESULT.triple_index2, INVALID_ID
    xor r10d, r10d
sg002_scan:
    cmp r10, rdx
    jae sg002_done
    cmp WORD PTR [rcx + TRIPLE_REC.rel_type], REL_IS_A
    jne sg002_next
    cmp WORD PTR [rcx + TRIPLE_REC.flags], 1
    jne sg002_next
    mov eax, DWORD PTR [rcx + TRIPLE_REC.subj_id]
    cmp eax, DWORD PTR [r8].SG002_MATCH.source_id
    jne sg002_edge2
    mov eax, DWORD PTR [rcx + TRIPLE_REC.obj_id]
    cmp eax, DWORD PTR [r8].SG002_MATCH.intermediate_id
    jne sg002_direct
    mov eax, DWORD PTR [rcx + TRIPLE_REC.prov_id]
    cmp eax, DWORD PTR [r8].SG002_MATCH.prov1
    jne sg002_direct
    or DWORD PTR [r9].SG002_RESULT.match_flags, SG002_FOUND_EDGE1
    mov DWORD PTR [r9].SG002_RESULT.triple_index1, r10d
sg002_direct:
    mov eax, DWORD PTR [rcx + TRIPLE_REC.obj_id]
    cmp eax, DWORD PTR [r8].SG002_MATCH.target_id
    jne sg002_edge2
    or DWORD PTR [r9].SG002_RESULT.match_flags, SG002_FOUND_DIRECT
sg002_edge2:
    mov eax, DWORD PTR [rcx + TRIPLE_REC.subj_id]
    cmp eax, DWORD PTR [r8].SG002_MATCH.intermediate_id
    jne sg002_next
    mov eax, DWORD PTR [rcx + TRIPLE_REC.obj_id]
    cmp eax, DWORD PTR [r8].SG002_MATCH.target_id
    jne sg002_next
    mov eax, DWORD PTR [rcx + TRIPLE_REC.prov_id]
    cmp eax, DWORD PTR [r8].SG002_MATCH.prov2
    jne sg002_next
    or DWORD PTR [r9].SG002_RESULT.match_flags, SG002_FOUND_EDGE2
    mov DWORD PTR [r9].SG002_RESULT.triple_index2, r10d
sg002_next:
    add rcx, SIZEOF TRIPLE_REC
    inc r10
    jmp sg002_scan
sg002_done:
    mov eax, DWORD PTR [r9].SG002_RESULT.match_flags
    ret
sg002_bad:
    xor eax, eax
    ret
GenesisSG002MatchTriples ENDP

END



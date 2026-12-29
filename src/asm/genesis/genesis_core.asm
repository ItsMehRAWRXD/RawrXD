; ==============================================================================
; REAP Genesis ??? Batch 01 / Unit 01: Core Targeting & Predictive Kernel
; Pure x64 MASM | Zero Deps | No CRT | 0 External Weights | Original Acquisition
;
; Architecture (caller-owned state arena, zero global mutable state):
;   - Open-addressed FNV-1a dictionary (512 slots) with exact deduplication
;   - Sparse directed edge pool (2,048 edges) for co-occurrence relationships
;   - 1-hop (+4) and 2-hop skip-gram (+2) link reinforcement
;   - ESP-style candidate scoring with goal-hash resonance boost
;   - Deterministic argmax target selection

INCLUDE genesis_g19.inc
INCLUDE genesis_creative.inc
;
; Exports:
;   GenesisSize           -> Returns exact state arena size in bytes
;   GenesisInit           -> Zero-initializes caller-owned state arena
;   GenesisDictIntern     -> Insert/lookup unique concept (deduplicated)
;   GenesisDictLookup     -> Exact O(1) hash-probe lookup
;   GenesisEdgeAdd        -> Upsert directed weighted edge
;   GenesisObserve        -> Tokenize raw text, deduplicate, link concepts
;   GenesisAcquireRawBuffer -> Alias for GenesisObserve (raw-text ingestion)
;   GenesisAim            -> Select highest-scoring outgoing target
;   GenesisStep           -> Advance predictive cursor + hit/miss telemetry
;   GenesisTraverseNeighbors -> Enumerate outgoing edges for a concept
; ==============================================================================

OPTION CASEMAP:NONE

PUBLIC GenesisSize
PUBLIC GenesisInit
PUBLIC GenesisDictLookup
PUBLIC GenesisDictIntern
PUBLIC GenesisEdgeAdd
PUBLIC GenesisEdgeAddTyped
PUBLIC GenesisObserve
PUBLIC GenesisAcquireRawBuffer
PUBLIC GenesisAim
PUBLIC GenesisStep
PUBLIC GenesisTraverseNeighbors
PUBLIC StrLenZ

.const
MAX_DICT_SLOTS          EQU 1024        ; Power-of-2 open-addressed hash table
MAX_SPARSE_EDGES        EQU 2048        ; Sparse directed relationship edges
FNV_OFFSET_BASIS        EQU 14695981039346656037
FNV_PRIME               EQU 1099511628211

; State Arena Layout (49,216 bytes total ??? cache-friendly, caller-owned)
OFF_WORD_COUNT          EQU 0           ; QWORD: unique concepts interned (0..512)
OFF_EDGE_COUNT          EQU 8           ; QWORD: active sparse edges (0..2048)
OFF_LAST_WORD           EQU 16          ; QWORD: current cursor concept ID (-1=none)
OFF_TSC_BASE            EQU 24          ; QWORD: hardware RDTSC calibration stamp
OFF_TOTAL_STEPS         EQU 32          ; QWORD: cumulative predictive ticks
OFF_PRED_HITS           EQU 40          ; QWORD: verified target hits
OFF_PRED_MISSES         EQU 48          ; QWORD: dead-end misses
OFF_MODE_FLAGS          EQU 56          ; QWORD: 0=clean, 1=raw-acquired

; Dictionary Tables:
OFF_HASH_SLOTS          EQU 64          ; 1024 * 8B = 8,192 B (0 = empty slot)
OFF_VOCAB_ENTRIES       EQU 8256        ; 1024 * 32B = 32,768 B ([len:1B][chars:31B])
OFF_EDGE_HEAD           EQU 43072       ; 1024 * 2B  = 2,048 B (-1 = no outgoing edge)

; Sparse Edge Pool (2,048 * 12B = 24,576 B):
;   [+0] dst_id    (WORD: 0..511)
;   [+2] next_edge (WORD: index of next outgoing edge from same src, -1 = end)
;   [+4] weight    (DWORD: associative co-occurrence / semantic strength)
;   [+8] rel_type  (DWORD: 0=sequential, 1=skip2, 2=axiom)
OFF_EDGE_POOL           EQU 43072
STATE_ARENA_SIZE        EQU 67648       ; Aligned multiple of 64 bytes

.code

; ============================================================================
; [Milestone 05] GenesisSize() -> RAX = 67648
; ============================================================================
GenesisSize PROC FRAME
    .endprolog
    mov     rax, STATE_ARENA_SIZE
    ret
GenesisSize ENDP

; ============================================================================
; [Milestone 06] GenesisInit(RCX = void* state_ptr) -> RAX = 1 (ok), 0 (null)
; ============================================================================
GenesisInit PROC FRAME
    push    rdi
    .pushreg rdi
    .endprolog

    test    rcx, rcx
    jz      @@init_fail

    mov     rdi, rcx
    xor     eax, eax
    mov     rcx, STATE_ARENA_SIZE / 8
    rep     stosq                   ; Zero entire arena

    sub     rdi, STATE_ARENA_SIZE   ; rdi = state base again
    mov     r8, rdi                   ; r8 = saved state base (volatile, no save needed)
    mov     QWORD PTR [rdi + OFF_LAST_WORD], -1   ; No cursor yet

    ; Initialize all edge head slots to -1 (0FFFFFFFFh)
    lea     rdi, [rdi + OFF_EDGE_HEAD]
    mov     eax, 0FFFFFFFFh
    mov     ecx, (MAX_DICT_SLOTS * 2) / 4   ; 1024 bytes / 4 = 256 dwords
    rep     stosd

    ; Anchor hardware RDTSC baseline for latency/lag compensation
    mov     rdi, r8                   ; rdi = state base (restored from saved copy)
    rdtsc
    shl     rdx, 32
    or      rax, rdx
    mov     QWORD PTR [rdi + OFF_TSC_BASE], rax

    mov     rax, 1
    pop     rdi
    ret

@@init_fail:
    xor     eax, eax
    pop     rdi
    ret
GenesisInit ENDP

; ============================================================================
; Internal: ComputeHash(RCX = const char* str, RDX = len) -> RAX = non-zero FNV-1a
; Preserves: RBX, RSI, RDI, R12-R15 (nonvolatile)
; ============================================================================
ComputeHash PROC FRAME
    push    rbx
    .pushreg rbx
    .endprolog

    mov     rax, FNV_OFFSET_BASIS
    mov     r8, FNV_PRIME
    xor     r9, r9                   ; index i = 0

@@h_l:
    cmp     r9, rdx
    jae     @@h_done
    movzx   r10d, BYTE PTR [rcx + r9]
    cmp     r10b, 'A'
    jb      @@mix
    cmp     r10b, 'Z'
    ja      @@mix
    add     r10b, 32                 ; lowercase ASCII
@@mix:
    xor     rax, r10
    imul    rax, r8
    inc     r9
    jmp     @@h_l

@@h_done:
    test    rax, rax
    jnz     @@ret_h
    mov     rax, 1                   ; Reserve 0 strictly for empty hash slot
@@ret_h:
    pop     rbx
    ret
ComputeHash ENDP

; ============================================================================
; [Milestone 11] GenesisDictLookup(RCX = state, RDX = const char* str, R8 = len)
; Exact linear-probe lookup in the 512-slot hash table.
; Returns RAX = slot_id (0..511) if present, or -1 if not found.
; ============================================================================
GenesisDictLookup PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    test    rcx, rcx
    jz      @@not_found
    test    rdx, rdx
    jz      @@not_found
    test    r8, r8
    jz      @@not_found
    cmp     r8, 31
    jbe     @@len_ok
    mov     r8, 31
@@len_ok:
    mov     rbx, rcx                 ; rbx = state base
    mov     r12, rdx                 ; r12 = input string
    mov     r13, r8                  ; r13 = input length
    mov     rcx, rdx                 ; rcx = str ptr
    mov     rdx, r8                  ; rdx = len
    call    ComputeHash              ; RAX = 64-bit hash

    mov     rsi, rax                 ; rsi = hash value
    and     esi, (MAX_DICT_SLOTS - 1) ; initial probe index
    xor     ecx, ecx                 ; probe count = 0

@@probe_loop:
    cmp     ecx, MAX_DICT_SLOTS
    jae     @@not_found
    mov     rdx, QWORD PTR [rbx + OFF_HASH_SLOTS + rsi*8]
    test    rdx, rdx
    jz      @@not_found              ; Empty slot -> definitely absent
    cmp     rdx, rax
    jne     @@lookup_next
    mov     rcx, rbx
    mov     rdx, rsi
    mov     r8, r12
    mov     r9, r13
    mov     [rsp], rax
    call    GenesisDictStringEquals
    mov     rax, [rsp]
    test    eax, eax
    jnz     @@found_slot
@@lookup_next:

    inc     esi
    and     esi, (MAX_DICT_SLOTS - 1)
    inc     ecx
    jmp     @@probe_loop

@@found_slot:
    mov     eax, esi
    add     rsp, 20h
    pop     r13
    pop     r12
    pop     rsi
    pop     rbx
    ret

@@not_found:
    mov     rax, -1
    add     rsp, 20h
    pop     r13
    pop     r12
    pop     rsi
    pop     rbx
    ret
GenesisDictLookup ENDP

; Exact string comparison for a hash candidate.
; RCX=state, RDX=slot, R8=input, R9=length; EAX=1 iff exact match.
GenesisDictStringEquals PROC FRAME
    .endprolog
    mov     r10, rdx
    shl     r10, 5
    lea     r10, [rcx + OFF_VOCAB_ENTRIES + r10]
    cmp     byte ptr [r10], r9b
    jne     @@neq
    mov     rcx, r9
    inc     r10
    mov     r11, r8
@@cmp_loop:
    test    rcx, rcx
    jz      @@eq
    mov     al, byte ptr [r11]
    cmp     al, byte ptr [r10]
    jne     @@neq
    inc     r11
    inc     r10
    dec     rcx
    jmp     @@cmp_loop
@@eq:
    mov     eax, 1
    ret
@@neq:
    xor     eax, eax
    ret
GenesisDictStringEquals ENDP

; ============================================================================
; [Milestone 10] GenesisDictIntern(RCX = state, RDX = const char* str, R8 = len)
; Inserts unique concept into open-addressed dictionary or returns existing ID.
; Returns RAX = slot_id (0..511), or -1 if table full/invalid.
; ============================================================================
GenesisDictIntern PROC FRAME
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
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    test    rcx, rcx
    jz      @@err
    test    rdx, rdx
    jz      @@err
    test    r8, r8
    jz      @@err
    cmp     r8, 31
    jbe     @@l_ok
    mov     r8, 31
@@l_ok:
    mov     rbx, rcx                 ; rbx = state base
    mov     rsi, rdx                 ; rsi = str ptr
    mov     r12, r8                  ; r12 = len
    mov     r13, r8                  ; r13 = len preserved for collision check

    mov     rcx, rsi
    mov     rdx, r12
    call    ComputeHash              ; RAX = 64-bit hash
    mov     r14, rax                 ; r14 = hash64 preserved for collision check

    mov     ecx, eax                   ; ecx = hash64 low bits
    mov     r11d, [rbx].GENESIS_CTX.hash_cap
    dec     r11d                     ; r11d = mask = hash_cap - 1
    and     ecx, r11d                ; ecx = initial bucket index
    mov     rdi, [rbx].GENESIS_CTX.pConceptHashTab   ; rdi = pConceptHashTab base

@@ins_probe:
    mov     edx, DWORD PTR [rdi + rcx*4]   ; read bucket: concept_id or 0xFFFFFFFF
    cmp     edx, 0FFFFFFFFh
    je      @@insert_new               ; Empty bucket -> insert here

    ; Collision check: compare hash64 + exact bytes via CONCEPT_REC
    mov     r8d, edx                   ; r8d = concept_id from bucket
    mov     rax, rdx                   ; rax = concept_id (upper bits zero from 32-bit load)
    imul    rax, SIZEOF CONCEPT_REC
    add     rax, [rbx].GENESIS_CTX.pConcepts
    cmp     QWORD PTR [rax + 10h], r14   ; CONCEPT_REC.hash64 at offset 10h
    jne     @@next_bucket
    movzx   edx, WORD PTR [rax + 0Ch]    ; CONCEPT_REC.lex_len at offset 0Ch
    cmp     dx, r12w
    jne     @@next_bucket

    ; Compare exact bytes in lexicon
    push    rcx
    push    r8
    mov     ecx, DWORD PTR [rax + 8]     ; ecx = lex_offset (zero-extends to rcx)
    mov     rdx, [rbx].GENESIS_CTX.pLexicon   ; rdx = pLexicon base
    add     rcx, rdx                      ; rcx = pLexicon + lex_offset
    xor     edx, edx
@@cmp_bytes:
    cmp     edx, r12d
    jae     @@matched_existing
    mov     al, BYTE PTR [rcx + rdx]
    cmp     al, BYTE PTR [rsi + rdx]
    jne     @@mismatch_bytes
    inc     edx
    jmp     @@cmp_bytes
@@matched_existing:
    pop     r8
    pop     rcx
    ; Increment saturation frequency
    movzx   eax, WORD PTR [rax + 0Eh]    ; CONCEPT_REC.freq_sat at offset 0Eh
    cmp     ax, 0FFFFh
    jae     @@ret_existing
    inc     ax
    mov     WORD PTR [rax + 0Eh], ax
@@ret_existing:
    mov     eax, r8d                     ; return concept_id
    jmp     @@done
@@mismatch_bytes:
    pop     r8
    pop     rcx
@@next_bucket:
    inc     ecx
    and     ecx, r11d                  ; wrap within mask
    jmp     @@ins_probe

@@insert_new:
    mov     edx, [rbx].GENESIS_CTX.concept_count   ; edx = concept_id = current count
    cmp     edx, [rbx].GENESIS_CTX.cap_concepts
    jae     @@cap_err

    ; Lexicon capacity check: lexicon_used + len + 1 <= cap_lexicon
    mov     eax, [rbx].GENESIS_CTX.lexicon_used
    add     eax, r12d
    add     eax, 1
    cmp     eax, [rbx].GENESIS_CTX.cap_lexicon
    ja      @@cap_err

    ; Copy token string to pLexicon[lexicon_used]
    mov     r8, [rbx].GENESIS_CTX.pLexicon
    mov     eax, [rbx].GENESIS_CTX.lexicon_used   ; eax = old lexicon_used
    add     r8, rax                                ; r8 = dest = pLexicon + lex_offset
    mov     BYTE PTR [r8], r12b                     ; length byte
    inc     r8
    push    rdi                                     ; save pConceptHashTab
    push    rcx                                     ; save bucket index
    mov     rdi, r8
    mov     rcx, r12
    rep     movsb                                   ; copy string bytes
    mov     BYTE PTR [rdi + rcx], 0                 ; NUL terminator
    pop     rcx
    pop     rdi

    mov     r9d, [rbx].GENESIS_CTX.lexicon_used     ; r9d = lex_offset
    mov     eax, [rbx].GENESIS_CTX.lexicon_used
    add     eax, r12d
    add     eax, 1
    mov     [rbx].GENESIS_CTX.lexicon_used, eax     ; update lexicon_used

    ; Bind bucket -> concept_id
    mov     DWORD PTR [rdi + rcx*4], edx            ; rdi = pConceptHashTab

    ; Fill CONCEPT_REC[concept_id]
    mov     rax, rdx                   ; rax = concept_id (upper bits zero from 32-bit load)
    imul    rax, SIZEOF CONCEPT_REC
    add     rax, [rbx].GENESIS_CTX.pConcepts
    mov     [rax].CONCEPT_REC.concept_id, edx
    mov     WORD PTR [rax + 4], r13w                ; kind
    mov     DWORD PTR [rax + 6], 0                   ; flags
    mov     DWORD PTR [rax + 8], r9d                 ; lex_offset
    mov     WORD PTR [rax + 0Ch], r12w               ; lex_len
    mov     WORD PTR [rax + 0Eh], 1                  ; freq_sat
    mov     QWORD PTR [rax + 10h], r14               ; hash64
    mov     DWORD PTR [rax + 18h], -1                ; first_prov_id
    mov     DWORD PTR [rax + 1Ch], 0                  ; reserved0

    inc     DWORD PTR [rbx + 60h]                    ; GENESIS_CTX.concept_count++ (offset 60h)
    mov     eax, edx                                 ; return concept_id
    jmp     @@done

@@cap_err:
    mov     eax, -1
@@done:
    add     rsp, 20h
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret

@@err:
    mov     rax, -1
    add     rsp, 20h
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GenesisDictIntern ENDP

; ============================================================================
; [Milestone 12] GenesisEdgeAdd
; Upserts a directed weighted relationship edge `src_id -> dst_id` in the
; sparse adjacency pool. If edge already exists, increments its weight.
; RCX = state, RDX = src_id, R8 = dst_id, R9D = weight_delta
; Returns RAX = edge_idx (0..2047), or -1 if edge pool full/invalid
; ============================================================================
GenesisEdgeAdd PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    .endprolog

    test    rcx, rcx
    jz      @@edge_err
    cmp     rdx, MAX_DICT_SLOTS
    jae     @@edge_err
    cmp     r8, MAX_DICT_SLOTS
    jae     @@edge_err

    mov     rbx, rcx                 ; rbx = state base

    ; Walk existing outgoing chain from OFF_EDGE_HEAD[src_id]
    movzx   eax, WORD PTR [rbx + OFF_EDGE_HEAD + rdx*2]
@@walk_chain:
    cmp     ax, 0FFFFh
    je      @@alloc_edge             ; -1 = end of chain

    movzx   ecx, ax                  ; ecx = edge index
    imul    rcx, 12                  ; edge_idx * 12 bytes per edge
    lea     rsi, [rbx + OFF_EDGE_POOL + rcx]
    cmp     WORD PTR [rsi + 0], r8w  ; existing dst_id?
    je      @@reinforce_edge

    movzx   eax, WORD PTR [rsi + 2]  ; next_edge index
    jmp     @@walk_chain

@@reinforce_edge:
    add     DWORD PTR [rsi + 4], r9d ; weight += weight_delta
    movzx   eax, ax
    pop     rsi
    pop     rbx
    ret

@@alloc_edge:
    mov     rax, QWORD PTR [rbx + OFF_EDGE_COUNT]
    cmp     rax, MAX_SPARSE_EDGES
    jae     @@edge_err
    mov     rcx, rax
    imul    rcx, 12                  ; edge_idx * 12
    lea     rsi, [rbx + OFF_EDGE_POOL + rcx]
    mov     WORD PTR  [rsi + 0], r8w    ; dst_id
    mov     cx, WORD PTR [rbx + OFF_EDGE_HEAD + rdx*2]
    mov     WORD PTR  [rsi + 2], cx     ; next_edge = old head
    mov     DWORD PTR [rsi + 4], r9d    ; weight = weight_delta
    mov     DWORD PTR [rsi + 8], 0      ; rel_type = 0 (sequential)
    mov     WORD PTR [rbx + OFF_EDGE_HEAD + rdx*2], ax  ; head = new edge
    inc     QWORD PTR [rbx + OFF_EDGE_COUNT]
    pop     rsi
    pop     rbx
    ret

@@edge_err:
    mov     rax, -1
    pop     rsi
    pop     rbx
    ret
GenesisEdgeAdd ENDP

; Backward-compatible typed edge insertion.
; RCX = state, RDX = source, R8 = destination,
; R9D = (relation_type << 16) | weight_delta.
; The legacy GenesisEdgeAdd ABI remains unchanged.  Relation types are
; stored in the existing 32-bit edge field; provenance remains owned by RAMF.
GenesisEdgeAddTyped PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 20h
    .allocstack 20h
    .endprolog

    mov [rsp], rcx
    mov [rsp+8], rdx
    mov [rsp+10h], r8
    mov ebx, r9d
    mov r9d, ebx
    and r9d, 0FFFFh
    call GenesisEdgeAdd
    cmp rax, -1
    je  get_done

    mov r10d, ebx
    shr r10d, 16
    mov rbx, [rsp]
    mov rdx, [rsp+8]
    mov r8, [rsp+10h]
    movzx ecx, WORD PTR [rbx + OFF_EDGE_HEAD + rdx*2]
get_find:
    cmp ecx, 0FFFFh
    je  get_done
    mov r11d, ecx
    imul r11, 12
    lea rsi, [rbx + OFF_EDGE_POOL + r11]
    cmp WORD PTR [rsi], r8w
    je  get_store
    movzx ecx, WORD PTR [rsi+2]
    jmp get_find
get_store:
    mov DWORD PTR [rsi+8], r10d
get_done:
    add rsp, 20h
    pop rsi
    pop rbx
    ret
GenesisEdgeAddTyped ENDP

; ============================================================================
; [Milestone 07 & 13] GenesisObserve / GenesisAcquireRawBuffer
; Tokenizes raw text buffer, deduplicates concepts via GenesisDictIntern,
; and builds 1-hop (+4) and 2-hop skip-gram (+2) sparse relationships.
; RCX = state, RDX = const char* text, R8 = uint64_t len
; Returns RAX = tokens ingested
; ============================================================================
GenesisObserve PROC FRAME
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
    sub     rsp, 32
    .allocstack 32
    .endprolog

    test    rcx, rcx
    jz      @@obs_fail
    test    rdx, rdx
    jz      @@obs_fail

    mov     rbx, rcx                 ; rbx = state base
    mov     rsi, rdx                 ; rsi = text ptr
    mov     r12, r8                  ; r12 = text len
    xor     r13, r13                 ; r13 = cursor = 0
    xor     r14, r14                 ; r14 = ingested_count = 0
    mov     r15, -1                  ; r15 = prev2_id = -1
    or      QWORD PTR [rbx + OFF_MODE_FLAGS], 1  ; Mark as raw-acquired

@@scan_tok:
    cmp     r13, r12
    jae     @@obs_done

    movzx   eax, BYTE PTR [rsi + r13]
    cmp     al, '0'
    jb      @@skip_ch
    cmp     al, '9'
    jbe     @@tok_begin
    cmp     al, 'A'
    jb      @@skip_ch
    cmp     al, 'Z'
    jbe     @@tok_begin
    cmp     al, '_'
    je      @@tok_begin
    cmp     al, 'a'
    jb      @@skip_ch
    cmp     al, 'z'
    jbe     @@tok_begin
@@skip_ch:
    inc     r13
    jmp     @@scan_tok

@@tok_begin:
    mov     rdi, r13                 ; rdi = token start offset
@@tok_end:
    inc     r13
    cmp     r13, r12
    jae     @@commit_tok
    movzx   eax, BYTE PTR [rsi + r13]
    cmp     al, '0'
    jb      @@commit_tok
    cmp     al, '9'
    jbe     @@tok_end
    cmp     al, 'A'
    jb      @@commit_tok
    cmp     al, 'Z'
    jbe     @@tok_end
    cmp     al, '_'
    je      @@tok_end
    cmp     al, 'a'
    jb      @@commit_tok
    cmp     al, 'z'
    jbe     @@tok_end

@@commit_tok:
    mov     rcx, rbx                                 ; state
    lea     rdx, [rsi + rdi]                         ; token ptr
    mov     r8,  r13
    sub     r8,  rdi                                 ; token len
    call    GenesisDictIntern
    cmp     rax, -1
    je      @@scan_tok                               ; Table full, skip

    mov     rdi, rax                                 ; rdi = curr_id

    ; Link prev1 -> curr (+4)
    mov     rdx, QWORD PTR [rbx + OFF_LAST_WORD]
    cmp     rdx, -1
    je      @@advance_hist
    mov     rcx, rbx
    mov     r8,  rdi
    mov     r9d, 4
    call    GenesisEdgeAdd

    ; Link prev2 -> curr (+2 skip-gram)
@@advance_hist:
    cmp     r15, -1
    je      @@skip_prev2
    mov     rcx, rbx
    mov     rdx, r15
    mov     r8,  rdi
    mov     r9d, 2
    call    GenesisEdgeAdd
@@skip_prev2:

    mov     r15, QWORD PTR [rbx + OFF_LAST_WORD]    ; prev2 = old last
    mov     QWORD PTR [rbx + OFF_LAST_WORD], rdi    ; last = curr
    inc     r14
    jmp     @@scan_tok

@@obs_done:
    mov     rax, r14
    jmp     @@exit

@@obs_fail:
    xor     eax, eax
@@exit:
    add     rsp, 32
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GenesisObserve ENDP

GenesisAcquireRawBuffer PROC FRAME
    .endprolog
    jmp     GenesisObserve
GenesisAcquireRawBuffer ENDP

; ============================================================================
; [Milestone 08] GenesisAim(RCX = state, RDX = curr_id, R8 = goal_hash)
; Traverses sparse outgoing edges of curr_id, applying a +32 resonance boost
; if a destination concept's hash matches goal_hash.
; Returns RAX = highest-scoring target concept ID, or -1 if none.
; ============================================================================
GenesisAim PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    .endprolog

    test    rcx, rcx
    jz      @@aim_err
    cmp     rdx, MAX_DICT_SLOTS
    jae     @@aim_err

    mov     rbx, rcx                 ; rbx = state base
    movzx   eax, WORD PTR [rbx + OFF_EDGE_HEAD + rdx*2]
    xor     r10d, r10d               ; best_score = 0
    mov     r11, -1                  ; best_dst_id = -1

@@aim_walk:
    cmp     ax, 0FFFFh
    je      @@aim_done               ; End of chain

    movzx   ecx, ax                  ; ecx = edge index
    imul    rcx, 12                  ; edge_idx * 12 bytes
    lea     rsi, [rbx + OFF_EDGE_POOL + rcx]
    movzx   edx, WORD PTR [rsi + 0]  ; edx = dst_id
    mov     r9d, DWORD PTR [rsi + 4] ; r9d = weight

    ; Goal-convergence resonance boost
    test    r8, r8
    jz      @@chk_score
    cmp     QWORD PTR [rbx + OFF_HASH_SLOTS + rdx*8], r8
    jne     @@chk_score
    add     r9d, 32

@@chk_score:
    cmp     r9d, r10d
    jbe     @@next_e
    mov     r10d, r9d
    mov     r11, rdx

@@next_e:
    movzx   eax, WORD PTR [rsi + 2]  ; next_edge index
    jmp     @@aim_walk

@@aim_done:
    mov     rax, r11
    pop     rsi
    pop     rbx
    ret

@@aim_err:
    mov     rax, -1
    pop     rsi
    pop     rbx
    ret
GenesisAim ENDP

; ============================================================================
; [Milestone 09] GenesisStep(RCX = state, RDX = goal_hash)
; Advances state cursor by 1 predictive step and updates hit/miss telemetry.
; Returns RAX = selected next concept ID, or -1 if dead-end.
; ============================================================================
GenesisStep PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 32
    .allocstack 32
    .endprolog

    test    rcx, rcx
    jz      @@st_err

    mov     rbx, rcx                 ; rbx = state base
    mov     r8, rdx                  ; Preserve goal_hash in R8 (nonvolatile-safe)
    mov     rdx, QWORD PTR [rbx + OFF_LAST_WORD]  ; curr_id for GenesisAim
    call    GenesisAim

    inc     QWORD PTR [rbx + OFF_TOTAL_STEPS]

    cmp     rax, -1
    je      @@st_miss
    mov     QWORD PTR [rbx + OFF_LAST_WORD], rax
    inc     QWORD PTR [rbx + OFF_PRED_HITS]
    jmp     @@st_done

@@st_miss:
    inc     QWORD PTR [rbx + OFF_PRED_MISSES]

@@st_done:
    add     rsp, 32
    pop     rbx
    ret

@@st_err:
    mov     rax, -1
    add     rsp, 32
    pop     rbx
    ret
GenesisStep ENDP

; ============================================================================
; [Milestone 14] GenesisTraverseNeighbors
; Writes outgoing (dst_id:DWORD, weight:DWORD) pairs for src_id into caller
; buffer out_pairs (8 bytes per entry: [dst_id@0][weight@4]).
; RCX = state, RDX = src_id, R8 = uint32_t* out_pairs, R9 = max_out
; Returns RAX = number of neighbors written
; ============================================================================
GenesisTraverseNeighbors PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    .endprolog

    test    rcx, rcx
    jz      @@tr_err
    test    r8, r8
    jz      @@tr_err
    cmp     rdx, MAX_DICT_SLOTS
    jae     @@tr_err

    mov     rbx, rcx                 ; rbx = state base
    movzx   eax, WORD PTR [rbx + OFF_EDGE_HEAD + rdx*2]
    xor     r10, r10                 ; r10 = count = 0

@@tr_loop:
    cmp     ax, 0FFFFh
    je      @@tr_done                ; End of chain
    cmp     r10, r9
    jae     @@tr_done                ; Output buffer full

    movzx   ecx, ax                  ; ecx = edge index
    imul    rcx, 12                  ; edge_idx * 12
    lea     rsi, [rbx + OFF_EDGE_POOL + rcx]
    movzx   edx, WORD PTR [rsi + 0]  ; dst_id
    mov     ecx, DWORD PTR [rsi + 4] ; weight

    mov     DWORD PTR [r8 + r10*8 + 0], edx   ; out_pairs[count].dst_id
    mov     DWORD PTR [r8 + r10*8 + 4], ecx   ; out_pairs[count].weight
    inc     r10

    movzx   eax, WORD PTR [rsi + 2]  ; next_edge
    jmp     @@tr_loop

@@tr_done:
    mov     rax, r10
    pop     rsi
    pop     rbx
    ret

@@tr_err:
    xor     eax, eax
    pop     rsi
    pop     rbx
    ret
GenesisTraverseNeighbors ENDP

; ----------------------------------------------------------------------------
; StrLenZ — Compute null-terminated string length
; RCX = ptr to null-terminated string
; Returns: RAX = length in bytes (excluding null terminator)
; Leaf function: no calls, preserves all non-volatile registers
; ----------------------------------------------------------------------------
StrLenZ PROC FRAME
    .endprolog
    xor     rax, rax
@@lp:
    cmp     BYTE PTR [rcx + rax], 0
    je      @@done
    inc     rax
    jmp     @@lp
@@done:
    ret
StrLenZ ENDP

END
END




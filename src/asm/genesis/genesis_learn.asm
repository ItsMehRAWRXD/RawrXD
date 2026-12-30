; ==============================================================================
; genesis_learn.asm - SHA-256 Provenance & Text/Source Digestion
; Pure MASM x64 | Zero-CRT | Windows x64 ABI Compliant
; ==============================================================================

INCLUDE genesis_g19.inc

EXTERNDEF GetFileAttributesW:PROC

TOKEN_MAX       EQU 63
TAG_STOP        EQU 0FFh
MAX_INGEST_FILE EQU 01000000h
PATH_W_MAX      EQU 260

ENTERF MACRO bytes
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
    sub     rsp, bytes
    .ALLOCSTACK bytes
    .ENDPROLOG
ENDM

LEAVEF MACRO bytes
    add     rsp, bytes
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
ENDM

KW MACRO tag, word_
    DB tag, word_, 0
ENDM

.CONST
ALIGN 4
SHA256_H0   DD 6a09e667h, 0bb67ae85h, 3c6ef372h, 0a54ff53ah
            DD 510e527fh, 9b05688ch, 1f83d9abh, 5be0cd19h

SHA256_K    DD 428a2f98h, 71374491h, 0b5c0fbcfh, 0e9b5dba5h
            DD 3956c25bh, 59f111f1h, 923f82a4h, 0ab1c5ed5h
            DD 0d807aa98h, 12835b01h, 243185beh, 550c7dc3h
            DD 72be5d74h, 80deb1feh, 9bdc06a7h, 0c19bf174h
            DD 0e49b69c1h, 0efbe4786h, 0fc19dc6h, 240ca1cch
            DD 2de92c6fh, 4a7484aah, 5cb0a9dch, 76f988dah
            DD 983e5152h, 0a831c66dh, 0b00327c8h, 0bf597fc7h
            DD 0c6e00bf3h, 0d5a79147h, 06ca6351h, 14292967h
            DD 27b70a85h, 2e1b2138h, 4d2c6dfch, 53380d13h
            DD 650a7354h, 766a0abbh, 81c2c92eh, 92722c85h
            DD 0a2bfe8a1h, 0a81a664bh, 0c24b8b70h, 0c76c51a3h
            DD 0d192e819h, 0d6990624h, 0f40e3585h, 106aa070h
            DD 19a4c116h, 1e376c08h, 2748774ch, 34b0bcb5h
            DD 391c0cb3h, 4ed8aa4ah, 5b9cca4fh, 682e6ff3h
            DD 748f82eeh, 78a5636fh, 84c87814h, 8cc70208h
            DD 90befffah, 0a4506cebh, 0bef9a3f7h, 0c67178f2h

; Keyword table: tag byte, lowercase word, NUL. Ends with a zero tag.
Keywords LABEL BYTE
    KW REL_IS_A, "is"
    KW REL_IS_A, "are"
    KW REL_IS_A, "was"
    KW REL_IS_A, "were"
    KW REL_HAS_PART, "has"
    KW REL_HAS_PART, "have"
    KW REL_HAS_PART, "contains"
    KW REL_HAS_PART, "contain"
    KW REL_CAUSES, "causes"
    KW REL_CAUSES, "cause"
    KW REL_REQUIRES, "requires"
    KW REL_REQUIRES, "require"
    KW REL_REQUIRES, "needs"
    KW REL_DEFINES, "defines"
    KW REL_DEFINES, "define"
    KW REL_CALLS, "calls"
    KW REL_CALLS, "call"
    KW REL_REFERENCES, "belongs"
    KW REL_REFERENCES, "belong"
    KW REL_REFERENCES, "references"
    KW REL_REFERENCES, "include"
    KW REL_CONTRADICTS, "not"
    KW TAG_STOP, "a"
    KW TAG_STOP, "an"
    KW TAG_STOP, "the"
    KW TAG_STOP, "of"
    KW TAG_STOP, "to"
    KW TAG_STOP, "in"
    KW TAG_STOP, "on"
    KW TAG_STOP, "and"
    KW TAG_STOP, "or"
    KW TAG_STOP, "what"
    KW TAG_STOP, "which"
    KW TAG_STOP, "who"
    KW TAG_STOP, "where"
    KW TAG_STOP, "how"
    KW TAG_STOP, "does"
    KW TAG_STOP, "do"
    KW TAG_STOP, "did"
    KW TAG_STOP, "it"
    KW TAG_STOP, "about"
    KW TAG_STOP, "tell"
    KW TAG_STOP, "me"
    KW TAG_STOP, "indirectly"
    KW TAG_STOP, "directly"
    DB 0

Extensions LABEL BYTE
    KW SRC_KIND_MASM, "asm"
    KW SRC_KIND_MASM, "inc"
    KW SRC_KIND_CPP, "c"
    KW SRC_KIND_CPP, "cc"
    KW SRC_KIND_CPP, "cpp"
    KW SRC_KIND_HEADER, "h"
    KW SRC_KIND_HEADER, "hpp"
    KW SRC_KIND_CMAKE, "cmake"
    KW SRC_KIND_TEXT, "txt"
    KW SRC_KIND_TEXT, "md"
    DB 0

.CODE

; Fnv1a64Hash: RCX = ptr, RDX = len -> RAX = 64-bit FNV-1a hash
PUBLIC Fnv1a64Hash
Fnv1a64Hash PROC
    mov     rax, 0CBF29CE484222325h
    mov     r8,  00000100000001B3h
    test    rdx, rdx
    jz      fnv_done
fnv_loop:
    movzx   r9d, BYTE PTR [rcx]
    xor     rax, r9
    imul    rax, r8
    inc     rcx
    dec     rdx
    jnz     fnv_loop
fnv_done:
    ret
Fnv1a64Hash ENDP

; TableLookup: RCX = NUL-terminated word, RDX = table -> EAX = tag or 0
TableLookup PROC
tl_entry:
    movzx   eax, BYTE PTR [rdx]
    test    eax, eax
    jz      tl_ret
    inc     rdx
    xor     r8d, r8d
tl_cmp:
    movzx   r9d, BYTE PTR [rdx + r8]
    cmp     r9b, BYTE PTR [rcx + r8]
    jne     tl_skip
    test    r9d, r9d
    jz      tl_ret
    inc     r8d
    jmp     tl_cmp
tl_skip:
    movzx   r9d, BYTE PTR [rdx + r8]
    inc     r8d
    test    r9d, r9d
    jnz     tl_skip
    add     rdx, r8
    jmp     tl_entry
tl_ret:
    ret
TableLookup ENDP

; GenesisKeywordTag: RCX = NUL-terminated lowercase word -> EAX = REL_*, TAG_STOP or 0
PUBLIC GenesisKeywordTag
GenesisKeywordTag PROC
    lea     rdx, Keywords
    jmp     TableLookup
GenesisKeywordTag ENDP

; GenesisNextToken: RCX = pBuf, RDX = len, R8 = pCursor (QWORD), R9 = pOut (64 bytes)
; -> EAX = token length, or 0 when the buffer is exhausted.
; Sentence terminators (. ! ? ; LF NUL) are reported with EAX = -1.
PUBLIC GenesisNextToken
GenesisNextToken PROC FRAME
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG
    mov     r10, QWORD PTR [r8]
nt_skip:
    cmp     r10, rdx
    jae     nt_end
    movzx   eax, BYTE PTR [rcx + r10]
    cmp     al, '.'
    je      nt_stop
    cmp     al, '!'
    je      nt_stop
    cmp     al, '?'
    je      nt_stop
    cmp     al, ';'
    je      nt_stop
    cmp     al, 10
    je      nt_stop
    test    al, al
    jz      nt_stop
    call    FoldChar
    test    eax, eax
    jnz     nt_begin
    inc     r10
    jmp     nt_skip
nt_begin:
    xor     r11d, r11d
nt_take:
    cmp     r11d, TOKEN_MAX
    jae     nt_adv
    mov     BYTE PTR [r9 + r11], al
    inc     r11d
nt_adv:
    inc     r10
    cmp     r10, rdx
    jae     nt_finish
    movzx   eax, BYTE PTR [rcx + r10]
    call    FoldChar
    test    eax, eax
    jnz     nt_take
nt_finish:
    mov     BYTE PTR [r9 + r11], 0
    mov     QWORD PTR [r8], r10
    mov     eax, r11d
    add     rsp, 28h
    ret
nt_stop:
    inc     r10
    mov     QWORD PTR [r8], r10
    mov     eax, -1
    add     rsp, 28h
    ret
nt_end:
    mov     QWORD PTR [r8], r10
    xor     eax, eax
    add     rsp, 28h
    ret
GenesisNextToken ENDP

; FoldChar: EAX = byte -> EAX = lowercase word character or 0
FoldChar PROC
    cmp     eax, 'a'
    jb      fc_upper
    cmp     eax, 'z'
    jbe     fc_ok
    cmp     eax, 80h
    jae     fc_ok
    jmp     fc_no
fc_upper:
    cmp     eax, 'A'
    jb      fc_digit
    cmp     eax, 'Z'
    ja      fc_under
    add     eax, 20h
    ret
fc_under:
    cmp     eax, '_'
    je      fc_ok
    jmp     fc_no
fc_digit:
    cmp     eax, '0'
    jb      fc_no
    cmp     eax, '9'
    ja      fc_no
fc_ok:
    ret
fc_no:
    xor     eax, eax
    ret
FoldChar ENDP

; InternLexiconStr: RCX = pCtx, RDX = pBytes, R8D = byteLen -> EAX = offset or -1
InternLexiconStr PROC
    mov     r8d, r8d
    mov     r9d, [rcx].GENESIS_CTX.lexicon_used
    lea     r10, [r9 + r8 + 1]
    mov     eax, [rcx].GENESIS_CTX.cap_lexicon
    cmp     r10, rax
    ja      ils_full
    mov     r11, [rcx].GENESIS_CTX.pLexicon
    add     r11, r9
    xor     eax, eax
ils_copy:
    cmp     eax, r8d
    jae     ils_nul
    mov     r9b, BYTE PTR [rdx + rax]
    mov     BYTE PTR [r11 + rax], r9b
    inc     eax
    jmp     ils_copy
ils_nul:
    mov     BYTE PTR [r11 + r8], 0
    mov     eax, [rcx].GENESIS_CTX.lexicon_used
    mov     [rcx].GENESIS_CTX.lexicon_used, r10d
    ret
ils_full:
    mov     eax, -1
    ret
InternLexiconStr ENDP

; GenesisFindConcept: RCX = pCtx, RDX = pTok, R8D = len -> EAX = id or -1
; Read-only lookup. Uses the hash table and falls back to a scan so that
; graphs hydrated from disk are still searchable.
PUBLIC GenesisFindConcept
GenesisFindConcept PROC FRAME
    ENTERF  20h
    mov     rbx, rcx
    mov     rsi, rdx
    mov     r12d, r8d
    test    rbx, rbx
    jz      fc_miss
    test    rsi, rsi
    jz      fc_miss
    test    r12d, r12d
    jz      fc_miss
    mov     r13, [rbx].GENESIS_CTX.pConcepts
    test    r13, r13
    jz      fc_miss
    cmp     QWORD PTR [rbx].GENESIS_CTX.pLexicon, 0
    je      fc_miss
    mov     eax, [rbx].GENESIS_CTX.concept_count
    cmp     eax, [rbx].GENESIS_CTX.cap_concepts
    ja      fc_miss
    mov     eax, [rbx].GENESIS_CTX.lexicon_used
    cmp     eax, [rbx].GENESIS_CTX.cap_lexicon
    ja      fc_miss

    mov     rcx, rsi
    mov     edx, r12d
    call    Fnv1a64Hash
    mov     r14, rax

    mov     rdi, [rbx].GENESIS_CTX.pConceptHashTab
    test    rdi, rdi
    jz      fc_scan
    mov     ecx, [rbx].GENESIS_CTX.hash_cap
    test    ecx, ecx
    jz      fc_scan
    lea     edx, [ecx - 1]
    test    edx, ecx
    jnz     fc_scan
    mov     r15d, r14d
    and     r15d, edx
fc_probe:
    mov     eax, DWORD PTR [rdi + r15*4]
    cmp     eax, -1
    je      fc_scan
    cmp     eax, [rbx].GENESIS_CTX.concept_count
    jae     fc_scan
    mov     r8d, eax
    shl     r8, 5
    add     r8, r13
    cmp     [r8].CONCEPT_REC.hash64, r14
    jne     fc_next
    call    ConceptMatches
    test    r11d, r11d
    jnz     fc_ret
fc_next:
    inc     r15d
    and     r15d, edx
    dec     ecx
    jnz     fc_probe

fc_scan:
    xor     eax, eax
    mov     r8, r13
fc_scan_loop:
    cmp     eax, [rbx].GENESIS_CTX.concept_count
    jae     fc_miss
    cmp     [r8].CONCEPT_REC.hash64, r14
    jne     fc_scan_next
    call    ConceptMatches
    test    r11d, r11d
    jnz     fc_ret
fc_scan_next:
    inc     eax
    add     r8, SIZEOF CONCEPT_REC
    jmp     fc_scan_loop
fc_miss:
    mov     eax, -1
fc_ret:
    LEAVEF  20h
GenesisFindConcept ENDP

; ConceptMatches: RBX = pCtx, R8 = rec, RSI/R12D = token -> R11D = 1/0
; Clobbers only R9-R11.
ConceptMatches PROC
    movzx   r9d, WORD PTR [r8].CONCEPT_REC.lex_len
    cmp     r9d, r12d
    jne     cm_no
    mov     r10d, [r8].CONCEPT_REC.lex_offset
    lea     r11, [r10 + r12]
    mov     r9d, [rbx].GENESIS_CTX.lexicon_used
    cmp     r11, r9
    ja      cm_no
    add     r10, [rbx].GENESIS_CTX.pLexicon
    xor     r9d, r9d
cm_loop:
    movzx   r11d, BYTE PTR [r10 + r9]
    cmp     r11b, BYTE PTR [rsi + r9]
    jne     cm_no
    inc     r9d
    cmp     r9d, r12d
    jb      cm_loop
    mov     r11d, 1
    ret
cm_no:
    xor     r11d, r11d
    ret
ConceptMatches ENDP

; InternConcept: RCX = pCtx, RDX = pTok, R8D = len, R9D = prov -> EAX = id or -1
InternConcept PROC FRAME
    ENTERF  20h
    mov     rbx, rcx
    mov     rsi, rdx
    mov     r12d, r8d
    mov     r13d, r9d
    call    GenesisFindConcept
    cmp     eax, -1
    je      ic_new
    mov     ecx, eax
    shl     rcx, 5
    add     rcx, [rbx].GENESIS_CTX.pConcepts
    cmp     WORD PTR [rcx].CONCEPT_REC.freq_sat, 0FFFFh
    je      ic_ret
    inc     WORD PTR [rcx].CONCEPT_REC.freq_sat
    jmp     ic_ret
ic_new:
    mov     r14d, [rbx].GENESIS_CTX.concept_count
    cmp     r14d, [rbx].GENESIS_CTX.cap_concepts
    jae     ic_fail
    mov     rdi, [rbx].GENESIS_CTX.pConceptHashTab
    test    rdi, rdi
    jz      ic_fail
    mov     ecx, [rbx].GENESIS_CTX.hash_cap
    test    ecx, ecx
    jz      ic_fail
    lea     eax, [ecx - 1]
    test    eax, ecx
    jnz     ic_fail

    mov     rcx, rsi
    mov     edx, r12d
    call    Fnv1a64Hash
    mov     r15, rax
    mov     ecx, [rbx].GENESIS_CTX.hash_cap
    lea     edx, [ecx - 1]
    and     eax, edx
ic_probe:
    cmp     DWORD PTR [rdi + rax*4], -1
    je      ic_slot
    inc     eax
    and     eax, edx
    dec     ecx
    jnz     ic_probe
    jmp     ic_fail
ic_slot:
    lea     rdi, [rdi + rax*4]
    mov     rcx, rbx
    mov     rdx, rsi
    mov     r8d, r12d
    call    InternLexiconStr
    cmp     eax, -1
    je      ic_fail

    mov     ecx, r14d
    shl     rcx, 5
    add     rcx, [rbx].GENESIS_CTX.pConcepts
    mov     [rcx].CONCEPT_REC.concept_id, r14d
    mov     [rcx].CONCEPT_REC.kind, CONCEPT_KIND_TERM
    mov     [rcx].CONCEPT_REC.flags, 0
    mov     [rcx].CONCEPT_REC.lex_offset, eax
    mov     [rcx].CONCEPT_REC.lex_len, r12w
    mov     [rcx].CONCEPT_REC.freq_sat, 1
    mov     [rcx].CONCEPT_REC.hash64, r15
    mov     [rcx].CONCEPT_REC.first_prov_id, r13d
    mov     [rcx].CONCEPT_REC.reserved0, 0
    mov     DWORD PTR [rdi], r14d
    inc     DWORD PTR [rbx].GENESIS_CTX.concept_count
    mov     eax, r14d
    jmp     ic_ret
ic_fail:
    mov     eax, -1
ic_ret:
    LEAVEF  20h
InternConcept ENDP

; RecordTriple: RCX = pCtx, EDX = subj, R8D = rel, R9D = obj, R10D = prov -> EAX = status
RecordTriple PROC
    cmp     edx, [rcx].GENESIS_CTX.concept_count
    jae     rt_bad
    cmp     r9d, [rcx].GENESIS_CTX.concept_count
    jae     rt_bad
    mov     eax, [rcx].GENESIS_CTX.triple_count
    cmp     eax, [rcx].GENESIS_CTX.cap_triples
    jae     rt_full
    shl     rax, 4
    add     rax, [rcx].GENESIS_CTX.pTriples
    mov     [rax].TRIPLE_REC.subj_id, edx
    mov     [rax].TRIPLE_REC.rel_type, r8w
    mov     [rax].TRIPLE_REC.flags, 1
    mov     [rax].TRIPLE_REC.obj_id, r9d
    mov     [rax].TRIPLE_REC.prov_id, r10d
    inc     DWORD PTR [rcx].GENESIS_CTX.triple_count
    mov     DWORD PTR [rcx].GENESIS_CTX.csr_dirty, 1
    xor     eax, eax
    ret
rt_bad:
    mov     eax, GEN_ERR_VERIFY_FAIL
    ret
rt_full:
    mov     eax, GEN_ERR_CAPACITY
    ret
RecordTriple ENDP

; Genesis_LearnBuffer: RCX = pCtx, RDX = bytes, R8D = length, R9D = prov -> EAX = status
; Streams tokens. Each sentence has one subject (the last content word before
; the first relation keyword); later content words become objects of the
; active relation. Consecutive content words also get REL_TRANSITION edges.
PUBLIC Genesis_LearnBuffer
Genesis_LearnBuffer PROC FRAME
    ENTERF  80h
    ; [rsp+20h] cursor, [rsp+28h] prev, [rsp+2Ch] subject, [rsp+30h] rel, [rsp+40h] token
    mov     rbx, rcx
    mov     rsi, rdx
    mov     r12d, r8d
    mov     r13d, r9d
    test    rbx, rbx
    jz      lb_args
    test    rsi, rsi
    jz      lb_args
    cmp     QWORD PTR [rbx].GENESIS_CTX.pTriples, 0
    je      lb_args
    cmp     QWORD PTR [rbx].GENESIS_CTX.pConcepts, 0
    je      lb_args
    mov     QWORD PTR [rsp + 20h], 0
lb_reset:
    mov     DWORD PTR [rsp + 28h], -1
    mov     DWORD PTR [rsp + 2Ch], -1
    mov     DWORD PTR [rsp + 30h], REL_NONE
lb_loop:
    mov     rcx, rsi
    mov     rdx, r12
    lea     r8, [rsp + 20h]
    lea     r9, [rsp + 40h]
    call    GenesisNextToken
    test    eax, eax
    jz      lb_ok
    js      lb_reset
    mov     r14d, eax
    lea     rcx, [rsp + 40h]
    call    GenesisKeywordTag
    cmp     eax, TAG_STOP
    je      lb_loop
    test    eax, eax
    jz      lb_content
    cmp     eax, REL_CONTRADICTS
    je      lb_negate
    cmp     DWORD PTR [rsp + 30h], REL_NONE
    jne     lb_setrel
    mov     ecx, DWORD PTR [rsp + 28h]
    mov     DWORD PTR [rsp + 2Ch], ecx
lb_setrel:
    mov     DWORD PTR [rsp + 30h], eax
    jmp     lb_loop
lb_negate:
    cmp     DWORD PTR [rsp + 30h], REL_NONE
    je      lb_loop
    mov     DWORD PTR [rsp + 30h], REL_CONTRADICTS
    jmp     lb_loop

lb_content:
    mov     rcx, rbx
    lea     rdx, [rsp + 40h]
    mov     r8d, r14d
    mov     r9d, r13d
    call    InternConcept
    cmp     eax, -1
    je      lb_full
    mov     edi, eax

    mov     edx, DWORD PTR [rsp + 28h]
    cmp     edx, -1
    je      lb_sem
    mov     rcx, rbx
    mov     r8d, REL_TRANSITION
    mov     r9d, edi
    mov     r10d, r13d
    call    RecordTriple
    test    eax, eax
    jnz     lb_ret
lb_sem:
    mov     DWORD PTR [rsp + 28h], edi
    mov     r8d, DWORD PTR [rsp + 30h]
    test    r8d, r8d
    jz      lb_loop
    mov     edx, DWORD PTR [rsp + 2Ch]
    cmp     edx, -1
    je      lb_loop
    cmp     edx, edi
    je      lb_loop
    mov     rcx, rbx
    mov     r9d, edi
    mov     r10d, r13d
    call    RecordTriple
    test    eax, eax
    jz      lb_loop
    jmp     lb_ret
lb_ok:
    xor     eax, eax
    jmp     lb_ret
lb_full:
    mov     eax, GEN_ERR_CAPACITY
    jmp     lb_ret
lb_args:
    mov     eax, GEN_ERR_ARGS
lb_ret:
    LEAVEF  80h
Genesis_LearnBuffer ENDP

PUBLIC ComputeSha256
ComputeSha256 PROC FRAME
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
    sub     rsp, 1B0h
    .ALLOCSTACK 1B0h
    .ENDPROLOG

    ; Stack layout:
    ; [rsp+00..rsp+1F]  = H state (8 DWORDS)
    ; [rsp+20..rsp+5F]  = 64-byte message block
    ; [rsp+60..rsp+15F] = W schedule (64 DWORDS)

    mov     rsi, rcx                ; pData
    mov     r12, rdx                ; totalLen
    mov     r13, r8                 ; pOut32
    mov     QWORD PTR [rsp+180h], r12

    ; Initialize H[0..7] at [rsp+00]
    lea     rdi, [rsp]
    lea     rcx, SHA256_H0
    mov     r8d, 8
@@init_h:
    mov     eax, DWORD PTR [rcx]
    mov     DWORD PTR [rdi], eax
    add     rcx, 4
    add     rdi, 4
    dec     r8d
    jnz     @@init_h

    mov     r14, r12                ; remaining bytes
    xor     r15d, r15d              ; phase: 0=full blocks, 1=pad, 2=length only

@@block_loop:
    ; Check if we have a full 64-byte block
    cmp     r14, 64
    jb      @@need_padding

    ; Copy 64 bytes from rsi to block buffer [rsp+20]
    mov     rdi, rsp
    add     rdi, 20h                ; block buffer
    mov     rcx, 16                 ; 16 DWORDs
@@copy_full:
    mov     eax, DWORD PTR [rsi]
    bswap   eax                     ; big-endian to host
    mov     DWORD PTR [rdi], eax
    add     rsi, 4
    add     rdi, 4
    dec     rcx
    jnz     @@copy_full
    sub     r14, 64
    jmp     @@compress_block

@@need_padding:
    cmp     r15d, 2
    je      @@output_digest

    ; Zero the 64-byte block buffer
    mov     rdi, rsp
    add     rdi, 20h
    xor     eax, eax
    mov     rcx, 16
@@zero_pad:
    mov     DWORD PTR [rdi], eax
    add     rdi, 4
    dec     rcx
    jnz     @@zero_pad

    cmp     r15d, 1
    je      @@emit_length_only

    ; Copy remaining r14 bytes (0..63)
    xor     rcx, rcx
@@copy_rem:
    cmp     rcx, r14
    jae     @@append_0x80
    mov     al, BYTE PTR [rsi + rcx]
    mov     rdi, rsp
    add     rdi, 20h
    mov     BYTE PTR [rdi + rcx], al
    inc     rcx
    jmp     @@copy_rem

@@append_0x80:
    mov     rdi, rsp
    add     rdi, 20h
    mov     BYTE PTR [rdi + r14], 80h
    cmp     r14, 56
    jae   @@two_pad_blocks
    mov     r15d, 2
    jmp     @@write_bitlen

@@two_pad_blocks:
    mov     r15d, 1
    jmp     @@compress_block

@@emit_length_only:
    mov     r15d, 2

@@write_bitlen:
    ; Write 64-bit big-endian bit length at block offset 56
    mov     rax, QWORD PTR [rsp+180h]
    shl     rax, 3                  ; bit length
    bswap   rax
    mov     rdi, rsp
    add     rdi, 20h
    mov     QWORD PTR [rdi + 56], rax

@@compress_block:
    ; Preserve live block state while R14D/R15D serve as round temporaries.
    mov     QWORD PTR [rsp+1A0h], r14
    mov     DWORD PTR [rsp+1A8h], r15d
    mov     QWORD PTR [rsp+190h], r13
    mov     QWORD PTR [rsp+198h], rsi


    ; Padded bytes were copied bytewise; normalize their 16 DWORDs to
    ; the same big-endian word representation used by full input blocks.
    cmp     r15d, 0
    je      @@words_ready
    lea     rdi, [rsp + 20h]
    xor     ecx, ecx
@@swap_pad_words:
    mov     eax, DWORD PTR [rdi + rcx*4]
    bswap   eax
    mov     DWORD PTR [rdi + rcx*4], eax
    inc     ecx
    cmp     ecx, 16
    jl      @@swap_pad_words
@@words_ready:
    ; Prepare W[0..15] already in block buffer (big-endian converted)
    ; Extend W[16..63] at [rsp+60]
    lea     rdi, [rsp + 60h]        ; W array
    mov     rcx, rsp
    add     rcx, 20h                ; block buffer source
    xor     rax, rax
@@copy_w0:
    mov     r8d, DWORD PTR [rcx + rax*4]
    mov     DWORD PTR [rdi + rax*4], r8d
    inc     rax
    cmp     rax, 16
    jl      @@copy_w0

    ; W[i] = W[i-16] + s0(W[i-15]) + W[i-7] + s1(W[i-2])
    mov     rax, 16
@@extend_w:
    cmp     rax, 64
    jge     @@w_ready

    ; s0 = rotr(W[i-15],7) ^ rotr(W[i-15],18) ^ (W[i-15] >> 3)
    lea     r11, [rdi + rax*4 - 60]
    mov     edx, DWORD PTR [r11]
    mov     r8d, edx
    ror     r8d, 7
    mov     r9d, edx
    ror     r9d, 18
    shr     edx, 3
    xor     r8d, r9d
    xor     r8d, edx                ; r8d = s0

    ; s1 = rotr(W[i-2],17) ^ rotr(W[i-2],19) ^ (W[i-2] >> 10)
    lea     r11, [rdi + rax*4 - 8]
    mov     edx, DWORD PTR [r11]
    mov     r9d, edx
    ror     r9d, 17
    mov     r10d, edx
    ror     r10d, 19
    shr     edx, 10
    xor     r9d, r10d
    xor     r9d, edx                ; r9d = s1

    lea     r11, [rdi + rax*4 - 64]
    mov     edx, DWORD PTR [r11]
    add     edx, r8d
    lea     r11, [rdi + rax*4 - 28]
    mov     r8d, DWORD PTR [r11]
    add     edx, r8d
    add     edx, r9d
    lea     r11, [rdi + rax*4]
    mov     DWORD PTR [r11], edx
    inc     rax
    jmp     @@extend_w

@@w_ready:
    ; Load working variables a..h into stack slots [rsp+160h..rsp+17Ch]
    mov     eax, DWORD PTR [rsp]       ; a
    mov     DWORD PTR [rsp+160h], eax
    mov     eax, DWORD PTR [rsp+4]     ; b
    mov     DWORD PTR [rsp+164h], eax
    mov     eax, DWORD PTR [rsp+8]     ; c
    mov     DWORD PTR [rsp+168h], eax
    mov     eax, DWORD PTR [rsp+0Ch]   ; d
    mov     DWORD PTR [rsp+16Ch], eax
    mov     eax, DWORD PTR [rsp+10h]   ; e
    mov     DWORD PTR [rsp+170h], eax
    mov     eax, DWORD PTR [rsp+14h]   ; f
    mov     DWORD PTR [rsp+174h], eax
    mov     eax, DWORD PTR [rsp+18h]   ; g
    mov     DWORD PTR [rsp+178h], eax
    mov     eax, DWORD PTR [rsp+1Ch]   ; h
    mov     DWORD PTR [rsp+17Ch], eax

    ; 64 compression rounds
    xor     r14d, r14d                 ; dedicated round counter = 0
    lea     rdi, SHA256_K
@@round_loop:
    ; Load all 8 working variables from stack
    mov     eax, DWORD PTR [rsp+160h]  ; a
    mov     ebx, DWORD PTR [rsp+164h]  ; b
    mov     ecx, DWORD PTR [rsp+168h]  ; c
    mov     edx, DWORD PTR [rsp+16Ch]  ; d
    mov     r8d, DWORD PTR [rsp+170h]  ; e
    mov     r9d, DWORD PTR [rsp+174h]  ; f
    mov     r10d, DWORD PTR [rsp+178h] ; g
    mov     r11d, DWORD PTR [rsp+17Ch] ; h

    ; S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25)
    mov     esi, r8d
    ror     esi, 6
    mov     r12d, r8d
    ror     r12d, 11
    xor     esi, r12d
    mov     r12d, r8d
    ror     r12d, 25
    xor     esi, r12d                ; esi = S1

    ; ch = (e & f) ^ (~e & g)
    mov     r12d, r8d
    and     r12d, r9d
    mov     r13d, r8d
    not     r13d
    and     r13d, r10d
    xor     r12d, r13d               ; r12d = ch

    ; temp1 = h + S1 + ch + K[t] + W[t]
    add     r11d, esi
    add     r11d, r12d
    add     r11d, DWORD PTR [rdi + r14*4]
    add     r11d, DWORD PTR [rsp + 60h + r14*4]  ; W[t]

    mov     eax, DWORD PTR [rsp+160h]
    mov     r10d, DWORD PTR [rsp+178h]

    ; S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22)
    mov     r12d, eax
    ror     r12d, 2
    mov     r13d, eax
    ror     r13d, 13
    xor     r12d, r13d
    mov     r13d, eax
    ror     r13d, 22
    xor     r12d, r13d               ; r12d = S0

    ; maj = (a & b) ^ (a & c) ^ (b & c)
    mov     r13d, eax
    and     r13d, ebx
    mov     r15d, eax
    and     r15d, ecx
    xor     r13d, r15d
    mov     r15d, ebx
    and     r15d, ecx
    xor     r13d, r15d               ; r13d = maj

    ; temp2 = S0 + maj
    add     r12d, r13d               ; r12d = temp2

    ; Save old a for new b
    mov     r15d, DWORD PTR [rsp+160h] ; r15d = old a

    ; New e = old d + temp1
    mov     eax, edx
    add     eax, r11d                ; r11d = temp1
    mov     DWORD PTR [rsp+170h], eax ; e

    ; New a = temp1 + temp2
    add     r11d, r12d
    mov     DWORD PTR [rsp+160h], r11d ; a

    ; New b = old a
    mov     DWORD PTR [rsp+164h], r15d ; b

    ; New c = old b
    mov     DWORD PTR [rsp+168h], ebx  ; c

    ; New d = old c
    mov     DWORD PTR [rsp+16Ch], ecx  ; d

    ; New f = old e
    mov     DWORD PTR [rsp+174h], r8d  ; f

    ; New g = old f
    mov     DWORD PTR [rsp+178h], r9d  ; g

    ; New h = old g
    mov     DWORD PTR [rsp+17Ch], r10d ; h


    inc     r14d
    cmp     r14d, 64
    jl      @@round_loop

    mov     r14, QWORD PTR [rsp+1A0h]
    mov     r15d, DWORD PTR [rsp+1A8h]
    mov     r13, QWORD PTR [rsp+190h]
    mov     rsi, QWORD PTR [rsp+198h]

    ; Add working variables back to H state
    mov     eax, DWORD PTR [rsp+160h]
    add     DWORD PTR [rsp], eax
    mov     eax, DWORD PTR [rsp+164h]
    add     DWORD PTR [rsp+4], eax
    mov     eax, DWORD PTR [rsp+168h]
    add     DWORD PTR [rsp+8], eax
    mov     eax, DWORD PTR [rsp+16Ch]
    add     DWORD PTR [rsp+0Ch], eax
    mov     eax, DWORD PTR [rsp+170h]
    add     DWORD PTR [rsp+10h], eax
    mov     eax, DWORD PTR [rsp+174h]
    add     DWORD PTR [rsp+14h], eax
    mov     eax, DWORD PTR [rsp+178h]
    add     DWORD PTR [rsp+18h], eax
    mov     eax, DWORD PTR [rsp+17Ch]
    add     DWORD PTR [rsp+1Ch], eax

    jmp     @@block_loop

@@output_digest:
    ; Store H state to output (big-endian)
    mov     rcx, r13                 ; pOut32
    mov     rdi, rsp                 ; H state
    mov     r8d, 8
@@store_h:
    mov     eax, DWORD PTR [rdi]
    bswap   eax
    mov     DWORD PTR [rcx], eax
    add     rdi, 4
    add     rcx, 4
    dec     r8d
    jnz     @@store_h

    xor     eax, eax
    jmp   @@done_sha

@@done_sha:
    add     rsp, 1B0h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
ComputeSha256 ENDP

; IngestSingleFileW: RCX = pCtx, RDX = pPathW, R8D = srcKind -> EAX = status
IngestSingleFileW PROC FRAME
    ENTERF  280h
    ; [rsp+40h] size, [rsp+48h] read, [rsp+4Ch] path len, [rsp+60h] utf8 path (512)
    mov     rbx, rcx
    mov     rsi, rdx
    mov     r14d, r8d
    mov     r13, INVALID_HANDLE_VALUE
    xor     r15d, r15d

    test    rbx, rbx
    jz      is_args
    test    rsi, rsi
    jz      is_args
    cmp     QWORD PTR [rbx].GENESIS_CTX.pProvenance, 0
    je      is_args

    mov     rcx, rsi
    mov     edx, GENERIC_READ
    mov     r8d, FILE_SHARE_READ
    xor     r9d, r9d
    mov     QWORD PTR [rsp + 20h], OPEN_EXISTING
    mov     QWORD PTR [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp + 30h], 0
    call    CreateFileW
    cmp     rax, INVALID_HANDLE_VALUE
    je      is_io
    mov     r13, rax

    mov     rcx, r13
    lea     rdx, [rsp + 40h]
    call    GetFileSizeEx
    test    eax, eax
    jz      is_io
    mov     r12, QWORD PTR [rsp + 40h]
    xor     edi, edi
    test    r12, r12
    jz      is_done
    cmp     r12, MAX_INGEST_FILE
    ja      is_full

    xor     ecx, ecx
    mov     rdx, r12
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    test    rax, rax
    jz      is_oom
    mov     r15, rax

    mov     rcx, r13
    mov     rdx, r15
    mov     r8d, r12d
    lea     r9, [rsp + 48h]
    mov     QWORD PTR [rsp + 20h], 0
    call    ReadFile
    test    eax, eax
    jz      is_io
    cmp     DWORD PTR [rsp + 48h], r12d
    jne     is_io

    mov     eax, [rbx].GENESIS_CTX.prov_count
    cmp     eax, [rbx].GENESIS_CTX.cap_prov
    jae     is_full

    mov     ecx, 65001
    xor     edx, edx
    mov     r8, rsi
    mov     r9d, -1
    lea     rax, [rsp + 60h]
    mov     QWORD PTR [rsp + 20h], rax
    mov     QWORD PTR [rsp + 28h], 512
    mov     QWORD PTR [rsp + 30h], 0
    mov     QWORD PTR [rsp + 38h], 0
    call    WideCharToMultiByte
    test    eax, eax
    jle     is_io
    dec     eax
    mov     DWORD PTR [rsp + 4Ch], eax

    mov     rcx, rbx
    lea     rdx, [rsp + 60h]
    mov     r8d, eax
    call    InternLexiconStr
    cmp     eax, -1
    je      is_full

    mov     ecx, [rbx].GENESIS_CTX.prov_count
    mov     rdi, rcx
    shl     rdi, 6
    add     rdi, [rbx].GENESIS_CTX.pProvenance
    mov     [rdi].PROVENANCE_REC.prov_id, ecx
    mov     [rdi].PROVENANCE_REC.source_kind, r14w
    mov     [rdi].PROVENANCE_REC.attest_flags, 3
    mov     [rdi].PROVENANCE_REC.path_lex_offset, eax
    mov     eax, DWORD PTR [rsp + 4Ch]
    mov     [rdi].PROVENANCE_REC.path_lex_len, eax
    mov     QWORD PTR [rdi].PROVENANCE_REC.span_offset, 0
    mov     [rdi].PROVENANCE_REC.span_length, r12d
    mov     DWORD PTR [rdi].PROVENANCE_REC.line_number, 1

    mov     rcx, r15
    mov     rdx, r12
    lea     r8, [rdi].PROVENANCE_REC.sha256
    call    ComputeSha256
    mov     r14d, [rbx].GENESIS_CTX.prov_count
    inc     DWORD PTR [rbx].GENESIS_CTX.prov_count

    ; Accept UTF-16LE text (with or without a BOM) by narrowing it in place.
    cmp     r12, 4
    jb      is_digest
    test    r12, 1
    jnz     is_digest
    cmp     WORD PTR [r15], 0FEFFh
    je      is_wide
    cmp     BYTE PTR [r15], 0
    je      is_digest
    cmp     BYTE PTR [r15 + 1], 0
    jne     is_digest
    cmp     BYTE PTR [r15 + 3], 0
    jne     is_digest
is_wide:
    shr     r12, 1
    xor     ecx, ecx
is_narrow:
    movzx   eax, WORD PTR [r15 + rcx*2]
    cmp     eax, 7Fh
    jbe     is_store
    mov     eax, ' '
is_store:
    mov     BYTE PTR [r15 + rcx], al
    inc     rcx
    cmp     rcx, r12
    jb      is_narrow

is_digest:
    mov     rcx, rbx
    mov     rdx, r15
    mov     r8d, r12d
    mov     r9d, r14d
    call    Genesis_LearnBuffer
    mov     edi, eax
    jmp     is_done
is_args:
    mov     edi, GEN_ERR_ARGS
    jmp     is_done
is_io:
    mov     edi, GEN_ERR_IO
    jmp     is_done
is_oom:
    mov     edi, GEN_ERR_OOM
    jmp     is_done
is_full:
    mov     edi, GEN_ERR_CAPACITY
is_done:
    cmp     r13, INVALID_HANDLE_VALUE
    je      is_free
    mov     rcx, r13
    call    CloseHandle
is_free:
    test    r15, r15
    jz      is_ret
    mov     rcx, r15
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
is_ret:
    mov     eax, edi
    LEAVEF  280h
IngestSingleFileW ENDP

; Genesis_LearnText: RCX = pCtx, RDX = pPathW -> EAX = status
PUBLIC Genesis_LearnText
Genesis_LearnText PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG
    mov     rbx, rcx
    mov     r8d, SRC_KIND_TEXT
    call    IngestSingleFileW
    test    eax, eax
    jnz     lt_done
    mov     rcx, rbx
    call    Genesis_AdvanceGeneration
    test    eax, eax
    mov     eax, GEN_ERR_CAPACITY
    jz      lt_done
    xor     eax, eax
lt_done:
    add     rsp, 20h
    pop     rbx
    ret
Genesis_LearnText ENDP

; ClassifySourceFile: RCX = pPathW -> EAX = SRC_KIND_* or 0
ClassifySourceFile PROC FRAME
    sub     rsp, 48h
    .ALLOCSTACK 48h
    .ENDPROLOG
    xor     edx, edx
    mov     r8, rcx
cs_scan:
    movzx   eax, WORD PTR [r8]
    test    eax, eax
    jz      cs_found
    add     r8, 2
    cmp     eax, '.'
    jne     cs_scan
    mov     rdx, r8
    jmp     cs_scan
cs_found:
    test    rdx, rdx
    jz      cs_none
    xor     ecx, ecx
cs_copy:
    movzx   eax, WORD PTR [rdx + rcx*2]
    test    eax, eax
    jz      cs_end
    cmp     ecx, 16
    jae     cs_none
    cmp     eax, 7Fh
    ja      cs_none
    cmp     eax, 'A'
    jb      cs_put
    cmp     eax, 'Z'
    ja      cs_put
    add     eax, 20h
cs_put:
    mov     BYTE PTR [rsp + 20h + rcx], al
    inc     ecx
    jmp     cs_copy
cs_end:
    mov     BYTE PTR [rsp + 20h + rcx], 0
    lea     rcx, [rsp + 20h]
    lea     rdx, Extensions
    call    TableLookup
    jmp     cs_ret
cs_none:
    xor     eax, eax
cs_ret:
    add     rsp, 48h
    ret
ClassifySourceFile ENDP

; LearnDirectory: RCX = pCtx, RDX = pDirW, R8D = depth -> EAX = status
LearnDirectory PROC FRAME
    ENTERF  4A0h
    ; [rsp+20h] WIN32_FIND_DATAW (592), [rsp+280h] child path (260 WCHARs)
    mov     rbx, rcx
    mov     rsi, rdx
    mov     r12d, r8d
    mov     r13, INVALID_HANDLE_VALUE
    cmp     r12d, 32
    jae     ld_full

    xor     r14d, r14d
ld_base:
    movzx   eax, WORD PTR [rsi + r14*2]
    test    eax, eax
    jz      ld_sep
    cmp     r14d, PATH_W_MAX - 4
    jae     ld_full
    mov     WORD PTR [rsp + 280h + r14*2], ax
    inc     r14d
    jmp     ld_base
ld_sep:
    mov     WORD PTR [rsp + 280h + r14*2], 5Ch
    inc     r14d
    mov     DWORD PTR [rsp + 280h + r14*2], '*'

    lea     rcx, [rsp + 280h]
    lea     rdx, [rsp + 20h]
    call    FindFirstFileW
    cmp     rax, INVALID_HANDLE_VALUE
    je      ld_io
    mov     r13, rax
ld_entry:
    lea     rdx, [rsp + 20h + 44]
    cmp     WORD PTR [rdx], '.'
    jne     ld_join
    cmp     WORD PTR [rdx + 2], 0
    je      ld_next
    cmp     WORD PTR [rdx + 2], '.'
    jne     ld_join
    cmp     WORD PTR [rdx + 4], 0
    je      ld_next
ld_join:
    test    DWORD PTR [rsp + 20h], FILE_ATTRIBUTE_REPARSE_POINT
    jnz     ld_next
    mov     ecx, r14d
ld_name:
    movzx   eax, WORD PTR [rdx]
    cmp     ecx, PATH_W_MAX
    jae     ld_full
    mov     WORD PTR [rsp + 280h + rcx*2], ax
    inc     ecx
    add     rdx, 2
    test    eax, eax
    jnz     ld_name

    test    DWORD PTR [rsp + 20h], FILE_ATTRIBUTE_DIRECTORY
    jz      ld_file
    mov     rcx, rbx
    lea     rdx, [rsp + 280h]
    lea     r8d, [r12d + 1]
    call    LearnDirectory
    jmp     ld_check
ld_file:
    lea     rcx, [rsp + 280h]
    call    ClassifySourceFile
    test    eax, eax
    jz      ld_next
    mov     r8d, eax
    mov     rcx, rbx
    lea     rdx, [rsp + 280h]
    call    IngestSingleFileW
ld_check:
    mov     edi, eax
    test    eax, eax
    jnz     ld_done
ld_next:
    mov     rcx, r13
    lea     rdx, [rsp + 20h]
    call    FindNextFileW
    test    eax, eax
    jnz     ld_entry
    xor     edi, edi
    jmp     ld_done
ld_io:
    mov     edi, GEN_ERR_IO
    jmp     ld_done
ld_full:
    mov     edi, GEN_ERR_CAPACITY
ld_done:
    cmp     r13, INVALID_HANDLE_VALUE
    je      ld_ret
    mov     rcx, r13
    call    FindClose
ld_ret:
    mov     eax, edi
    LEAVEF  4A0h
LearnDirectory ENDP

; Genesis_LearnSource: RCX = pCtx, RDX = pPathW -> EAX = status
PUBLIC Genesis_LearnSource
Genesis_LearnSource PROC FRAME
    ENTERF  20h
    mov     rbx, rcx
    mov     rsi, rdx
    mov     eax, GEN_ERR_ARGS
    test    rbx, rbx
    jz      ls_ret
    test    rsi, rsi
    jz      ls_ret
    mov     rcx, rsi
    call    GetFileAttributesW
    cmp     eax, -1
    je      ls_io
    test    eax, FILE_ATTRIBUTE_DIRECTORY
    jz      ls_file
    mov     rcx, rbx
    mov     rdx, rsi
    xor     r8d, r8d
    call    LearnDirectory
    jmp     ls_check
ls_file:
    mov     rcx, rsi
    call    ClassifySourceFile
    test    eax, eax
    jnz     ls_kind
    mov     eax, SRC_KIND_TEXT
ls_kind:
    mov     r8d, eax
    mov     rcx, rbx
    mov     rdx, rsi
    call    IngestSingleFileW
ls_check:
    test    eax, eax
    jnz     ls_ret
    mov     rcx, rbx
    call    Genesis_AdvanceGeneration
    test    eax, eax
    mov     eax, GEN_ERR_CAPACITY
    jz      ls_ret
    xor     eax, eax
    jmp     ls_ret
ls_io:
    mov     eax, GEN_ERR_IO
ls_ret:
    LEAVEF  20h
Genesis_LearnSource ENDP

END

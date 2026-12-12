; ==============================================================================
; genesis_learn.asm — Arena Lifecycle, SHA-256 Provenance & Source Digestion
; Pure MASM x64 | Zero-CRT | Windows x64 ABI Compliant
; ==============================================================================

INCLUDE genesis_g19.inc

.DATA
szMkIngestOpen DB "INGEST_OPEN",13,10,0
szMkIngestSize DB "INGEST_SIZE",13,10,0
szMkIngestRead DB "INGEST_READ",13,10,0
szMkIngestDigest DB "INGEST_DIGEST",13,10,0
szMkTokenStart DB "TOKEN_START",13,10,0
szMkTokenDone DB "TOKEN_DONE",13,10,0
szMkEmitBegin DB "EMIT_BEGIN",13,10,0
szMkEmitDone DB "EMIT_DONE",13,10,0
szMkIngestReturn DB "INGEST_RETURN",13,10,0
szMkUtf8Ok DB "UTF8_CONV_OK",13,10,0
szMkLexOk DB "LEX_INTERNED",13,10,0
szMkDigestStart DB "DIGEST_START",13,10,0
.CODE

.DATA
ALIGN 16
; SHA-256 initial hash values (FIPS 180-4)
SHA256_H0   DD 6a09e667h, 0bb67ae85h, 3c6ef372h, 0a54ff53ah
            DD 510e527fh, 9b05688ch, 1f83d9abh, 5be0cd19h

; SHA-256 round constants K[0..63]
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
PUBLIC sha_round_trace
ALIGN 16
sha_round_trace DD 832 DUP(0)
PUBLIC sha_block_diag
ALIGN 16
sha_block_diag DB 64 DUP(0)
FILE_ATTRIBUTE_DIRECTORY  EQU 10h

; Keyword signatures for relation detection (lowercase ASCII)
kwIs        DB "is", 0
kwHas       DB "has", 0
kwCauses    DB "causes", 0
kwNot       DB "not", 0
kwCall      DB "call", 0
kwInclude   DB "include", 0

; Source file extensions for ClassifySourceFile (lowercase, NUL-terminated)
extAsm      DB ".asm", 0
extCpp      DB ".cpp", 0
extC        DB ".c", 0
extH        DB ".h", 0
extTxt      DB ".txt", 0
extInc      DB ".inc", 0

.CODE

; ------------------------------------------------------------------------------
; Fnv1a64Hash: RCX = ptr, RDX = len -> RAX = 64-bit FNV-1a hash
; Leaf: no calls
; ------------------------------------------------------------------------------
Fnv1a64Hash PROC FRAME
    .ENDPROLOG
    mov     rax, 0CBF29CE484222325h
    mov     r8,  00000100000001B3h
    test    rdx, rdx
    jz      @@done
@@loop:
    movzx   r9d, BYTE PTR [rcx]
    xor     rax, r9
    imul    rax, r8
    inc     rcx
    dec     rdx
    jnz     @@loop
@@done:
    ret
Fnv1a64Hash ENDP

; ------------------------------------------------------------------------------
; StrCompareIgnoreCase: RCX = s1, RDX = s2 -> EAX = 0 if equal
; Leaf: no calls
; ------------------------------------------------------------------------------
StrCompareIgnoreCase PROC FRAME
    .ENDPROLOG
@@loop:
    movzx   eax, BYTE PTR [rcx]
    movzx   r8d, BYTE PTR [rdx]
    cmp     al, 'A'
    jb      @@c1
    cmp     al, 'Z'
    ja      @@c1
    add     al, 32
@@c1:
    cmp     r8b, 'A'
    jb      @@c2
    cmp     r8b, 'Z'
    ja      @@c2
    add     r8b, 32
@@c2:
    sub     eax, r8d
    jnz     @@done
    test    r8b, r8b
    jz      @@done
    inc     rcx
    inc     rdx
    jmp     @@loop
@@done:
    ret
StrCompareIgnoreCase ENDP

; TokenEqualsKeyword: RCX = token, EDX = token length, R8 = NUL keyword.
; Returns EAX=0 when the bounded token equals the keyword.
TokenEqualsKeyword PROC FRAME
    .ENDPROLOG
    xor     r9d, r9d
@@tek_loop:
    movzx   eax, BYTE PTR [r8 + r9]
    test    al, al
    jz      @@tek_end
    cmp     r9d, edx
    jae     @@tek_no
    cmp     al, BYTE PTR [rcx + r9]
    jne     @@tek_no
    inc     r9d
    jmp     @@tek_loop
@@tek_end:
    cmp     r9d, edx
    jne     @@tek_no
    xor     eax, eax
    ret
@@tek_no:
    mov     eax, 1
    ret
TokenEqualsKeyword ENDP

; ------------------------------------------------------------------------------
; ClassifySourceFile: RCX = filename ptr -> EAX = SRC_KIND_* or 0
; Calls StrCompareIgnoreCase. N=2 pushes, sub rsp, 28h.
; ------------------------------------------------------------------------------
ClassifySourceFile PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rsi, rcx
    xor     rbx, rbx
@@scan_end:
    cmp     BYTE PTR [rsi + rbx], 0
    je      @@find_dot
    inc     rbx
    jmp     @@scan_end

@@find_dot:
    test    rbx, rbx
    jz      @@unknown
    dec     rbx
    cmp     BYTE PTR [rsi + rbx], '.'
    je      @@check_ext
    jmp     @@find_dot

@@check_ext:
    lea     rsi, [rsi + rbx]              ; rsi now points at extension (incl. dot)

    ; Compare extension against known source types
    ; .asm -> SRC_KIND_MASM
    mov     rcx, rsi
    lea     rdx, extAsm
    call    StrCompareIgnoreCase
    test    eax, eax
    jz      @@is_src_asm

    ; .cpp / .cc / .cxx -> SRC_KIND_CPP
    mov     rcx, rsi
    lea     rdx, extCpp
    call    StrCompareIgnoreCase
    test    eax, eax
    jz      @@is_src_cpp

    ; .c -> SRC_KIND_CPP
    mov     rcx, rsi
    lea     rdx, extC
    call    StrCompareIgnoreCase
    test    eax, eax
    jz      @@is_src_cpp

    ; .h / .hpp / .hxx -> SRC_KIND_HEADER
    mov     rcx, rsi
    lea     rdx, extH
    call    StrCompareIgnoreCase
    test    eax, eax
    jz      @@is_src_header

    ; .txt -> SRC_KIND_TEXT
    mov     rcx, rsi
    lea     rdx, extTxt
    call    StrCompareIgnoreCase
    test    eax, eax
    jz      @@is_src_text

    ; .inc -> SRC_KIND_HEADER
    mov     rcx, rsi
    lea     rdx, extInc
    call    StrCompareIgnoreCase
    test    eax, eax
    jz      @@is_src_header

@@unknown:
    xor     eax, eax
    jmp     @@exit
@@is_src_asm:
    mov     eax, SRC_KIND_MASM
    jmp     @@exit
@@is_src_cpp:
    mov     eax, SRC_KIND_CPP
    jmp     @@exit
@@is_src_header:
    mov     eax, SRC_KIND_HEADER
    jmp     @@exit
@@is_src_text:
    mov     eax, SRC_KIND_TEXT
    jmp     @@exit
@@exit:
    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
ClassifySourceFile ENDP

; ------------------------------------------------------------------------------
; InternLexiconStr: RCX = pCtx, RDX = pBytes, R8D = byteLen -> EAX = lex_offset or -1
; Leaf: no calls
; ------------------------------------------------------------------------------
InternLexiconStr PROC FRAME
    .ENDPROLOG
    mov     r9d, [rcx].GENESIS_CTX.lexicon_used
    mov     r10d, r9d
    add     r10d, r8d
    inc     r10d                    ; +1 for NUL terminator
    cmp     r10d, [rcx].GENESIS_CTX.cap_lexicon
    jae   @@full
    mov     r11, [rcx].GENESIS_CTX.pLexicon
    mov     rsi, rdx                ; preserve source pointer across byte copies
    add     r11, r9
    xor     eax, eax
@@copy:
    cmp     eax, r8d
    jae   @@nul
    mov     dl, BYTE PTR [rsi + rax]
    mov     BYTE PTR [r11 + rax], dl
    inc     eax
    jmp     @@copy
@@nul:
    mov     BYTE PTR [r11 + r8], 0
    mov     [rcx].GENESIS_CTX.lexicon_used, r10d
    mov     eax, r9d
    ret
@@full:
    mov     eax, -1
    ret
InternLexiconStr ENDP

; ------------------------------------------------------------------------------
; InternConcept: RCX = pCtx, RDX = pTok, R8D = tokLen, R9W = kind -> EAX = concept_id or -1
; Calls Fnv1a64Hash. N=6 pushes, sub rsp, 28h.
; ------------------------------------------------------------------------------
InternConcept PROC FRAME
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
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx                ; pCtx
    mov     rsi, rdx                ; pTok
    mov     r12d, r8d               ; tokLen
    movzx   r13, r9w                ; kind

    ; Compute FNV-1a hash of token
    mov     rcx, rsi
    mov     rdx, r12
    call    Fnv1a64Hash
    mov     r14, rax                ; r14 = hash64

    ; Open-addressed hash table probe
    mov     rdi, [rbx].GENESIS_CTX.pConceptHashTab
    mov     ecx, [rbx].GENESIS_CTX.hash_cap
    dec     ecx                     ; mask
    mov     edx, r14d
    and     edx, ecx                ; initial bucket index

@@probe:
    mov     eax, DWORD PTR [rdi + rdx*4]
    cmp     eax, 0FFFFFFFFh
    je    @@insert_new

    ; Collision check: compare hash64 + exact bytes
    mov     r8, [rbx].GENESIS_CTX.pConcepts
    imul    r9, rax, SIZEOF CONCEPT_REC
    add     r8, r9
    cmp     QWORD PTR [r8].CONCEPT_REC.hash64, r14
    jne   @@next_bucket
    movzx   edx, [r8].CONCEPT_REC.lex_len
    cmp     dx, r12w
    jne   @@next_bucket

    ; Compare exact bytes in lexicon
    push  rcx
    push  r8
    mov   ecx, DWORD PTR [r8 + 8]
    add   rcx, [rbx].GENESIS_CTX.pLexicon
    xor   edx, edx
@@cmp_bytes:
    cmp   edx, r12d
    jae   @@matched_existing
    mov   al, BYTE PTR [rcx + rdx]
    cmp   al, BYTE PTR [rsi + rdx]
    jne   @@mismatch_bytes
    inc   edx
    jmp   @@cmp_bytes
@@matched_existing:
    pop   r8
    pop   rcx
    ; Increment saturation frequency
    movzx eax, [r8].CONCEPT_REC.freq_sat
    cmp   ax, 0FFFFh
    jae   @@ret_existing
    inc   ax
    mov   [r8].CONCEPT_REC.freq_sat, ax
@@ret_existing:
    mov   eax, [r8].CONCEPT_REC.concept_id
    jmp   @@done
@@mismatch_bytes:
    pop   r8
    pop   rcx
@@next_bucket:
    inc   edx
    and   edx, ecx
    jmp   @@probe

@@insert_new:
    mov     eax, [rbx].GENESIS_CTX.concept_count
    cmp     eax, [rbx].GENESIS_CTX.cap_concepts
    jae   @@cap_err

    ; Intern token string in lexicon
    push  rcx                       ; save bucket index
    mov   rcx, rbx
    mov   rdx, rsi
    mov   r8d, r12d
    call  InternLexiconStr
    pop   rcx                       ; restore bucket index
    cmp   eax, -1
    je    @@cap_err

    mov     edx, [rbx].GENESIS_CTX.concept_count
    mov     DWORD PTR [rdi + rdx*4], edx   ; bind bucket -> concept_id

    imul    r8, rdx, SIZEOF CONCEPT_REC
    add     r8, [rbx].GENESIS_CTX.pConcepts
    mov     [r8].CONCEPT_REC.concept_id, edx
    mov     [r8].CONCEPT_REC.kind, r13w
    mov     [r8].CONCEPT_REC.flags, 0
    mov     [r8].CONCEPT_REC.lex_offset, eax
    mov     [r8].CONCEPT_REC.lex_len, r12w
    mov     [r8].CONCEPT_REC.freq_sat, 1
    mov     [r8].CONCEPT_REC.hash64, r14
    mov     [r8].CONCEPT_REC.first_prov_id, -1
    mov     [r8].CONCEPT_REC.reserved0, 0
    inc     [rbx].GENESIS_CTX.concept_count
    mov     eax, edx
    jmp   @@done

@@cap_err:
    mov     eax, -1
@@done:
    add     rsp, 28h
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
InternConcept ENDP

; ------------------------------------------------------------------------------
; RecordTriple: RCX = pCtx, EDX = subj_id, R8W = rel_type, R9D = obj_id -> EAX = 0 ok
; Leaf: no calls
; ------------------------------------------------------------------------------
RecordTriple PROC FRAME
    .ENDPROLOG
    mov     eax, [rcx].GENESIS_CTX.triple_count
    cmp     eax, [rcx].GENESIS_CTX.cap_triples
    jae   @@full

    imul    r10, rax, SIZEOF TRIPLE_REC
    add     r10, [rcx].GENESIS_CTX.pTriples
    mov     [r10].TRIPLE_REC.subj_id, edx
    mov     [r10].TRIPLE_REC.rel_type, r8w
    mov     [r10].TRIPLE_REC.flags, 1
    mov     [r10].TRIPLE_REC.obj_id, r9d
    mov     [r10].TRIPLE_REC.prov_id, -1
    inc     [rcx].GENESIS_CTX.triple_count
    mov     [rcx].GENESIS_CTX.csr_dirty, 1
    xor     eax, eax
    ret
@@full:
    mov     eax, GEN_ERR_CAPACITY
    ret
RecordTriple ENDP

; ------------------------------------------------------------------------------
; EmitSentenceRelations: RCX = pCtx, RDX = pSentCtx -> EAX = 0 ok
; Calls RecordTriple. N=5 pushes, sub rsp, 30h.
; ------------------------------------------------------------------------------
EmitSentenceRelations PROC FRAME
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
    sub     rsp, 30h
    .ALLOCSTACK 30h
    .ENDPROLOG

    mov     rbx, rcx                ; pCtx
    mov     rsi, rdx                ; pSentCtx
    mov     r12d, [rsi].SENTENCE_CTX.count
    cmp     r12d, 2
    jl    @@done

    ; Emit REL_TRANSITION between consecutive tokens
    xor     edi, edi                ; i = 0
@@seq_loop:
    mov     eax, edi
    inc     eax
    cmp     eax, r12d
    jge   @@semantic_pass

    ; Transition slot[i] -> slot[i+1]
    imul  r8, rdi, SIZEOF SENTENCE_SLOT
    lea   r8, [rsi + r8 + SIZEOF SENTENCE_CTX - (SENTENCE_WINDOW_CAP * SIZEOF SENTENCE_SLOT)]
    mov   edx, [r8].SENTENCE_SLOT.concept_id
    mov   r9d, [r8 + SIZEOF SENTENCE_SLOT].SENTENCE_SLOT.concept_id
    mov   rcx, rbx
    mov   r8w, REL_TRANSITION
    mov   eax, [rsi].SENTENCE_CTX.prov_id
    call  RecordTriple
    inc   edi
    jmp   @@seq_loop

@@semantic_pass:
    ; Extract subject-predicate-object triples where middle token is a relation keyword
    cmp     r12d, 3
    jl    @@done
    xor     edi, edi
@@tri_loop:
    mov     eax, edi
    add     eax, 2
    cmp     eax, r12d
    jge   @@done

    imul  r8, rdi, SIZEOF SENTENCE_SLOT
    lea   r8, [rsi + r8 + SIZEOF SENTENCE_CTX - (SENTENCE_WINDOW_CAP * SIZEOF SENTENCE_SLOT)]
    movzx   r13d, WORD PTR [r8 + SIZEOF SENTENCE_SLOT + 4]
    test  r13d, r13d
    jz    @@next_tri

    ; Check if slot[i+2] is "not" (negation overrides)
    cmp   r12d, 4
    jl    @@emit_sem
    mov   eax, edi
    add   eax, 3
    cmp   eax, r12d
    jge   @@emit_sem

    movzx eax, [r8 + 2 * SIZEOF SENTENCE_SLOT].SENTENCE_SLOT.role_tag
    cmp   eax, REL_CONTRADICTS
    jne   @@emit_sem

    ; Negated: S not O -> (S, REL_CONTRADICTS, O)
    mov   rcx, rbx
    mov   edx, [r8].SENTENCE_SLOT.concept_id
    mov   r9d, [r8 + 3 * SIZEOF SENTENCE_SLOT].SENTENCE_SLOT.concept_id
    mov   r8w, REL_CONTRADICTS
    mov   eax, [rsi].SENTENCE_CTX.prov_id
    call  RecordTriple
    jmp   @@next_tri

@@emit_sem:
    mov   rcx, rbx
    mov   edx, [r8].SENTENCE_SLOT.concept_id
    mov   r9d, [r8 + 2 * SIZEOF SENTENCE_SLOT].SENTENCE_SLOT.concept_id
    mov   r8w, r13w
    mov   eax, [rsi].SENTENCE_CTX.prov_id
    call  RecordTriple

@@next_tri:
    inc   edi
    jmp   @@tri_loop

@@done:
    add     rsp, 30h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
EmitSentenceRelations ENDP

; ------------------------------------------------------------------------------
; DigestBuffer: RCX = pCtx, RDX = pBuf, R8 = byteLen, R9D = prov_id -> EAX = 0 ok
; Tokenizes UTF-8 text, interns concepts, emits typed relations.
; Calls EmitSentenceRelations, InternConcept.
; N=6 pushes, sub rsp, 1096h (SENTENCE_CTX 1040B + 56B scratch/shadow).
; ------------------------------------------------------------------------------
DigestBuffer PROC FRAME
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
    sub     rsp, 1088h
    .ALLOCSTACK 1088h
    .ENDPROLOG

    mov     rbx, rcx                ; pCtx
    mov     rsi, rdx                ; pBuf
    mov     r12, r8                 ; byteLen
    mov     r13d, r9d               ; prov_id

    lea     rdi, [rsp + 32]         ; local SENTENCE_CTX (1040 bytes at [rsp+32])
    mov     [rdi].SENTENCE_CTX.count, 0
    mov     [rdi].SENTENCE_CTX.prov_id, r13d
    mov     [rdi].SENTENCE_CTX.line_number, 1

    xor     r13, r13                ; cursor pos
@@scan_loop:
    cmp     r13, r12
    jae   @@flush_end

    movzx eax, BYTE PTR [rsi + r13]
    cmp   al, 10                    ; newline -> sentence end
    je    @@flush_sentence
    cmp   al, '.'                   ; sentence end
    je    @@flush_sentence
    cmp   al, ';'                   ; sentence end
    je    @@flush_sentence

    ; Identifier char: [A-Za-z0-9_.-]
    cmp   al, '_'
    je    @@start_tok
    cmp   al, '0'
    jb    @@skip_char
    cmp   al, '9'
    jbe   @@start_tok
    cmp   al, 'A'
    jb    @@skip_char
    cmp   al, 'Z'
    jbe   @@start_tok
    cmp   al, 'a'
    jb    @@skip_char
    cmp   al, 'z'
    jbe   @@start_tok
    cmp   al, '-'
    je    @@start_tok
@@skip_char:
    inc   r13
    jmp   @@scan_loop

@@flush_sentence:
    cmp   [rdi].SENTENCE_CTX.count, 0
    je    @@advance_flush
    mov   rcx, rbx
    mov   rdx, rdi
    mov   rcx, [rbx].GENESIS_CTX.hStdOut
    lea   rdx, szMkEmitBegin
    call  PrintA
    mov   rcx, rbx
    mov   rdx, rdi
    call  EmitSentenceRelations
    mov   rcx, [rbx].GENESIS_CTX.hStdOut
    lea   rdx, szMkEmitDone
    call  PrintA
    mov   [rdi].SENTENCE_CTX.count, 0
@@advance_flush:
    inc   r13
    jmp   @@scan_loop

@@start_tok:
    mov   rcx, [rbx].GENESIS_CTX.hStdOut
    lea   rdx, szMkTokenStart
    call  PrintA
    mov   r14, r13                  ; token start offset
@@tok_end:
    inc   r13
    cmp   r13, r12
    jae   @@got_tok
    movzx eax, BYTE PTR [rsi + r13]
    cmp   al, '_'
    je    @@tok_end
    cmp   al, '0'
    jb    @@got_tok
    cmp   al, '9'
    jbe   @@tok_end
    cmp   al, 'A'
    jb    @@got_tok
    cmp   al, 'Z'
    jbe   @@tok_end
    cmp   al, 'a'
    jb    @@got_tok
    cmp   al, 'z'
    jbe   @@tok_end
    cmp   al, '-'
    je    @@tok_end
@@got_tok:
    mov   r8, r13
    sub   r8, r14                   ; token length
    cmp   r8, 64
    jbe   @@tok_len_ok
    mov   r8, 64
@@tok_len_ok:
    lea   rdx, [rsi + r14]          ; pTok

    ; Classify relation/role tag by matching keywords
    xor   r10d, r10d                ; default role_tag = 0

    push  rdx
    push  r8
    mov   rcx, rdx
    mov   rdx, r8
    lea   r8, kwIs
    call  TokenEqualsKeyword
    test  eax, eax
    jz    @@chk_has
    mov   r10d, REL_IS_A
    jmp   @@role_done

@@chk_has:
    mov   rcx, [rsp + 8]
    mov   rdx, [rsp]
    lea   r8, kwHas
    call  TokenEqualsKeyword
    test  eax, eax
    jz    @@chk_causes
    mov   r10d, REL_HAS_PART
    jmp   @@role_done

@@chk_causes:
    mov   rcx, [rsp + 8]
    mov   rdx, [rsp]
    lea   r8, kwCauses
    call  TokenEqualsKeyword
    test  eax, eax
    jz    @@chk_not
    mov   r10d, REL_CAUSES
    jmp   @@role_done

@@chk_not:
    mov   rcx, [rsp + 8]
    mov   rdx, [rsp]
    lea   r8, kwNot
    call  TokenEqualsKeyword
    test  eax, eax
    jz    @@chk_call
    mov   r10d, REL_CONTRADICTS
    jmp   @@role_done

@@chk_call:
    mov   rcx, [rsp + 8]
    mov   rdx, [rsp]
    lea   r8, kwCall
    call  TokenEqualsKeyword
    test  eax, eax
    jz    @@role_done
    mov   r10d, REL_CALLS
@@role_done:
    pop   r8
    pop   rdx

    ; Intern the concept token
    sub   rsp, 10h                 ; preserve alignment and role tag
    mov   QWORD PTR [rsp], r10
    mov   rcx, rbx
    mov   r9w, CONCEPT_KIND_TERM
    call  InternConcept
    mov   r10, QWORD PTR [rsp]
    add   rsp, 10h
    mov   rcx, [rbx].GENESIS_CTX.hStdOut
    lea   rdx, szMkTokenDone
    call  PrintA

    cmp   eax, -1
    je    @@scan_loop

    ; Append concept to SENTENCE_CTX.slots
    mov   ecx, [rdi].SENTENCE_CTX.count
    imul  r9, rcx, SIZEOF SENTENCE_SLOT
    lea   r9, [rdi + r9 + SIZEOF SENTENCE_CTX - (SENTENCE_WINDOW_CAP * SIZEOF SENTENCE_SLOT)]
    mov   [r9].SENTENCE_SLOT.concept_id, eax
    mov   [r9].SENTENCE_SLOT.role_tag, r10w
    inc   ecx
    mov   [rdi].SENTENCE_CTX.count, ecx

    cmp   ecx, SENTENCE_WINDOW_CAP
    jl    @@scan_loop
    ; Window full: emit relations and reset
    mov   rcx, rbx
    mov   rdx, rdi
    call  EmitSentenceRelations
    mov   [rdi].SENTENCE_CTX.count, 0
    jmp   @@scan_loop

@@flush_end:
    cmp   [rdi].SENTENCE_CTX.count, 0
    je    @@exit
    mov   rcx, rbx
    mov   rdx, rdi
    call  EmitSentenceRelations
@@exit:
    add     rsp, 1088h
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
DigestBuffer ENDP

; ------------------------------------------------------------------------------
; ComputeSha256: RCX = pData, RDX = byteLen, R8 = pOut32 -> EAX = 0 ok
; Full FIPS 180-4 SHA-256 implementation.
; N=7 pushes, sub rsp, 180h (H state 32B + block 64B + W schedule 256B).
; ------------------------------------------------------------------------------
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

    lea     rdi, sha_block_diag
    lea     rsi, [rsp+20h]
    mov     ecx, 8
    rep     movsq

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

    ; Bounded diagnostic record: round, W[t], K[t], T1.
    mov     eax, r14d
    imul    eax, 34h
    lea     r10, sha_round_trace
    add     r10, rax
    mov     DWORD PTR [r10+00h], r14d
    mov     r12d, DWORD PTR [rsp + 60h + r14*4]
    mov     DWORD PTR [r10+04h], r12d
    mov     r12d, DWORD PTR [rdi + r14*4]
    mov     DWORD PTR [r10+08h], r12d
    mov     DWORD PTR [r10+0Ch], r11d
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
    mov     eax, r14d
    imul    eax, 34h
    lea     r13, sha_round_trace
    add     r13, rax
    mov     DWORD PTR [r13+10h], r12d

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

    ; Post-round working state a-h.
    mov     eax, r14d
    imul    eax, 34h
    lea     r13, sha_round_trace
    add     r13, rax
    mov     eax, DWORD PTR [rsp+160h]
    mov     DWORD PTR [r13+14h], eax
    mov     eax, DWORD PTR [rsp+164h]
    mov     DWORD PTR [r13+18h], eax
    mov     eax, DWORD PTR [rsp+168h]
    mov     DWORD PTR [r13+1Ch], eax
    mov     eax, DWORD PTR [rsp+16Ch]
    mov     DWORD PTR [r13+20h], eax
    mov     eax, DWORD PTR [rsp+170h]
    mov     DWORD PTR [r13+24h], eax
    mov     eax, DWORD PTR [rsp+174h]
    mov     DWORD PTR [r13+28h], eax
    mov     eax, DWORD PTR [rsp+178h]
    mov     DWORD PTR [r13+2Ch], eax
    mov     eax, DWORD PTR [rsp+17Ch]
    mov     DWORD PTR [r13+30h], eax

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

; ------------------------------------------------------------------------------
; IngestSingleFileW: RCX = pCtx, RDX = pPathW, R8W = srcKind -> EAX = status
; Reads file, computes SHA-256 provenance, interns path, digests content.
; Calls CreateFileW, SetFilePointerEx, VirtualAlloc, ReadFile, CloseHandle,
;   WideCharToMultiByte, InternLexiconStr, ComputeSha256, DigestBuffer, VirtualFree.
; N=6 pushes, sub rsp, 248h.
; ------------------------------------------------------------------------------
IngestSingleFileW PROC FRAME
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
    sub     rsp, 240h
    .ALLOCSTACK 240h
    .ENDPROLOG

    ; Stack layout:
    ; [rsp+00..rsp+1F]  shadow space (32 bytes)
    ; [rsp+20..rsp+27]  hFile
    ; [rsp+28..rsp+2F]  fileSize
    ; [rsp+30..rsp+37]  pFileBuf
    ; [rsp+38..rsp+3F]  BytesRead
    ; [rsp+40..rsp+23F] utf8Path buffer (512 bytes)

    mov     rbx, rcx                ; pCtx
    mov     rsi, rdx                ; pPathW
    mov     r14w, r8w               ; srcKind

    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkIngestOpen
    call    PrintA

    ; --- CreateFileW(pPathW, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
    ;                  FILE_ATTRIBUTE_NORMAL, NULL) ---
    mov     rcx, rsi
    mov     edx, GENERIC_READ
    mov     r8d, FILE_SHARE_READ
    xor     r9d, r9d
    mov     DWORD PTR [rsp + 20h], OPEN_EXISTING
    mov     DWORD PTR [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp + 30h], 0
    call    CreateFileW
    cmp     rax, INVALID_HANDLE_VALUE
    je    @@io_err
    mov     r13, rax                  ; preserve hFile across all API calls
    mov     QWORD PTR [rsp + 20h], rax   ; hFile

    ; --- GetFileSizeEx(hFile, &fileSize) ---
    mov     rcx, r13
    lea     rdx, [rsp + 28h]
    call    GetFileSizeEx
    test    eax, eax
    jz      @@io_err
    mov     r12, QWORD PTR [rsp + 28h]   ; fileSize
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkIngestSize
    call    PrintA
    test    r12, r12
    jz    @@close_ok

    ; GetFileSizeEx does not move the file pointer; it is already at offset 0.

    ; --- Allocate read buffer with VirtualAlloc ---
    xor     ecx, ecx                    ; lpAddress = NULL
    mov     rdx, r12                     ; dwSize
    mov     r8d, MEM_RESERVE or MEM_COMMIT
    mov     r9d, PAGE_READWRITE
    call    VirtualAlloc
    test    rax, rax
    jz    @@close_oom
    mov     r15, rax                      ; pFileBuf
    mov     QWORD PTR [rsp + 30h], rax

    ; --- ReadFile(hFile, pFileBuf, fileSize, &BytesRead, NULL) ---
    mov     rcx, r13
    mov     rdx, r15
    mov     r8d, r12d
    lea     r9, [rsp + 38h]
    mov     QWORD PTR [rsp + 20h], 0     ; lpOverlapped = NULL (5th arg)
    call    ReadFile
    test    eax, eax
    jz    @@free_io_err

    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkIngestRead
    call    PrintA

    mov     rcx, r13
    call    CloseHandle

    ; --- WideCharToMultiByte(CP_UTF8, 0, pPathW, -1, utf8Path, 512, NULL, NULL) ---
    mov     ecx, 65001                   ; CP_UTF8
    xor     edx, edx
    mov     r8, rsi                      ; pPathW
    mov     r9d, -1                      ; null-terminated
    lea     rax, [rsp + 40h]             ; utf8Path buffer
    mov     QWORD PTR [rsp + 20h], rax   ; lpMultiByteStr
    mov     DWORD PTR [rsp + 28h], 512   ; cbMultiByte
    mov     QWORD PTR [rsp + 30h], 0     ; lpDefaultChar
    mov     QWORD PTR [rsp + 38h], 0     ; lpUsedDefaultChar
    call    WideCharToMultiByte
    test    eax, eax
    jle   @@free_buf_err

    ; --- Diagnostic: UTF-8 conversion succeeded ---
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkUtf8Ok
    call    PrintA

    dec     eax                          ; exclude NUL terminator
    mov     edx, eax                     ; byteLen

    ; --- Intern UTF-8 path in lexicon ---
    mov     rcx, rbx                     ; pCtx
    lea     rdx, [rsp + 40h]             ; pUtf8Path
    mov     r8d, eax                     ; byteLen
    call    InternLexiconStr
    cmp     eax, -1
    je    @@free_buf_err

    ; --- Diagnostic: lexicon interned ---
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkLexOk
    call    PrintA

    mov     edi, eax                     ; path_lex_offset

    ; --- Compute SHA-256 of file content ---
    mov     rax, r15                      ; pFileBuf
    mov     rcx, rax                     ; pData
    mov     rdx, r12                    ; byteLen
    lea     r8, [rsp + 38h]              ; pSha256 output (reuse BytesRead slot)
    call    ComputeSha256
    test    eax, eax
    jnz   @@free_buf_err

    ; --- Record PROVENANCE_REC ---
    mov     eax, [rbx].GENESIS_CTX.prov_count
    cmp     eax, [rbx].GENESIS_CTX.cap_prov
    jae   @@free_buf_err

    imul    rcx, rax, SIZEOF PROVENANCE_REC
    add     rcx, [rbx].GENESIS_CTX.pProvenance
    mov     [rcx].PROVENANCE_REC.prov_id, eax
    mov     [rcx].PROVENANCE_REC.source_kind, r14w
    mov     [rcx].PROVENANCE_REC.attest_flags, 3
    mov     [rcx].PROVENANCE_REC.path_lex_offset, edi
    mov     [rcx].PROVENANCE_REC.path_lex_len, r12d
    mov     [rcx].PROVENANCE_REC.span_offset, 0
    mov     [rcx].PROVENANCE_REC.span_length, r12d
    mov     [rcx].PROVENANCE_REC.line_number, 1
    ; Copy SHA-256 from [rsp+38h] to prov.sha256
    cld
    lea     rsi, [rsp + 38h]
    lea     rdi, [rcx].PROVENANCE_REC.sha256
    mov     rcx, 4
    rep     movsd
    inc     [rbx].GENESIS_CTX.prov_count

    mov     r9d, [rbx].GENESIS_CTX.prov_count
    dec     r9d                          ; prov_id just recorded

    ; --- Digest file content buffer ---
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkIngestDigest
    call    PrintA
    mov     rcx, rbx                     ; pCtx
    mov     rdx, r15                      ; pFileBuf
    mov     r8, r12                      ; byteLen
    call    DigestBuffer

    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    lea     rdx, szMkIngestReturn
    call    PrintA

    ; --- Free read buffer ---
    mov     rcx, r15
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree

    xor     eax, eax
    jmp   @@ret

@@close_ok:
    mov     rcx, r13
    call    CloseHandle
    xor     eax, eax
    jmp   @@ret

@@close_oom:
    mov     rcx, r13
    call    CloseHandle
    mov     eax, GEN_ERR_OOM
    jmp   @@ret

@@free_io_err:
    mov     rcx, r13
    call    CloseHandle
@@free_buf_err:
    mov     rcx, r15
    xor     edx, edx
    mov     r8d, MEM_RELEASE
    call    VirtualFree
@@io_err:
    mov     eax, GEN_ERR_IO

@@ret:
    add     rsp, 240h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
IngestSingleFileW ENDP

; ------------------------------------------------------------------------------
; Genesis_LearnText: RCX = pCtx, RDX = pPathW -> EAX = status
; Calls IngestSingleFileW. N=0 pushes, sub rsp, 28h.
; ------------------------------------------------------------------------------
PUBLIC Genesis_LearnText
Genesis_LearnText PROC FRAME
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     r8w, SRC_KIND_TEXT
    call    IngestSingleFileW

    add     rsp, 28h
    ret
Genesis_LearnText ENDP

; ------------------------------------------------------------------------------
; Genesis_LearnSource: RCX = pCtx, RDX = pPathW -> EAX = status
; Supports single file or recursive directory traversal.
; Calls IngestSingleFileW, FindFirstFileW, FindNextFileW, FindClose, ClassifySourceFile.
; N=4 pushes, sub rsp, 936h.
; ------------------------------------------------------------------------------
PUBLIC Genesis_LearnSource
Genesis_LearnSource PROC FRAME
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
    sub     rsp, 0680h
    .ALLOCSTACK 0680h
    .ENDPROLOG

    ; Stack layout:
    ; [rsp+00..rsp+1F]  shadow space
    ; [rsp+20..rsp+23F] WIN32_FIND_DATAW (592 bytes)
    ; [rsp+240..rsp+43F] search pattern buffer (512 bytes)
    ; [rsp+440..rsp+63F] child path buffer (512 bytes)

    mov     rbx, rcx                ; pCtx
    mov     rsi, rdx                ; pPathW
    mov     r12d, 0                 ; recursion depth

    ; --- Try ingesting directly as a file ---
    mov     rcx, rbx
    mov     rdx, rsi
    mov     r8w, SRC_KIND_MASM
    call    IngestSingleFileW
    test    eax, eax
    jz    @@ok                    ; File ingested successfully

    ; --- Not a file, try as directory ---
    ; Build search pattern: path + "\*"
    lea     rdi, [rsp + 240h]      ; searchPattern buffer
    xor     rcx, rcx
@@copy_dir:
    mov     ax, WORD PTR [rsi + rcx*2]
    test    ax, ax
    jz    @@append_star
    mov     WORD PTR [rdi + rcx*2], ax
    inc     rcx
    cmp     rcx, 250
    jl    @@copy_dir
@@append_star:
    mov     WORD PTR [rdi + rcx*2], '\'
    mov     WORD PTR [rdi + rcx*2 + 2], '*'
    mov     WORD PTR [rdi + rcx*2 + 4], 0

    ; --- FindFirstFileW(searchPattern, &findData) ---
    mov     rcx, rdi                ; lpFileName
    lea     rdx, [rsp + 20h]        ; lpFindFileData
    call    FindFirstFileW
    cmp     rax, INVALID_HANDLE_VALUE
    je    @@ok                    ; No files, not an error

    mov     r13, rax              ; hFind

@@find_loop:
    ; --- Skip "." and ".." ---
    lea     rcx, [rsp + 20h + 44]   ; cFileName offset in WIN32_FIND_DATAW
    lea     rdx, [rsp + 440h]       ; temporary "." string
    mov     WORD PTR [rsp + 440h], '.'
    mov     WORD PTR [rsp + 440h + 2], 0
    call    StrCompareIgnoreCase
    test    eax, eax
    jz    @@next_file

    lea     rcx, [rsp + 20h + 44]
    lea     rdx, [rsp + 448h]       ; temporary ".." string
    mov     WORD PTR [rsp + 448h], '.'
    mov     WORD PTR [rsp + 448h + 2], '.'
    mov     WORD PTR [rsp + 448h + 4], 0
    call    StrCompareIgnoreCase
    test    eax, eax
    jz    @@next_file

    ; --- Build child full path: path + "\\" + filename ---
    lea     rdi, [rsp + 640h]       ; childPath buffer
    xor     rcx, rcx
@@cp_base:
    mov     al, BYTE PTR [rsi + rcx*2]
    test    al, al
    jz    @@add_sep
    mov     WORD PTR [rdi + rcx*2], ax
    inc     rcx
    cmp     rcx, 250
    jae   @@close_find_err
    jmp   @@cp_base
@@add_sep:
    mov     WORD PTR [rdi + rcx*2], '\\'
    inc     rcx
    lea     rdx, [rsp + 20h + 44]   ; cFileName
    xor     r8, r8
@@cp_name:
    mov     al, BYTE PTR [rdx + r8*2]
    mov     WORD PTR [rdi + rcx*2], ax
    inc     rcx
    inc     r8
    test    al, al
    jnz   @@cp_name

    ; --- Check if directory ---
    mov     eax, DWORD PTR [rsp + 20h]   ; dwFileAttributes
    test    eax, FILE_ATTRIBUTE_DIRECTORY
    jz    @@handle_file

    ; --- Recurse into subdirectory ---
    mov     rcx, rbx
    lea     rdx, [rsp + 640h]
    mov     r8d, r12d
    inc     r8d
    call    Genesis_LearnSource
    test    eax, eax
    jnz   @@close_find_err
    jmp   @@next_file

@@handle_file:
    ; --- Classify and ingest single file ---
    lea     rcx, [rsp + 640h]
    call    ClassifySourceFile
    test    eax, eax
    jz    @@next_file

    mov     r8d, eax
    mov     rcx, rbx
    lea     rdx, [rsp + 640h]
    call    IngestSingleFileW
    test    eax, eax
    jnz   @@close_find_err

@@next_file:
    ; --- FindNextFileW(hFind, &findData) ---
    mov     rcx, r13
    lea     rdx, [rsp + 20h]
    call    FindNextFileW
    test    eax, eax
    jnz   @@find_loop

    mov     rcx, r13
    call    FindClose
    jmp   @@ok

@@close_find_err:
    mov     rcx, r13
    call    FindClose
    jmp   @@ok

@@ok:
    xor     eax, eax
    add     rsp, 680h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_LearnSource ENDP

END

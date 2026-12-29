INCLUDE genesis_g19.inc

PUBLIC Genesis_QueryResponse
PUBLIC Genesis_ResponseBytes

QR_BYTES        EQU 32

QR_STRUCT       EQU 0
QR_STATUS       EQU 4
QR_TEXT         EQU 8
QR_CAPACITY     EQU 16
QR_WRITTEN      EQU 20
QR_EVIDENCE     EQU 24
QR_FLAGS        EQU 28

QR_OK           EQU 1
QR_ABSTAIN      EQU 2
QR_INVALID      EQU -1
QR_SMALL        EQU -2
QR_GRAPH        EQU -3
QR_LIMIT        EQU -4

QR_GRAPH_ONLY   EQU 1

QR_MAX_QUERY    EQU 512
QR_MAX_TOKEN    EQU 63
QR_MAX_OUTPUT   EQU 65536
QR_MAX_PROBES   EQU 4096
QR_MAX_QUEUE    EQU 64
QR_MAX_EDGES    EQU 256

; Stack locals.

QL_EMITTED      EQU 20h
QL_HEAD         EQU 24h
QL_TAIL         EQU 28h
QL_EDGE         EQU 2Ch
QL_END          EQU 30h
QL_SOURCE       EQU 34h
QL_DEPTH        EQU 38h
QL_DEST         EQU 3Ch
QL_REL          EQU 40h
QL_BUDGET       EQU 44h
QL_EVIDENCE     EQU 48h
QL_BUCKET       EQU 4Ch

QL_TOKEN        EQU 50h
QL_QUEUE        EQU 90h

QR_FRAME        EQU 190h
QR_PUSHES       EQU 7

.ERRNZ ((QR_PUSHES*8+QR_FRAME) AND 0Fh)-8
.ERRNZ QL_QUEUE+QR_MAX_QUEUE*4-QR_FRAME

.const

qr_prefix db "what is "

qr_header db "Learned graph (stored relations):",10
qr_header_len EQU $-qr_header

qr_sep1 db " --"
qr_sep1_len EQU $-qr_sep1

qr_sep2 db "--> "
qr_sep2_len EQU $-qr_sep2

qr_newline db 10

qr_unknown db "Insufficient learned knowledge for this query."
qr_unknown_len EQU $-qr_unknown

qr_r0 db "unspecified",0
qr_r1 db "transition",0
qr_r2 db "is-a",0
qr_r3 db "has-part",0
qr_r4 db "causes",0
qr_r5 db "requires",0
qr_r6 db "defines",0
qr_r7 db "calls",0
qr_r8 db "references",0
qr_r9 db "contradicts",0

ALIGN 8

qr_relations LABEL QWORD
    dq OFFSET qr_r0
    dq OFFSET qr_r1
    dq OFFSET qr_r2
    dq OFFSET qr_r3
    dq OFFSET qr_r4
    dq OFFSET qr_r5
    dq OFFSET qr_r6
    dq OFFSET qr_r7
    dq OFFSET qr_r8
    dq OFFSET qr_r9

.code

; ============================================================
; Exact ABI descriptor size.
; ============================================================

Genesis_ResponseBytes PROC
    mov eax, QR_BYTES
    ret
Genesis_ResponseBytes ENDP

; ============================================================
; Bounded append.
;
; RCX = source
; EDX = byte length
; R8  = destination
; R9D = remaining capacity, including NUL
;
; EAX = bytes appended, or -1.
;
; No writes on insufficient capacity.
; ============================================================

qr_append PROC

    cmp r9d, edx
    jbe qra_bad

    xor r10d, r10d

qra_copy:

    cmp r10d, edx
    jae qra_done

    mov al, BYTE PTR [rcx+r10]
    mov BYTE PTR [r8+r10], al

    inc r10d
    jmp qra_copy

qra_done:

    mov BYTE PTR [r8+r10], 0
    mov eax, edx
    ret

qra_bad:

    mov eax, -1
    ret

qr_append ENDP

; ============================================================
; Resolve a concept to a validated lexicon span.
;
; RCX = GENESIS_CTX
; EDX = concept ID
;
; RAX = lexicon pointer, or NULL
; EDX = byte length on success
; ============================================================

qr_span PROC

    cmp edx, [rcx].GENESIS_CTX.concept_count
    jae qrs_bad

    mov eax, edx
    shl rax, 5

    add rax, [rcx].GENESIS_CTX.pConcepts

    cmp DWORD PTR [rax].CONCEPT_REC.concept_id, edx
    jne qrs_bad

    mov r9d, [rax].CONCEPT_REC.lex_offset

    movzx edx, WORD PTR [rax].CONCEPT_REC.lex_len

    test edx, edx
    jz qrs_bad

    mov r8d, [rcx].GENESIS_CTX.lexicon_used

    cmp r9d, r8d
    jae qrs_bad

    sub r8d, r9d

    ; Require room for the complete span and terminating NUL.

    cmp edx, r8d
    jae qrs_bad

    mov rax, [rcx].GENESIS_CTX.pLexicon
    add rax, r9

    cmp BYTE PTR [rax+rdx], 0
    jne qrs_bad

    xor r10d, r10d

qrs_scan:

    cmp r10d, edx
    jae qrs_done

    cmp BYTE PTR [rax+r10], 0
    je qrs_bad

    inc r10d
    jmp qrs_scan

qrs_done:

    ret

qrs_bad:

    xor eax, eax
    xor edx, edx
    ret

qr_span ENDP

; ============================================================
; Append RCX/EDX span to current output.
;
; RDI  = output base
; R13D = total capacity
; R14D = bytes written
; ============================================================

QR_APPEND MACRO

    lea r8, [rdi+r14]

    mov r9d, r13d
    sub r9d, r14d

    call qr_append

    cmp eax, -1
    je qr_small

    add r14d, eax

ENDM

; ============================================================
; Genesis_QueryResponse
;
; RCX = Genesis context
; RDX = UTF-16 query
; R8D = query length in code units
; R9  = response descriptor
;
; Supported query grammar:
;   subject
;   subject?
;   What is subject?
;
; Exact single-token concept identity.
; No arbitrary natural-language claims.
;
; Traversal:
;   Root outgoing relationships.
;   Outgoing relationships of unique first-hop neighbors.
;   No recursive expansion beyond two hops.
;
; Output describes stored relations, not proven conclusions.
; ============================================================

Genesis_QueryResponse PROC FRAME

    push rbx
    .pushreg rbx

    push rsi
    .pushreg rsi

    push rdi
    .pushreg rdi

    push r12
    .pushreg r12

    push r13
    .pushreg r13

    push r14
    .pushreg r14

    push r15
    .pushreg r15

    sub rsp, QR_FRAME
    .allocstack QR_FRAME
    .endprolog

    mov rbx, rcx
    mov r12, rdx
    mov r15d, r8d
    mov rsi, r9

    ; --------------------------------------------------------
    ; Validate response descriptor.
    ; --------------------------------------------------------

    test rsi, rsi
    jz qr_bad_descriptor

    cmp DWORD PTR [rsi+QR_STRUCT], QR_BYTES
    jne qr_bad_descriptor

    mov DWORD PTR [rsi+QR_STATUS], QR_INVALID
    mov DWORD PTR [rsi+QR_WRITTEN], 0
    mov DWORD PTR [rsi+QR_EVIDENCE], 0
    mov DWORD PTR [rsi+QR_FLAGS], 0

    mov rdi, QWORD PTR [rsi+QR_TEXT]
    mov r13d, DWORD PTR [rsi+QR_CAPACITY]

    test rdi, rdi
    jz qr_bad_descriptor

    test r13d, r13d
    jz qr_bad_descriptor

    mov BYTE PTR [rdi], 0

    cmp r13d, QR_MAX_OUTPUT
    ja qr_invalid

    xor r14d, r14d

    test rbx, rbx
    jz qr_invalid

    test r12, r12
    jz qr_invalid

    test r15d, r15d
    jz qr_invalid

    cmp r15d, QR_MAX_QUERY
    ja qr_invalid

    ; --------------------------------------------------------
    ; Validate context counts and required storage.
    ; --------------------------------------------------------

    cmp DWORD PTR [rbx].GENESIS_CTX.csr_dirty, 0
    jne qr_graph

    mov eax, [rbx].GENESIS_CTX.concept_count

    cmp eax, [rbx].GENESIS_CTX.cap_concepts
    ja qr_graph

    mov eax, [rbx].GENESIS_CTX.edge_count

    cmp eax, [rbx].GENESIS_CTX.cap_edges
    ja qr_graph

    mov eax, [rbx].GENESIS_CTX.lexicon_used

    cmp eax, [rbx].GENESIS_CTX.cap_lexicon
    ja qr_graph

    mov eax, [rbx].GENESIS_CTX.prov_count

    cmp eax, [rbx].GENESIS_CTX.cap_prov
    ja qr_graph

    cmp DWORD PTR [rbx].GENESIS_CTX.concept_count, 0
    je qr_abstain

    cmp QWORD PTR [rbx].GENESIS_CTX.pConcepts, 0
    je qr_graph

    cmp QWORD PTR [rbx].GENESIS_CTX.pRowPtr, 0
    je qr_graph

    cmp QWORD PTR [rbx].GENESIS_CTX.pEdges, 0
    je qr_graph

    cmp QWORD PTR [rbx].GENESIS_CTX.pLexicon, 0
    je qr_graph

    cmp QWORD PTR [rbx].GENESIS_CTX.pConceptHashTab, 0
    je qr_graph

    mov ecx, [rbx].GENESIS_CTX.hash_cap

    test ecx, ecx
    jz qr_graph

    lea eax, [ecx-1]

    test eax, ecx
    jnz qr_graph

    ; --------------------------------------------------------
    ; Trim outer ASCII spaces.
    ; --------------------------------------------------------

qr_trim_front:

    test r15d, r15d
    jz qr_abstain

    cmp WORD PTR [r12], ' '
    jne qr_trim_back

    add r12, 2
    dec r15d

    jmp qr_trim_front

qr_trim_back:

    test r15d, r15d
    jz qr_abstain

    cmp WORD PTR [r12+r15*2-2], ' '
    jne qr_trim_question

    dec r15d
    jmp qr_trim_back

qr_trim_question:

    cmp WORD PTR [r12+r15*2-2], '?'
    jne qr_prefix_check

    dec r15d

    test r15d, r15d
    jz qr_abstain

    ; --------------------------------------------------------
    ; Optional case-insensitive "what is " prefix.
    ; Subject itself retains exact learned case.
    ; --------------------------------------------------------

qr_prefix_check:

    cmp r15d, 8
    jbe qr_token_start

    lea r11, qr_prefix

    xor r10d, r10d

qr_prefix_loop:

    cmp r10d, 8
    jae qr_prefix_match

    movzx eax, WORD PTR [r12+r10*2]

    cmp eax, 127
    ja qr_token_start

    or al, 20h

    cmp al, BYTE PTR [r11+r10]
    jne qr_token_start

    inc r10d
    jmp qr_prefix_loop

qr_prefix_match:

    add r12, 16
    sub r15d, 8

    ; --------------------------------------------------------
    ; Convert supported subject token to ASCII.
    ; --------------------------------------------------------

qr_token_start:

    test r15d, r15d
    jz qr_abstain

    cmp r15d, QR_MAX_TOKEN
    ja qr_abstain

    xor r10d, r10d

qr_token_loop:

    cmp r10d, r15d
    jae qr_token_done

    movzx eax, WORD PTR [r12+r10*2]

    cmp eax, '0'
    jb qr_token_other

    cmp eax, '9'
    jbe qr_token_store

    cmp eax, 'A'
    jb qr_token_other

    cmp eax, 'Z'
    jbe qr_token_store

    cmp eax, 'a'
    jb qr_token_other

    cmp eax, 'z'
    jbe qr_token_store

qr_token_other:

    cmp eax, '_'
    jne qr_abstain

qr_token_store:

    mov BYTE PTR [rsp+r10+QL_TOKEN], al

    inc r10d
    jmp qr_token_loop

qr_token_done:

    mov BYTE PTR [rsp+r15+QL_TOKEN], 0

    ; --------------------------------------------------------
    ; Inline FNV-1a, identical to native learner.
    ; --------------------------------------------------------

    mov r12, 0CBF29CE484222325h
    mov r11, 00000100000001B3h

    xor r10d, r10d

qr_hash_loop:

    cmp r10d, r15d
    jae qr_hash_done

    movzx eax, BYTE PTR [rsp+r10+QL_TOKEN]

    xor r12, rax
    imul r12, r11

    inc r10d
    jmp qr_hash_loop

qr_hash_done:

    mov ecx, [rbx].GENESIS_CTX.hash_cap
    dec ecx

    mov eax, r12d
    and eax, ecx

    mov DWORD PTR [rsp+QL_BUCKET], eax

    mov DWORD PTR [rsp+QL_BUDGET], QR_MAX_PROBES

    ; --------------------------------------------------------
    ; Lookup-only bounded hash-table probe.
    ; --------------------------------------------------------

qr_probe:

    cmp DWORD PTR [rsp+QL_BUDGET], 0
    je qr_limit

    dec DWORD PTR [rsp+QL_BUDGET]

    mov eax, DWORD PTR [rsp+QL_BUCKET]

    mov r11, [rbx].GENESIS_CTX.pConceptHashTab

    mov edx, DWORD PTR [r11+rax*4]

    cmp edx, INVALID_ID
    je qr_abstain

    cmp edx, [rbx].GENESIS_CTX.concept_count
    jae qr_graph

    mov DWORD PTR [rsp+QL_DEST], edx

    mov eax, edx
    shl rax, 5

    add rax, [rbx].GENESIS_CTX.pConcepts

    cmp QWORD PTR [rax].CONCEPT_REC.hash64, r12
    jne qr_next_bucket

    movzx ecx, WORD PTR [rax].CONCEPT_REC.lex_len

    cmp ecx, r15d
    jne qr_next_bucket

    mov rcx, rbx
    mov edx, DWORD PTR [rsp+QL_DEST]

    call qr_span

    test rax, rax
    jz qr_graph

    xor r10d, r10d

qr_exact:

    cmp r10d, r15d
    jae qr_found

    mov dl, BYTE PTR [rax+r10]

    cmp dl, BYTE PTR [rsp+r10+QL_TOKEN]
    jne qr_next_bucket

    inc r10d
    jmp qr_exact

qr_next_bucket:

    mov eax, DWORD PTR [rsp+QL_BUCKET]
    inc eax

    mov ecx, [rbx].GENESIS_CTX.hash_cap
    dec ecx

    and eax, ecx

    mov DWORD PTR [rsp+QL_BUCKET], eax

    jmp qr_probe

    ; --------------------------------------------------------
    ; Initialize two-hop traversal.
    ; Queue contains root and unique first-hop nodes.
    ; --------------------------------------------------------

qr_found:

    mov eax, DWORD PTR [rsp+QL_DEST]

    mov DWORD PTR [rsp+QL_QUEUE], eax

    mov DWORD PTR [rsp+QL_HEAD], 0
    mov DWORD PTR [rsp+QL_TAIL], 1

    mov DWORD PTR [rsp+QL_BUDGET], QR_MAX_EDGES

    mov DWORD PTR [rsp+QL_EMITTED], 0
    mov DWORD PTR [rsp+QL_EVIDENCE], 0

    lea rcx, qr_header
    mov edx, qr_header_len

    QR_APPEND

qr_node:

    mov eax, DWORD PTR [rsp+QL_HEAD]

    cmp eax, DWORD PTR [rsp+QL_TAIL]
    jae qr_complete

    ; Index zero is the root.
    ; All subsequently queued nodes are first-hop nodes.

    mov DWORD PTR [rsp+QL_DEPTH], eax

    mov edx, DWORD PTR [rsp+rax*4+QL_QUEUE]

    mov DWORD PTR [rsp+QL_SOURCE], edx

    inc DWORD PTR [rsp+QL_HEAD]

    cmp edx, [rbx].GENESIS_CTX.concept_count
    jae qr_graph

    mov r11, [rbx].GENESIS_CTX.pRowPtr

    mov eax, DWORD PTR [r11+rdx*4]
    mov ecx, DWORD PTR [r11+rdx*4+4]

    cmp eax, ecx
    ja qr_graph

    cmp ecx, [rbx].GENESIS_CTX.edge_count
    ja qr_graph

    mov DWORD PTR [rsp+QL_EDGE], eax
    mov DWORD PTR [rsp+QL_END], ecx

qr_edge_loop:

    mov eax, DWORD PTR [rsp+QL_EDGE]

    cmp eax, DWORD PTR [rsp+QL_END]
    jae qr_node

    cmp DWORD PTR [rsp+QL_BUDGET], 0
    je qr_limit

    dec DWORD PTR [rsp+QL_BUDGET]

    imul rax, rax, SIZEOF CSR_EDGE

    add rax, [rbx].GENESIS_CTX.pEdges

    mov edx, [rax].CSR_EDGE.dst_concept_id

    cmp edx, [rbx].GENESIS_CTX.concept_count
    jae qr_graph

    mov DWORD PTR [rsp+QL_DEST], edx

    movzx ecx, WORD PTR [rax].CSR_EDGE.rel_type

    cmp ecx, REL_CONTRADICTS
    ja qr_graph

    mov DWORD PTR [rsp+QL_REL], ecx

    mov ecx, [rax].CSR_EDGE.prov_id

    cmp ecx, INVALID_ID
    je qr_queue_check

    cmp ecx, [rbx].GENESIS_CTX.prov_count
    jae qr_graph

    inc DWORD PTR [rsp+QL_EVIDENCE]

    ; --------------------------------------------------------
    ; Queue unique first-hop nodes only.
    ; --------------------------------------------------------

qr_queue_check:

    cmp DWORD PTR [rsp+QL_DEPTH], 0
    jne qr_emit

    xor ecx, ecx

qr_queue_scan:

    cmp ecx, DWORD PTR [rsp+QL_TAIL]
    jae qr_enqueue

    cmp edx, DWORD PTR [rsp+rcx*4+QL_QUEUE]
    je qr_emit

    inc ecx
    jmp qr_queue_scan

qr_enqueue:

    cmp ecx, QR_MAX_QUEUE
    jae qr_limit

    mov DWORD PTR [rsp+rcx*4+QL_QUEUE], edx

    inc DWORD PTR [rsp+QL_TAIL]

    ; --------------------------------------------------------
    ; Emit actual stored relationship.
    ; Source --relation--> destination
    ; --------------------------------------------------------

qr_emit:

    mov rcx, rbx
    mov edx, DWORD PTR [rsp+QL_SOURCE]

    call qr_span

    test rax, rax
    jz qr_graph

    mov rcx, rax

    QR_APPEND

    lea rcx, qr_sep1
    mov edx, qr_sep1_len

    QR_APPEND

    mov eax, DWORD PTR [rsp+QL_REL]

    lea r11, qr_relations
    mov rcx, QWORD PTR [r11+rax*8]

    xor edx, edx

qr_relation_len:

    cmp BYTE PTR [rcx+rdx], 0
    je qr_relation_ready

    inc edx
    jmp qr_relation_len

qr_relation_ready:

    QR_APPEND

    lea rcx, qr_sep2
    mov edx, qr_sep2_len

    QR_APPEND

    mov rcx, rbx
    mov edx, DWORD PTR [rsp+QL_DEST]

    call qr_span

    test rax, rax
    jz qr_graph

    mov rcx, rax

    QR_APPEND

    lea rcx, qr_newline
    mov edx, 1

    QR_APPEND

    inc DWORD PTR [rsp+QL_EMITTED]

    inc DWORD PTR [rsp+QL_EDGE]

    jmp qr_edge_loop

    ; --------------------------------------------------------
    ; Completion.
    ; --------------------------------------------------------

qr_complete:

    cmp DWORD PTR [rsp+QL_EMITTED], 0
    je qr_abstain

    mov eax, DWORD PTR [rsp+QL_EVIDENCE]

    mov DWORD PTR [rsi+QR_EVIDENCE], eax
    mov DWORD PTR [rsi+QR_FLAGS], QR_GRAPH_ONLY

    mov eax, QR_OK
    jmp qr_publish

qr_abstain:

    xor r14d, r14d

    lea rcx, qr_unknown
    mov edx, qr_unknown_len

    QR_APPEND

    mov DWORD PTR [rsi+QR_EVIDENCE], 0
    mov DWORD PTR [rsi+QR_FLAGS], 0

    mov eax, QR_ABSTAIN
    jmp qr_publish

qr_invalid:

    mov eax, QR_INVALID
    jmp qr_failure

qr_small:

    mov eax, QR_SMALL
    jmp qr_failure

qr_graph:

    mov eax, QR_GRAPH
    jmp qr_failure

qr_limit:

    mov eax, QR_LIMIT

qr_failure:

    ; No partial response is logically published.

    mov BYTE PTR [rdi], 0

    mov DWORD PTR [rsi+QR_WRITTEN], 0
    mov DWORD PTR [rsi+QR_EVIDENCE], 0
    mov DWORD PTR [rsi+QR_FLAGS], 0

    mov DWORD PTR [rsi+QR_STATUS], eax

    jmp qr_done

qr_publish:

    mov DWORD PTR [rsi+QR_WRITTEN], r14d
    mov DWORD PTR [rsi+QR_STATUS], eax

    jmp qr_done

qr_bad_descriptor:

    mov eax, QR_INVALID

qr_done:

    add rsp, QR_FRAME

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

Genesis_QueryResponse ENDP

END

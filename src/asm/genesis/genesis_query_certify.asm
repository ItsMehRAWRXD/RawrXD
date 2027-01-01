; ==============================================================================
; genesis_query_certify.asm — Genesis Query, SG002 proof and Certify
; Pure MASM x64 | Zero-CRT | Windows x64 ABI Compliant
;
; Genesis_Query is read-only: it never inserts concepts into learned state.
; "is-a SOURCE TARGET" asks whether SOURCE is a TARGET through one or two
; IS-A edges. Genesis_QueryProof publishes the evidence for that answer.
; Any other query prints the concepts reachable from its first subject.
; ==============================================================================

INCLUDE genesis_g19.inc

EXTERNDEF PrintA:PROC
EXTERNDEF GenesisFindConcept:PROC
EXTERNDEF GenesisKeywordTag:PROC
EXTERNDEF g_Gv3HopLimit:DWORD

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

SG002_VALID_DERIVED EQU 3Fh
SG002_VALID_DIRECT  EQU 15h

Q_MAX_CONCEPTS EQU 8192
Q_QUEUE        EQU 64
Q_TOKEN        EQU 030h
Q_IDS          EQU 070h
Q_COUNT        EQU 080h
Q_MODE         EQU 084h
Q_PROOF        EQU 088h
Q_WRITTEN      EQU 090h
Q_END          EQU 098h
Q_MATCH        EQU 0A0h
Q_RESULT       EQU 0B8h
Q_QUEUE_IDS    EQU 0D0h
Q_QUEUE_DEPTH  EQU 1D0h
Q_VISITED      EQU 2D0h
Q_LONG         EQU 0C8h
Q_FRAME        EQU 6D0h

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

.CONST
qsz_header   DB "Query reached: ", 0
qsz_space    DB " ", 0
qsz_newline  DB 13, 10, 0
qsz_abstain  DB "I don't know.", 13, 10, 0
qsz_direct   DB "PROOF=DIRECT", 13, 10, 0
qsz_derived  DB "PROOF=DERIVED", 13, 10, 0
qsz_none     DB "PROOF=ABSTAIN", 13, 10, 0
csz_ok       DB "CERTIFY OK", 13, 10, 0
csz_fail     DB "CERTIFY FAIL", 13, 10, 0
ALIGN 2
wsz_probe    DW 'i','s','-','a',' ','z','z',' ','q','q',0

.CODE

ENTERQ MACRO bytes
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

LEAVEQ MACRO bytes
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

; Genesis_Query: RCX = pCtx, RDX = pQueryW -> EAX = GEN_OK / err
PUBLIC Genesis_Query, Genesis_QueryCore, Genesis_QueryProof
Genesis_Query PROC
    xor     r8d, r8d
    xor     r9d, r9d
    jmp     Genesis_QueryCore
Genesis_Query ENDP

; Genesis_QueryProof: RCX = pCtx, RDX = pQueryW, R8D = length, R9 = SG002_PROOF*
Genesis_QueryProof PROC
    test    rcx, rcx
    jz      gqp_bad
    test    rdx, rdx
    jz      gqp_bad
    test    r9, r9
    jz      gqp_bad
    test    r8d, r8d
    jz      gqp_bad
    cmp     r8d, 4096
    ja      gqp_bad
    cmp     DWORD PTR [r9].SG002_PROOF.abi_version, SG002_PROOF_VERSION
    jne     gqp_bad
    cmp     DWORD PTR [r9].SG002_PROOF.struct_size, SG002_PROOF_BYTES
    jne     gqp_bad
    jmp     Genesis_QueryCore
gqp_bad:
    mov     eax, GEN_ERR_ARGS
    ret
Genesis_QueryProof ENDP

; QNextToken: RSI = cursor, R12 = end, RDI = 64-byte output -> EAX = length.
; Advances RSI past the token. Returns 0 at the end of the query.
QNextToken PROC
qn_skip:
    cmp     rsi, r12
    jae     qn_none
    movzx   eax, WORD PTR [rsi]
    test    eax, eax
    jz      qn_none
    call    QIsWord
    test    ecx, ecx
    jnz     qn_start
    add     rsi, 2
    jmp     qn_skip
qn_start:
    mov     DWORD PTR [rsp + 8 + Q_LONG], 0
    xor     edx, edx
qn_scan:
    cmp     rsi, r12
    jae     qn_end
    movzx   eax, WORD PTR [rsi]
    call    QIsWord
    test    ecx, ecx
    jz      qn_end
    add     rsi, 2
    cmp     edx, 63
    jb      qn_keep
    mov     DWORD PTR [rsp + 8 + Q_LONG], 1
    jmp     qn_scan
qn_keep:
    cmp     eax, 'A'
    jb      qn_put
    cmp     eax, 'Z'
    ja      qn_put
    add     eax, 20h
qn_put:
    mov     BYTE PTR [rdi + rdx], al
    inc     edx
    jmp     qn_scan
qn_end:
    mov     BYTE PTR [rdi + rdx], 0
    mov     eax, edx
    ret
qn_none:
    xor     eax, eax
    ret
QNextToken ENDP

; QIsWord: EAX = character -> ECX = 1 for [0-9A-Za-z_]
QIsWord PROC
    xor     ecx, ecx
    cmp     eax, '_'
    je      qi_yes
    cmp     eax, '0'
    jb      qi_ret
    cmp     eax, '9'
    jbe     qi_yes
    cmp     eax, 'A'
    jb      qi_ret
    cmp     eax, 'Z'
    jbe     qi_yes
    cmp     eax, 'a'
    jb      qi_ret
    cmp     eax, 'z'
    ja      qi_ret
qi_yes:
    mov     ecx, 1
qi_ret:
    ret
QIsWord ENDP

; QEdges: EAX = concept id -> RDI = first edge, R13D = edge count.
; Returns EAX = 0 when the CSR row is valid.
QEdges PROC
    mov     rcx, [rbx].GENESIS_CTX.pRowPtr
    mov     edx, DWORD PTR [rcx + rax*4]
    mov     r13d, DWORD PTR [rcx + rax*4 + 4]
    cmp     r13d, [rbx].GENESIS_CTX.edge_count
    ja      qe_bad
    sub     r13d, edx
    jb      qe_bad
    imul    rdi, rdx, SIZEOF CSR_EDGE
    add     rdi, [rbx].GENESIS_CTX.pEdges
    xor     eax, eax
    ret
qe_bad:
    mov     eax, GEN_ERR_CORRUPT
    ret
QEdges ENDP

; QFindTriple: ECX = subject, EDX = object, R8D = provenance -> EAX = index or -1
QFindTriple PROC
    mov     r9, [rbx].GENESIS_CTX.pTriples
    xor     eax, eax
qf_loop:
    cmp     eax, [rbx].GENESIS_CTX.triple_count
    jae     qf_none
    cmp     DWORD PTR [r9].TRIPLE_REC.subj_id, ecx
    jne     qf_next
    cmp     DWORD PTR [r9].TRIPLE_REC.obj_id, edx
    jne     qf_next
    cmp     WORD PTR [r9].TRIPLE_REC.rel_type, REL_IS_A
    jne     qf_next
    cmp     WORD PTR [r9].TRIPLE_REC.flags, 1
    jne     qf_next
    cmp     DWORD PTR [r9].TRIPLE_REC.prov_id, r8d
    je      qf_ret
qf_next:
    add     r9, SIZEOF TRIPLE_REC
    inc     eax
    jmp     qf_loop
qf_none:
    mov     eax, INVALID_ID
qf_ret:
    ret
QFindTriple ENDP

; QSay: RDX = string, RBX = pCtx
QSay PROC
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    jmp     PrintA
QSay ENDP

Genesis_QueryCore PROC FRAME
    ENTERQ  Q_FRAME
    mov     rbx, rcx
    mov     rsi, rdx
    mov     QWORD PTR [rsp + Q_PROOF], r9
    mov     DWORD PTR [GHB_MatcherStage], 0
    mov     DWORD PTR [GHB_MatcherMask], INVALID_ID
    mov     DWORD PTR [GHB_Stage], 1
    test    rbx, rbx
    jz      q_err_args
    test    rsi, rsi
    jz      q_err_args
    cmp     QWORD PTR [rbx].GENESIS_CTX.pConcepts, 0
    je      q_err_args
    cmp     QWORD PTR [rbx].GENESIS_CTX.pRowPtr, 0
    je      q_err_args
    cmp     QWORD PTR [rbx].GENESIS_CTX.pEdges, 0
    je      q_err_args
    cmp     QWORD PTR [rbx].GENESIS_CTX.pTriples, 0
    je      q_err_args
    cmp     DWORD PTR [rbx].GENESIS_CTX.csr_dirty, 0
    jne     q_err_args
    cmp     DWORD PTR [rbx].GENESIS_CTX.concept_count, Q_MAX_CONCEPTS
    ja      q_err_capacity

    ; Query end. A zero length means the string is NUL-terminated.
    mov     eax, 4096
    test    r8d, r8d
    cmovnz  eax, r8d
    lea     r12, [rsi + rax*2]
    mov     QWORD PTR [rsp + Q_END], r12
    mov     DWORD PTR [rsp + Q_MODE], 0
    mov     DWORD PTR [rsp + Q_COUNT], 0
    mov     QWORD PTR [rsp + Q_IDS], -1
    mov     QWORD PTR [rsp + Q_IDS + 8], -1

    ; Explicit proposition prefix "is-a ".
    lea     rax, [rsi + 10]
    cmp     rax, r12
    ja      q_tokens
    cmp     DWORD PTR [rsi], 00730069h
    jne     q_tokens
    cmp     DWORD PTR [rsi + 4], 0061002Dh
    jne     q_tokens
    movzx   eax, WORD PTR [rsi + 8]
    cmp     eax, ' '
    je      q_prefix
    cmp     eax, 9
    jne     q_tokens
q_prefix:
    mov     DWORD PTR [rsp + Q_MODE], 1
    add     rsi, 10
q_tokens:
    cmp     QWORD PTR [rsp + Q_PROOF], 0
    je      q_tok_loop
    cmp     DWORD PTR [rsp + Q_MODE], 1
    jne     q_err_args

q_tok_loop:
    lea     rdi, [rsp + Q_TOKEN]
    mov     r12, QWORD PTR [rsp + Q_END]
    call    QNextToken
    test    eax, eax
    jz      q_tok_done
    mov     r14d, eax
    cmp     DWORD PTR [rsp + Q_MODE], 0
    jne     q_lookup
    lea     rcx, [rsp + Q_TOKEN]
    call    GenesisKeywordTag
    test    eax, eax
    jnz     q_tok_loop
q_lookup:
    mov     rcx, rbx
    lea     rdx, [rsp + Q_TOKEN]
    mov     r8d, r14d
    call    GenesisFindConcept
    mov     ecx, DWORD PTR [rsp + Q_COUNT]
    cmp     DWORD PTR [rsp + Q_MODE], 0
    je      q_plain_tok
    cmp     ecx, 2
    jae     q_err_args
    ; An operand longer than any concept cannot name one.
    cmp     DWORD PTR [rsp + Q_LONG], 0
    je      q_store_tok
    mov     eax, INVALID_ID
    jmp     q_store_tok
q_plain_tok:
    cmp     eax, INVALID_ID
    je      q_tok_loop
    cmp     ecx, 4
    jae     q_tok_done
q_store_tok:
    mov     DWORD PTR [rsp + Q_IDS + rcx*4], eax
    inc     DWORD PTR [rsp + Q_COUNT]
    jmp     q_tok_loop

q_tok_done:
    cmp     DWORD PTR [rsp + Q_MODE], 0
    jne     q_prove
    cmp     DWORD PTR [rsp + Q_COUNT], 0
    jne     q_bfs
    lea     rdx, qsz_abstain
    call    QSay
    jmp     q_ok

; ---- SG002 proposition ----------------------------------------------------
q_prove:
    cmp     DWORD PTR [rsp + Q_COUNT], 2
    jne     q_err_args
    mov     r14d, DWORD PTR [rsp + Q_IDS]
    mov     r15d, DWORD PTR [rsp + Q_IDS + 4]
    mov     DWORD PTR [GHB_Source], r14d
    mov     DWORD PTR [GHB_Target], r15d
    mov     DWORD PTR [GHB_Intermediate], INVALID_ID
    mov     DWORD PTR [GHB_Prov1], INVALID_ID
    mov     DWORD PTR [GHB_Prov2], INVALID_ID
    mov     r10, QWORD PTR [rsp + Q_PROOF]
    test    r10, r10
    jz      q_prove_go
    ; Start from an abstention so that no stale evidence survives.
    mov     DWORD PTR [r10].SG002_PROOF.result_class, SG002_CLASS_ABSTAIN
    mov     DWORD PTR [r10].SG002_PROOF.relation_type, REL_IS_A
    mov     DWORD PTR [r10].SG002_PROOF.source_id, r14d
    mov     DWORD PTR [r10].SG002_PROOF.intermediate_id, INVALID_ID
    mov     DWORD PTR [r10].SG002_PROOF.target_id, r15d
    mov     DWORD PTR [r10].SG002_PROOF.proof_depth, 0
    mov     DWORD PTR [r10].SG002_PROOF.evidence_mask, 0
    mov     QWORD PTR [r10].SG002_PROOF.triple_index1, -1
    mov     QWORD PTR [r10].SG002_PROOF.provenance1, -1
    mov     DWORD PTR [r10].SG002_PROOF.validity_flags, 0
    mov     rax, QWORD PTR [rbx].GENESIS_CTX.authoritative_generation
    mov     QWORD PTR [r10].SG002_PROOF.generation, rax
q_prove_go:
    cmp     r14d, INVALID_ID
    je      q_abstain
    cmp     r15d, INVALID_ID
    je      q_abstain
    cmp     r14d, r15d
    je      q_abstain

    mov     eax, [rbx].GENESIS_CTX.triple_count
    cmp     eax, [rbx].GENESIS_CTX.cap_triples
    ja      q_err_corrupt
    mov     eax, [rbx].GENESIS_CTX.edge_count
    cmp     eax, [rbx].GENESIS_CTX.cap_edges
    ja      q_err_corrupt
    cmp     r14d, [rbx].GENESIS_CTX.concept_count
    jae     q_err_corrupt
    cmp     r15d, [rbx].GENESIS_CTX.concept_count
    jae     q_err_corrupt
    ; Direct evidence.
    mov     eax, r14d
    call    QEdges
    test    eax, eax
    jnz     q_err_corrupt
q_direct_loop:
    test    r13d, r13d
    jz      q_derived
    cmp     WORD PTR [rdi].CSR_EDGE.rel_type, REL_IS_A
    jne     q_direct_next
    cmp     DWORD PTR [rdi].CSR_EDGE.dst_concept_id, r15d
    jne     q_direct_next
    mov     ecx, r14d
    mov     edx, r15d
    mov     r8d, DWORD PTR [rdi].CSR_EDGE.prov_id
    cmp     r8d, [rbx].GENESIS_CTX.prov_count
    jae     q_err_corrupt
    call    QFindTriple
    cmp     eax, INVALID_ID
    je      q_err_corrupt
    mov     DWORD PTR [GHB_Prov1], r8d
    mov     DWORD PTR [GHB_MatcherStage], 2
    mov     DWORD PTR [GHB_MatcherMask], SG002_FOUND_DIRECT
    mov     DWORD PTR [GHB_Mask], SG002_FOUND_DIRECT
    mov     r10, QWORD PTR [rsp + Q_PROOF]
    test    r10, r10
    jz      q_direct_say
    mov     DWORD PTR [r10].SG002_PROOF.result_class, SG002_CLASS_DIRECT
    mov     DWORD PTR [r10].SG002_PROOF.proof_depth, 1
    mov     DWORD PTR [r10].SG002_PROOF.evidence_mask, SG002_FOUND_DIRECT
    mov     DWORD PTR [r10].SG002_PROOF.triple_index1, eax
    mov     DWORD PTR [r10].SG002_PROOF.provenance1, r8d
    mov     DWORD PTR [r10].SG002_PROOF.validity_flags, SG002_VALID_DIRECT
q_direct_say:
    lea     rdx, qsz_direct
    call    QSay
    jmp     q_ok
q_direct_next:
    add     rdi, SIZEOF CSR_EDGE
    dec     r13d
    jmp     q_direct_loop

    ; Two-hop evidence: SOURCE -> intermediate -> TARGET.
q_derived:
    mov     eax, DWORD PTR g_Gv3HopLimit
    cmp     eax, 2
    jb      q_abstain
    mov     eax, r14d
    call    QEdges
    mov     rsi, rdi
    mov     r12d, r13d
q_mid_loop:
    test    r12d, r12d
    jz      q_abstain
    cmp     WORD PTR [rsi].CSR_EDGE.rel_type, REL_IS_A
    jne     q_mid_next
    mov     eax, DWORD PTR [rsi].CSR_EDGE.dst_concept_id
    cmp     eax, [rbx].GENESIS_CTX.concept_count
    jae     q_err_corrupt
    cmp     eax, r14d
    je      q_mid_next
    call    QEdges
    test    eax, eax
    jnz     q_err_corrupt
q_hop_loop:
    test    r13d, r13d
    jz      q_mid_next
    cmp     WORD PTR [rdi].CSR_EDGE.rel_type, REL_IS_A
    jne     q_hop_next
    cmp     DWORD PTR [rdi].CSR_EDGE.dst_concept_id, r15d
    je      q_found
q_hop_next:
    add     rdi, SIZEOF CSR_EDGE
    dec     r13d
    jmp     q_hop_loop
q_mid_next:
    add     rsi, SIZEOF CSR_EDGE
    dec     r12d
    jmp     q_mid_loop

q_found:
    lea     r8, [rsp + Q_MATCH]
    mov     DWORD PTR [r8].SG002_MATCH.source_id, r14d
    mov     eax, DWORD PTR [rsi].CSR_EDGE.dst_concept_id
    mov     DWORD PTR [r8].SG002_MATCH.intermediate_id, eax
    mov     DWORD PTR [GHB_Intermediate], eax
    mov     DWORD PTR [r8].SG002_MATCH.target_id, r15d
    mov     eax, DWORD PTR [rsi].CSR_EDGE.prov_id
    cmp     eax, [rbx].GENESIS_CTX.prov_count
    jae     q_err_corrupt
    mov     DWORD PTR [r8].SG002_MATCH.prov1, eax
    mov     DWORD PTR [GHB_Prov1], eax
    mov     eax, DWORD PTR [rdi].CSR_EDGE.prov_id
    cmp     eax, [rbx].GENESIS_CTX.prov_count
    jae     q_err_corrupt
    mov     DWORD PTR [r8].SG002_MATCH.prov2, eax
    mov     DWORD PTR [GHB_Prov2], eax
    mov     rcx, [rbx].GENESIS_CTX.pTriples
    mov     edx, [rbx].GENESIS_CTX.triple_count
    cmp     edx, [rbx].GENESIS_CTX.cap_triples
    ja      q_err_corrupt
    lea     r9, [rsp + Q_RESULT]
    mov     DWORD PTR [GHB_MatcherStage], 1
    call    GenesisSG002MatchTriples
    mov     DWORD PTR [GHB_MatcherStage], 2
    mov     DWORD PTR [GHB_MatcherMask], eax
    mov     DWORD PTR [GHB_Mask], eax
    mov     ecx, eax
    and     ecx, SG002_FOUND_EDGE1 OR SG002_FOUND_EDGE2
    cmp     ecx, SG002_FOUND_EDGE1 OR SG002_FOUND_EDGE2
    jne     q_err_corrupt

    ; Publish only after the canonical triples confirm both edges.
    mov     r10, QWORD PTR [rsp + Q_PROOF]
    test    r10, r10
    jz      q_derived_say
    lea     r8, [rsp + Q_MATCH]
    lea     r9, [rsp + Q_RESULT]
    mov     DWORD PTR [r10].SG002_PROOF.result_class, SG002_CLASS_DERIVED
    mov     DWORD PTR [r10].SG002_PROOF.evidence_mask, eax
    mov     DWORD PTR [r10].SG002_PROOF.proof_depth, 2
    mov     eax, DWORD PTR [r8].SG002_MATCH.intermediate_id
    mov     DWORD PTR [r10].SG002_PROOF.intermediate_id, eax
    mov     eax, DWORD PTR [r9].SG002_RESULT.triple_index1
    mov     DWORD PTR [r10].SG002_PROOF.triple_index1, eax
    mov     eax, DWORD PTR [r9].SG002_RESULT.triple_index2
    mov     DWORD PTR [r10].SG002_PROOF.triple_index2, eax
    mov     eax, DWORD PTR [r8].SG002_MATCH.prov1
    mov     DWORD PTR [r10].SG002_PROOF.provenance1, eax
    mov     eax, DWORD PTR [r8].SG002_MATCH.prov2
    mov     DWORD PTR [r10].SG002_PROOF.provenance2, eax
    mov     DWORD PTR [r10].SG002_PROOF.validity_flags, SG002_VALID_DERIVED
q_derived_say:
    lea     rdx, qsz_derived
    call    QSay
    jmp     q_ok

q_abstain:
    lea     rdx, qsz_none
    call    QSay
    jmp     q_ok

; ---- Plain query: bounded two-hop traversal ---------------------------------
q_bfs:
    lea     rdi, [rsp + Q_VISITED]
    xor     eax, eax
    mov     ecx, Q_MAX_CONCEPTS / 64
    cld
    rep     stosq
    mov     eax, DWORD PTR [rsp + Q_IDS]
    bts     DWORD PTR [rsp + Q_VISITED], eax
    mov     DWORD PTR [rsp + Q_QUEUE_IDS], eax
    mov     DWORD PTR [rsp + Q_QUEUE_DEPTH], 0
    xor     r14d, r14d
    mov     r15d, 1
q_bfs_loop:
    cmp     r14d, r15d
    jae     q_bfs_done
    mov     eax, DWORD PTR [rsp + Q_QUEUE_IDS + r14*4]
    mov     r12d, DWORD PTR [rsp + Q_QUEUE_DEPTH + r14*4]
    inc     r14d
    ; EAX is the current concept id consumed by QEdges. Do not overwrite it
    ; with the hop limit; compare depth against the global DWORD in place.
    cmp     r12d, DWORD PTR g_Gv3HopLimit
    jae     q_bfs_loop
    call    QEdges
    test    eax, eax
    jnz     q_err_corrupt
q_edge_loop:
    test    r13d, r13d
    jz      q_bfs_loop
    movzx   eax, WORD PTR [rdi].CSR_EDGE.rel_type
    cmp     eax, REL_TRANSITION
    jbe     q_edge_next
    test    r12d, r12d
    jz      q_edge_ok
    cmp     eax, REL_IS_A
    jne     q_edge_next
q_edge_ok:
    mov     eax, DWORD PTR [rdi].CSR_EDGE.dst_concept_id
    cmp     eax, [rbx].GENESIS_CTX.concept_count
    jae     q_err_corrupt
    bts     DWORD PTR [rsp + Q_VISITED], eax
    jc      q_edge_next
    cmp     r15d, Q_QUEUE
    jae     q_err_capacity
    mov     DWORD PTR [rsp + Q_QUEUE_IDS + r15*4], eax
    lea     ecx, [r12d + 1]
    mov     DWORD PTR [rsp + Q_QUEUE_DEPTH + r15*4], ecx
    inc     r15d
q_edge_next:
    add     rdi, SIZEOF CSR_EDGE
    dec     r13d
    jmp     q_edge_loop

q_bfs_done:
    lea     rdx, qsz_header
    call    QSay
    mov     r14d, 1
q_out_loop:
    cmp     r14d, r15d
    jae     q_out_done
    mov     eax, DWORD PTR [rsp + Q_QUEUE_IDS + r14*4]
    shl     rax, 5
    add     rax, [rbx].GENESIS_CTX.pConcepts
    mov     edx, DWORD PTR [rax].CONCEPT_REC.lex_offset
    movzx   r8d, WORD PTR [rax].CONCEPT_REC.lex_len
    lea     ecx, [rdx + r8]
    cmp     ecx, [rbx].GENESIS_CTX.lexicon_used
    ja      q_err_corrupt
    add     rdx, [rbx].GENESIS_CTX.pLexicon
    mov     rcx, [rbx].GENESIS_CTX.hStdOut
    test    rcx, rcx
    jz      q_out_next
    mov     QWORD PTR [rsp + 20h], 0
    lea     r9, [rsp + Q_WRITTEN]
    call    WriteFile
    lea     rdx, qsz_space
    call    QSay
q_out_next:
    inc     r14d
    jmp     q_out_loop
q_out_done:
    lea     rdx, qsz_newline
    call    QSay

q_ok:
    xor     eax, eax
    jmp     q_done
q_err_args:
    mov     eax, GEN_ERR_ARGS
    jmp     q_done
q_err_capacity:
    mov     eax, GEN_ERR_CAPACITY
    jmp     q_done
q_err_corrupt:
    mov     eax, GEN_ERR_CORRUPT
q_done:
    LEAVEQ  Q_FRAME
Genesis_QueryCore ENDP

; ------------------------------------------------------------------------------
; Genesis_Certify: RCX = pCtx -> EAX = GEN_OK / err
; Checks context pointers, Genesis_Verify, CSR row order, lexicon bounds,
; edge destinations, triple operands, provenance ids and query immutability.
; ------------------------------------------------------------------------------
PUBLIC Genesis_Certify
Genesis_Certify PROC FRAME
    ENTERQ  20h
    mov     rbx, rcx
    test    rbx, rbx
    jz      c_args
    mov     r12d, [rbx].GENESIS_CTX.concept_count
    mov     r13d, [rbx].GENESIS_CTX.edge_count
    xor     ecx, ecx
    cmp     r12d, [rbx].GENESIS_CTX.cap_concepts
    ja      c_fail
    cmp     r13d, [rbx].GENESIS_CTX.cap_edges
    ja      c_fail
    mov     eax, [rbx].GENESIS_CTX.triple_count
    cmp     eax, [rbx].GENESIS_CTX.cap_triples
    ja      c_fail
    mov     eax, [rbx].GENESIS_CTX.prov_count
    cmp     eax, [rbx].GENESIS_CTX.cap_prov
    ja      c_fail
c_ptr:
    cmp     QWORD PTR [rbx + rcx], 0
    je      c_fail
    add     ecx, 8
    cmp     ecx, 38h
    jb      c_ptr
    mov     rcx, rbx
    call    Genesis_Verify
    test    eax, eax
    jnz     c_fail

    mov     rsi, [rbx].GENESIS_CTX.pRowPtr
    mov     rdi, [rbx].GENESIS_CTX.pConcepts
    xor     ecx, ecx
c_row:
    cmp     ecx, r12d
    jae     c_edges
    mov     eax, DWORD PTR [rsi + rcx*4]
    mov     edx, DWORD PTR [rsi + rcx*4 + 4]
    cmp     edx, eax
    jb      c_fail
    cmp     edx, r13d
    ja      c_fail
    mov     eax, ecx
    shl     rax, 5
    mov     edx, DWORD PTR [rdi + rax].CONCEPT_REC.lex_offset
    movzx   r8d, WORD PTR [rdi + rax].CONCEPT_REC.lex_len
    add     edx, r8d
    jc      c_fail
    cmp     edx, [rbx].GENESIS_CTX.lexicon_used
    ja      c_fail
    inc     ecx
    jmp     c_row

c_edges:
    mov     rsi, [rbx].GENESIS_CTX.pEdges
    xor     ecx, ecx
c_edge:
    cmp     ecx, r13d
    jae     c_triples
    cmp     DWORD PTR [rsi].CSR_EDGE.dst_concept_id, r12d
    jae     c_fail
    add     rsi, SIZEOF CSR_EDGE
    inc     ecx
    jmp     c_edge

c_triples:
    mov     rsi, [rbx].GENESIS_CTX.pTriples
    xor     ecx, ecx
c_triple:
    cmp     ecx, [rbx].GENESIS_CTX.triple_count
    jae     c_provs
    cmp     DWORD PTR [rsi].TRIPLE_REC.subj_id, r12d
    jae     c_fail
    cmp     DWORD PTR [rsi].TRIPLE_REC.obj_id, r12d
    jae     c_fail
    mov     eax, DWORD PTR [rsi].TRIPLE_REC.prov_id
    cmp     eax, INVALID_ID
    je      c_triple_next
    cmp     eax, [rbx].GENESIS_CTX.prov_count
    jae     c_fail
c_triple_next:
    add     rsi, SIZEOF TRIPLE_REC
    inc     ecx
    jmp     c_triple

c_provs:
    mov     rsi, [rbx].GENESIS_CTX.pProvenance
    xor     ecx, ecx
c_prov:
    cmp     ecx, [rbx].GENESIS_CTX.prov_count
    jae     c_query
    cmp     DWORD PTR [rsi].PROVENANCE_REC.prov_id, ecx
    jne     c_fail
    add     rsi, SIZEOF PROVENANCE_REC
    inc     ecx
    jmp     c_prov

c_query:
    mov     r14, [rbx].GENESIS_CTX.hStdOut
    mov     QWORD PTR [rbx].GENESIS_CTX.hStdOut, 0
    mov     rcx, rbx
    lea     rdx, wsz_probe
    call    Genesis_Query
    mov     [rbx].GENESIS_CTX.hStdOut, r14
    test    eax, eax
    jnz     c_fail
    cmp     r12d, [rbx].GENESIS_CTX.concept_count
    jne     c_fail
    cmp     r13d, [rbx].GENESIS_CTX.edge_count
    jne     c_fail
    lea     rdx, csz_ok
    call    QSay
    xor     eax, eax
    jmp     c_done
c_fail:
    lea     rdx, csz_fail
    call    QSay
    mov     eax, GEN_ERR_VERIFY_FAIL
    jmp     c_done
c_args:
    mov     eax, GEN_ERR_ARGS
c_done:
    LEAVEQ  20h
Genesis_Certify ENDP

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



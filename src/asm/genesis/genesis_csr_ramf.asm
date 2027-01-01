; ==============================================================================
; genesis_csr_ramf.asm — CSR Compaction, CRC64/XZ & RAMF v2 Serialization/Hydration
; Pure MASM x64 | Zero-CRT | Windows x64 ABI Compliant
; ==============================================================================

INCLUDE genesis_g19.inc

EXTERNDEF gv3_plan_weight_q16:PROC
EXTERNDEF gv3_plan_hydrate_edge:PROC

.CODE

; ------------------------------------------------------------------------------
; GenesisCrc64_Compute: RCX = input bytes, RDX = length -> RAX = finalized CRC64/XZ
; Stack: 4 pushes (rbx,rsi,rdi,r12) = 32B, sub rsp, 28h -> RSP ≡ 0 mod 16
; ------------------------------------------------------------------------------
PUBLIC GenesisCrc64_Compute
GenesisCrc64_Compute PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    push    r12
    .PUSHREG r12
    sub     rsp, 28h
    .ALLOCSTACK 28h
    .ENDPROLOG

    mov     rbx, rcx                ; input bytes
    mov     rsi, rdx                ; length
    mov     rax, 0FFFFFFFFFFFFFFFFh  ; initial CRC value

    test    rsi, rsi
    jz      @@finalize

@@byte_loop:
    movzx   r9d, BYTE PTR [rbx]
    xor     rax, r9
    mov     rcx, 8
mov     r10, 0C96C5795D7870F42h
@@bit_loop:
    shr     rax, 1
    jnc     @@no_xor
    xor     rax, r10
@@no_xor:
    dec     rcx
    jnz     @@bit_loop
    inc     rbx
    dec     rsi
    jnz     @@byte_loop

@@finalize:
    not     rax                       ; final XOR

    add     rsp, 28h
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GenesisCrc64_Compute ENDP

; ------------------------------------------------------------------------------
; Genesis_CompactCsr: RCX = pCtx -> EAX = GEN_OK / err
; Builds CSR row pointers and edge arrays from staged triples.
; Stack: 5 pushes (40B) + sub rsp, 30h (48B) -> RSP ≡ 0 mod 16
; ------------------------------------------------------------------------------
PUBLIC Genesis_CompactCsr
Genesis_CompactCsr PROC FRAME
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
    test    rbx, rbx
    jz      @@compact_fail
    mov     rsi, [rbx].GENESIS_CTX.pTriples
    mov     edx, [rbx].GENESIS_CTX.triple_count
    mov     rdi, [rbx].GENESIS_CTX.pRowPtr
    mov     r9,  [rbx].GENESIS_CTX.pEdges
    mov     r12d, [rbx].GENESIS_CTX.concept_count

    test    rsi, rsi
    jz      @@compact_fail
    test    rdi, rdi
    jz      @@compact_fail
    test    r9,  r9
    jz      @@compact_fail
    cmp     edx, [rbx].GENESIS_CTX.cap_triples
    ja      @@compact_fail
    cmp     r12d, [rbx].GENESIS_CTX.cap_concepts
    ja      @@compact_fail

    ; Zero row pointers [0 .. conceptCount] (the terminal row is required).
    xor     ecx, ecx
@@zero_rows:
    cmp     ecx, r12d
    ja      @@histogram
    movsxd  r8, ecx
    mov     DWORD PTR [rdi + r8*4], 0
    inc     ecx
    jmp     @@zero_rows

@@histogram:
    ; Count out-degree per source concept into rowPtr[subj_id + 1]
    xor     rax, rax
@@count_loop:
    cmp     rax, rdx
    jae     @@prefix_sum
    mov     r8, rax
    shl     r8, 4                                 ; r8 = triple byte offset (16 bytes each)
    mov     ecx, DWORD PTR [rsi + r8 + 0]         ; subj_id at +0
    cmp     ecx, r12d
    jae     @@skip_count
    movsxd  r8, ecx
    inc     DWORD PTR [rdi + r8*4 + 4]             ; rowPtr[subj_id + 1]++
@@skip_count:
    inc     rax
    jmp     @@count_loop

@@prefix_sum:
    ; Histogram is already shifted into rowPtr[subj_id + 1].
    ; Accumulate it inclusively so each entry becomes the end cursor.
    xor     eax, eax                              ; running prefix total
    xor     ecx, ecx
@@sum_loop:
    cmp     ecx, r12d
    ja      @@scatter       ; include terminal histogram slot [concept_count]
    movsxd  r8, ecx
    add     eax, DWORD PTR [rdi + r8*4]
    mov     DWORD PTR [rdi + r8*4], eax
    inc     ecx
    jmp     @@sum_loop

    ; After prefix sum:
    ;   rowPtr[conceptCount] = total_edges (in EAX)
    ;   rowPtr[i] = start offset for concept i

@@scatter:
    ; Save total edge count before we overwrite rowPtr
    cmp     eax, [rbx].GENESIS_CTX.cap_edges
    ja      @@compact_full
    mov     [rbx].GENESIS_CTX.edge_count, eax

    ; Scatter triples into CSR edge array using rowPtr as write cursor
    mov     QWORD PTR [rsp + 20h], rdx  ; preserve triple count across addressing
    xor     rcx, rcx                    ; rcx = triple index (loop counter)
@@scatter_loop:
    cmp     rcx, QWORD PTR [rsp + 20h]
    jae     @@restore_rowptr

    mov     r8,  rcx                    ; save loop counter
    imul    r8, 16                      ; r8 = triple byte offset
    mov     r11d, DWORD PTR [rsi + r8 + 0] ; r11d = subj_id
    cmp     r11d, r12d
    jae     @@skip_scatter

    movsxd  rax, r11d
    mov     edx, DWORD PTR [rdi + rax*4]    ; edx = cursor = rowPtr[subj_id]
    inc     DWORD PTR [rdi + rax*4]         ; rowPtr[subj_id]++

    ; Write CSR edge at csr_edges[cursor] (24 bytes each)
    imul    r10, rdx, 24
    add     r10, r9                         ; r10 = &csr_edges[cursor]

    mov     eax, DWORD PTR [rsi + r8 + 8]   ; obj_id at +8
    mov     [r10].CSR_EDGE.dst_concept_id, eax
    movzx   eax, WORD PTR [rsi + r8 + 4]    ; rel_type at +4
    mov     [r10].CSR_EDGE.rel_type, ax
    movzx   eax, WORD PTR [rsi + r8 + 6]    ; flags at +6
    mov     [r10].CSR_EDGE.flags, ax
    mov     DWORD PTR [r10].CSR_EDGE.weight_q16, 00010000h  ; Q16.16 = 1.0
    mov     eax, DWORD PTR [rsi + r8 + 0Ch] ; prov_id at +0Ch
    mov     [r10].CSR_EDGE.prov_id, eax
    mov     rax, r8                         ; seq_order = triple index
    shr     rax, 4                          ; divide by 16 to get triple index
    mov     [r10].CSR_EDGE.seq_order, rax

@@skip_scatter:
    inc     rcx
    jmp     @@scatter_loop

@@restore_rowptr:
    ; rowPtr now contains end positions (after all increments).
    ; Save edge count before shift (EAX was clobbered earlier, re-read from context).
    mov     eax, [rbx].GENESIS_CTX.edge_count

    ; Shift right so rowPtr[0] = 0, rowPtr[i+1] = old rowPtr[i].
    mov     ecx, r12d
@@shift_back:
    test    ecx, ecx
    jz      @@set_zero
    mov     edx, DWORD PTR [rdi + rcx*4 - 4]
    mov     DWORD PTR [rdi + rcx*4], edx
    dec     ecx
    jmp     @@shift_back
@@set_zero:
    mov     DWORD PTR [rdi], 0

    ; Restore terminal row pointer to total edge count.
    mov     DWORD PTR [rdi + r12*4], eax

    ; Fail closed if the terminal row pointer does not equal edge_count.
    cmp     eax, [rbx].GENESIS_CTX.edge_count
    jne     @@compact_fail

    ; The CSR is now the authoritative query index.  Publish the clean
    ; state only after the terminal geometry check succeeds.
    mov     DWORD PTR [rbx].GENESIS_CTX.csr_dirty, 0

@@done:
    xor     eax, eax
@@compact_ret:
    add     rsp, 30h
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret

@@compact_full:
    mov     eax, GEN_ERR_CAPACITY
    jmp     @@compact_ret

@@compact_fail:
    mov     eax, GEN_ERR_CORRUPT
    jmp     @@compact_ret
Genesis_CompactCsr ENDP

; Stamp learned route costs onto CSR edges after compaction.
; RCX = pCtx -> EAX = 0
PUBLIC Genesis_PlanStamp
Genesis_PlanStamp PROC FRAME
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
    sub     rsp, 40h
    .ALLOCSTACK 40h
    .ENDPROLOG
    mov     rbx, rcx
    test    rbx, rbx
    jz      ps_done
    cmp     QWORD PTR [rbx].GENESIS_CTX.pConcepts, 0
    je      ps_done
    cmp     QWORD PTR [rbx].GENESIS_CTX.pRowPtr, 0
    je      ps_done
    cmp     QWORD PTR [rbx].GENESIS_CTX.pEdges, 0
    je      ps_done
    cmp     QWORD PTR [rbx].GENESIS_CTX.pLexicon, 0
    je      ps_done
    xor     r12d, r12d
ps_src:
    cmp     r12d, [rbx].GENESIS_CTX.concept_count
    jae     ps_done
    mov     rax, [rbx].GENESIS_CTX.pRowPtr
    mov     r13d, DWORD PTR [rax + r12*4]
    mov     r14d, DWORD PTR [rax + r12*4 + 4]
ps_edge:
    cmp     r13d, r14d
    jae     ps_next_src
    mov     eax, r12d
    shl     rax, 5
    add     rax, [rbx].GENESIS_CTX.pConcepts
    mov     ecx, [rax].CONCEPT_REC.lex_offset
    movzx   edx, WORD PTR [rax].CONCEPT_REC.lex_len
    add     rcx, [rbx].GENESIS_CTX.pLexicon
    mov     QWORD PTR [rsp + 20h], rcx
    mov     DWORD PTR [rsp + 28h], edx
    mov     eax, r13d
    imul    rax, SIZEOF CSR_EDGE
    add     rax, [rbx].GENESIS_CTX.pEdges
    mov     r15, rax
    mov     eax, [r15].CSR_EDGE.dst_concept_id
    cmp     eax, [rbx].GENESIS_CTX.concept_count
    jae     ps_next_edge
    shl     rax, 5
    add     rax, [rbx].GENESIS_CTX.pConcepts
    mov     r8d, [rax].CONCEPT_REC.lex_offset
    movzx   r9d, WORD PTR [rax].CONCEPT_REC.lex_len
    add     r8, [rbx].GENESIS_CTX.pLexicon
    mov     rcx, QWORD PTR [rsp + 20h]
    mov     edx, DWORD PTR [rsp + 28h]
    call    gv3_plan_weight_q16
    test    eax, eax
    jz      ps_next_edge
    mov     [r15].CSR_EDGE.weight_q16, eax
    mov     ax, [r15].CSR_EDGE.flags
    or      ax, 4000h
    mov     [r15].CSR_EDGE.flags, ax
ps_next_edge:
    inc     r13d
    jmp     ps_edge
ps_next_src:
    inc     r12d
    jmp     ps_src
ps_done:
    xor     eax, eax
    add     rsp, 40h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_PlanStamp ENDP

; Recover cost edges from stamped CSR flags after RAMF load.
; RCX = pCtx -> EAX = 0
PUBLIC Genesis_PlanHydrate
Genesis_PlanHydrate PROC FRAME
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
    sub     rsp, 40h
    .ALLOCSTACK 40h
    .ENDPROLOG
    mov     rbx, rcx
    test    rbx, rbx
    jz      ph_done
    cmp     QWORD PTR [rbx].GENESIS_CTX.pConcepts, 0
    je      ph_done
    cmp     QWORD PTR [rbx].GENESIS_CTX.pRowPtr, 0
    je      ph_done
    cmp     QWORD PTR [rbx].GENESIS_CTX.pEdges, 0
    je      ph_done
    cmp     QWORD PTR [rbx].GENESIS_CTX.pLexicon, 0
    je      ph_done
    xor     r12d, r12d
ph_src:
    cmp     r12d, [rbx].GENESIS_CTX.concept_count
    jae     ph_done
    mov     rax, [rbx].GENESIS_CTX.pRowPtr
    mov     r13d, DWORD PTR [rax + r12*4]
    mov     r14d, DWORD PTR [rax + r12*4 + 4]
ph_edge:
    cmp     r13d, r14d
    jae     ph_next_src
    mov     eax, r13d
    imul    rax, SIZEOF CSR_EDGE
    add     rax, [rbx].GENESIS_CTX.pEdges
    mov     r15, rax
    movzx   eax, WORD PTR [r15].CSR_EDGE.flags
    test    eax, 4000h
    jz      ph_next_edge
    mov     eax, r12d
    shl     rax, 5
    add     rax, [rbx].GENESIS_CTX.pConcepts
    mov     ecx, [rax].CONCEPT_REC.lex_offset
    movzx   edx, WORD PTR [rax].CONCEPT_REC.lex_len
    add     rcx, [rbx].GENESIS_CTX.pLexicon
    mov     rsi, rcx
    mov     edi, edx
    mov     eax, [r15].CSR_EDGE.dst_concept_id
    cmp     eax, [rbx].GENESIS_CTX.concept_count
    jae     ph_next_edge
    shl     rax, 5
    add     rax, [rbx].GENESIS_CTX.pConcepts
    mov     r8d, [rax].CONCEPT_REC.lex_offset
    movzx   r9d, WORD PTR [rax].CONCEPT_REC.lex_len
    add     r8, [rbx].GENESIS_CTX.pLexicon
    mov     rcx, rsi
    mov     edx, edi
    mov     eax, [r15].CSR_EDGE.weight_q16
    mov     DWORD PTR [rsp + 20h], eax
    movzx   eax, WORD PTR [r15].CSR_EDGE.flags
    mov     DWORD PTR [rsp + 28h], eax
    call    gv3_plan_hydrate_edge
ph_next_edge:
    inc     r13d
    jmp     ph_edge
ph_next_src:
    inc     r12d
    jmp     ph_src
ph_done:
    xor     eax, eax
    add     rsp, 40h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_PlanHydrate ENDP

END

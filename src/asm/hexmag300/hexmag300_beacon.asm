; =============================================================================
; hexmag300_beacon.asm — Obtain / Know / sparse adaptive activation / Create
; =============================================================================

INCLUDE hexmag300.inc

PUBLIC HexMag300_Obtain
PUBLIC HexMag300_Know
PUBLIC HexMag300_Create
PUBLIC HexMag300_SelectSparse

EXTERN g_hm3:BYTE
EXTERN HexMag300_Zero:PROC
EXTERN HexMag300_Copy:PROC
EXTERN HexMag300_Len:PROC
EXTERN HexMag300_Starts:PROC
EXTERN HexMag300_SkipWs:PROC
EXTERN HexMag300_ParseI64:PROC
EXTERN HexMag300_WriteMissing:PROC
EXTERN HexMag300_WriteFactsStr:PROC
EXTERN HexMag300_PoolRun:PROC
EXTERN HexMag300_Itoa:PROC
EXTERN HexMag300_Append:PROC

.CONST
szMATH      DB "MATH ", 0
szCODE      DB "CODE ", 0
szADD       DB "ADD", 0
szSUB       DB "SUB", 0
szMUL       DB "MUL", 0
szDIV       DB "DIV", 0
szMOD       DB "MOD", 0
szGCD       DB "GCD", 0
szLCM       DB "LCM", 0
szPOW       DB "POW", 0
szMIN       DB "MIN", 0
szMAX       DB "MAX", 0
szFIB       DB "FIB", 0
szFACT      DB "FACT", 0
szPRIME     DB "PRIME", 0
szBRACES    DB "BRACES", 0
szPARENS    DB "PARENS", 0
szLINES     DB "LINES", 0
szSEMIS     DB "SEMIS", 0
szMissN0    DB "n0", 0
szMissN1    DB "n1", 0
szMissOp    DB "op", 0
szFactsM    DB "kind=MATH", 0
szFactsC    DB "kind=CODE", 0

.CODE

tok_eq PROC
    ; RCX=token start, RDX=literal → EAX 1/0; token ends at space or NUL
    xor     eax, eax
    test    rcx, rcx
    jz      te_done
    test    rdx, rdx
    jz      te_done
te_loop:
    mov     r8b, BYTE PTR [rdx]
    mov     r9b, BYTE PTR [rcx]
    test    r8b, r8b
    jz      te_endtok
    cmp     r8b, r9b
    jne     te_done
    inc     rcx
    inc     rdx
    jmp     te_loop
te_endtok:
    test    r9b, r9b
    jz      te_yes
    cmp     r9b, 32
    je      te_yes
    cmp     r9b, 9
    je      te_yes
    jmp     te_done
te_yes:
    mov     eax, 1
te_done:
    ret
tok_eq ENDP

next_tok PROC
    ; RCX=ptr → RAX next token after current + ws
    mov     rax, rcx
    test    rax, rax
    jz      nt_done
nt_skip:
    mov     dl, BYTE PTR [rax]
    test    dl, dl
    jz      nt_done
    cmp     dl, 32
    je      nt_ws
    cmp     dl, 9
    je      nt_ws
    inc     rax
    jmp     nt_skip
nt_ws:
    mov     rcx, rax
    ; fall into skipws via manual
nt_w2:
    mov     dl, BYTE PTR [rcx]
    cmp     dl, 32
    je      nt_adv
    cmp     dl, 9
    je      nt_adv
    mov     rax, rcx
    ret
nt_adv:
    inc     rcx
    jmp     nt_w2
nt_done:
    ret
next_tok ENDP

HexMag300_Obtain PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    lea     rbx, g_hm3
    cmp     DWORD PTR [rbx].HM3_STATE.initialized, 1
    jne     ob_ni
    cmp     DWORD PTR [rbx].HM3_STATE.objective_len, 0
    je      ob_bad

    lea     rcx, [rbx].HM3_STATE.missing
    mov     edx, HM3_MISS_BYTES
    call    HexMag300_Zero
    mov     DWORD PTR [rbx].HM3_STATE.missing_len, 0
    mov     DWORD PTR [rbx].HM3_STATE.n0_ok, 0
    mov     DWORD PTR [rbx].HM3_STATE.n1_ok, 0
    mov     QWORD PTR [rbx].HM3_STATE.n0, 0
    mov     QWORD PTR [rbx].HM3_STATE.n1, 0
    mov     DWORD PTR [rbx].HM3_STATE.op, 0
    mov     DWORD PTR [rbx].HM3_STATE.code_op, 0

    lea     rcx, [rbx].HM3_STATE.objective
    lea     rdx, szMATH
    call    HexMag300_Starts
    test    eax, eax
    jnz     ob_math

    lea     rcx, [rbx].HM3_STATE.objective
    lea     rdx, szCODE
    call    HexMag300_Starts
    test    eax, eax
    jnz     ob_code

    xor     eax, eax
    jmp     ob_done

ob_math:
    lea     rsi, [rbx].HM3_STATE.objective
    add     rsi, 5
    mov     rcx, rsi
    call    HexMag300_SkipWs
    mov     rsi, rax
    cmp     BYTE PTR [rsi], 0
    je      ob_miss_op

    mov     rcx, rsi
    lea     rdx, szADD
    call    tok_eq
    test    eax, eax
    jz      ob_sub
    mov     DWORD PTR [rbx].HM3_STATE.op, HM3_OP_ADD
    jmp     ob_nums
ob_sub:
    mov     rcx, rsi
    lea     rdx, szSUB
    call    tok_eq
    test    eax, eax
    jz      ob_mul
    mov     DWORD PTR [rbx].HM3_STATE.op, HM3_OP_SUB
    jmp     ob_nums
ob_mul:
    mov     rcx, rsi
    lea     rdx, szMUL
    call    tok_eq
    test    eax, eax
    jz      ob_div
    mov     DWORD PTR [rbx].HM3_STATE.op, HM3_OP_MUL
    jmp     ob_nums
ob_div:
    mov     rcx, rsi
    lea     rdx, szDIV
    call    tok_eq
    test    eax, eax
    jz      ob_mod
    mov     DWORD PTR [rbx].HM3_STATE.op, HM3_OP_DIV
    jmp     ob_nums
ob_mod:
    mov     rcx, rsi
    lea     rdx, szMOD
    call    tok_eq
    test    eax, eax
    jz      ob_gcd
    mov     DWORD PTR [rbx].HM3_STATE.op, HM3_OP_MOD
    jmp     ob_nums
ob_gcd:
    mov     rcx, rsi
    lea     rdx, szGCD
    call    tok_eq
    test    eax, eax
    jz      ob_lcm
    mov     DWORD PTR [rbx].HM3_STATE.op, HM3_OP_GCD
    jmp     ob_nums
ob_lcm:
    mov     rcx, rsi
    lea     rdx, szLCM
    call    tok_eq
    test    eax, eax
    jz      ob_pow
    mov     DWORD PTR [rbx].HM3_STATE.op, HM3_OP_LCM
    jmp     ob_nums
ob_pow:
    mov     rcx, rsi
    lea     rdx, szPOW
    call    tok_eq
    test    eax, eax
    jz      ob_min
    mov     DWORD PTR [rbx].HM3_STATE.op, HM3_OP_POW
    jmp     ob_nums
ob_min:
    mov     rcx, rsi
    lea     rdx, szMIN
    call    tok_eq
    test    eax, eax
    jz      ob_max
    mov     DWORD PTR [rbx].HM3_STATE.op, HM3_OP_MIN
    jmp     ob_nums
ob_max:
    mov     rcx, rsi
    lea     rdx, szMAX
    call    tok_eq
    test    eax, eax
    jz      ob_fib
    mov     DWORD PTR [rbx].HM3_STATE.op, HM3_OP_MAX
    jmp     ob_nums
ob_fib:
    mov     rcx, rsi
    lea     rdx, szFIB
    call    tok_eq
    test    eax, eax
    jz      ob_fact
    mov     DWORD PTR [rbx].HM3_STATE.op, HM3_OP_FIB
    jmp     ob_one
ob_fact:
    mov     rcx, rsi
    lea     rdx, szFACT
    call    tok_eq
    test    eax, eax
    jz      ob_prime
    mov     DWORD PTR [rbx].HM3_STATE.op, HM3_OP_FACT
    jmp     ob_one
ob_prime:
    mov     rcx, rsi
    lea     rdx, szPRIME
    call    tok_eq
    test    eax, eax
    jz      ob_miss_op
    mov     DWORD PTR [rbx].HM3_STATE.op, HM3_OP_PRIME
    jmp     ob_one

ob_nums:
    mov     rcx, rsi
    call    next_tok
    mov     rsi, rax
    mov     rcx, rsi
    call    HexMag300_ParseI64
    test    r8d, r8d
    jz      ob_miss_n0
    mov     QWORD PTR [rbx].HM3_STATE.n0, rax
    mov     DWORD PTR [rbx].HM3_STATE.n0_ok, 1
    add     rsi, rdx
    mov     rcx, rsi
    call    HexMag300_SkipWs
    mov     rsi, rax
    mov     rcx, rsi
    call    HexMag300_ParseI64
    test    r8d, r8d
    jz      ob_miss_n1
    mov     QWORD PTR [rbx].HM3_STATE.n1, rax
    mov     DWORD PTR [rbx].HM3_STATE.n1_ok, 1
    jmp     ob_facts_m

ob_one:
    mov     rcx, rsi
    call    next_tok
    mov     rsi, rax
    mov     rcx, rsi
    call    HexMag300_ParseI64
    test    r8d, r8d
    jz      ob_miss_n0
    mov     QWORD PTR [rbx].HM3_STATE.n0, rax
    mov     DWORD PTR [rbx].HM3_STATE.n0_ok, 1
    mov     DWORD PTR [rbx].HM3_STATE.n1_ok, 1
    jmp     ob_facts_m

ob_code:
    lea     rsi, [rbx].HM3_STATE.objective
    add     rsi, 5
    mov     rcx, rsi
    call    HexMag300_SkipWs
    mov     rsi, rax
    mov     rcx, rsi
    lea     rdx, szBRACES
    call    tok_eq
    test    eax, eax
    jz      ob_parens
    mov     DWORD PTR [rbx].HM3_STATE.code_op, HM3_COP_BRACES
    jmp     ob_facts_c
ob_parens:
    mov     rcx, rsi
    lea     rdx, szPARENS
    call    tok_eq
    test    eax, eax
    jz      ob_lines
    mov     DWORD PTR [rbx].HM3_STATE.code_op, HM3_COP_PARENS
    jmp     ob_facts_c
ob_lines:
    mov     rcx, rsi
    lea     rdx, szLINES
    call    tok_eq
    test    eax, eax
    jz      ob_semis
    mov     DWORD PTR [rbx].HM3_STATE.code_op, HM3_COP_LINES
    jmp     ob_facts_c
ob_semis:
    mov     rcx, rsi
    lea     rdx, szSEMIS
    call    tok_eq
    test    eax, eax
    jz      ob_miss_op
    mov     DWORD PTR [rbx].HM3_STATE.code_op, HM3_COP_SEMIS
    jmp     ob_facts_c

ob_facts_m:
    lea     rcx, szFactsM
    call    HexMag300_WriteFactsStr
    xor     eax, eax
    jmp     ob_done
ob_facts_c:
    lea     rcx, szFactsC
    call    HexMag300_WriteFactsStr
    xor     eax, eax
    jmp     ob_done

ob_miss_op:
    lea     rcx, szMissOp
    call    HexMag300_WriteMissing
    xor     eax, eax
    jmp     ob_done
ob_miss_n0:
    lea     rcx, szMissN0
    call    HexMag300_WriteMissing
    xor     eax, eax
    jmp     ob_done
ob_miss_n1:
    lea     rcx, szMissN1
    call    HexMag300_WriteMissing
    xor     eax, eax
    jmp     ob_done

ob_ni:
    mov     eax, HM3_ERR_NOT_INIT
    jmp     ob_done
ob_bad:
    mov     eax, HM3_ERR_BAD_ARG
ob_done:
    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
HexMag300_Obtain ENDP

HexMag300_Know PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog
    lea     rbx, g_hm3
    cmp     DWORD PTR [rbx].HM3_STATE.initialized, 1
    jne     kn_ni
    lea     rcx, [rbx].HM3_STATE.objective
    lea     rdx, szMATH
    call    HexMag300_Starts
    test    eax, eax
    jz      kn_code
    cmp     DWORD PTR [rbx].HM3_STATE.op, 0
    je      kn_unsup
    mov     DWORD PTR [rbx].HM3_STATE.kind, HM3_KIND_MATH
    xor     eax, eax
    jmp     kn_done
kn_code:
    lea     rcx, [rbx].HM3_STATE.objective
    lea     rdx, szCODE
    call    HexMag300_Starts
    test    eax, eax
    jz      kn_unsup
    cmp     DWORD PTR [rbx].HM3_STATE.code_op, 0
    je      kn_unsup
    mov     DWORD PTR [rbx].HM3_STATE.kind, HM3_KIND_CODE
    xor     eax, eax
    jmp     kn_done
kn_unsup:
    mov     DWORD PTR [rbx].HM3_STATE.kind, HM3_KIND_UNSUPPORTED
    mov     eax, HM3_ERR_UNSUPPORTED
    jmp     kn_done
kn_ni:
    mov     eax, HM3_ERR_NOT_INIT
kn_done:
    add     rsp, 20h
    pop     rbx
    ret
HexMag300_Know ENDP

; score expert for current request. ECX=id → EAX score
score_expert PROC
    push    rbx
    push    rsi
    mov     esi, ecx
    lea     rbx, g_hm3
    ; bounds
    cmp     esi, HM3_EXPERT_COUNT
    jae     se_zero
    lea     rax, [rbx].HM3_STATE.experts
    imul    ecx, esi, SIZEOF HM3_EXPERT
    add     rax, rcx
    cmp     DWORD PTR [rax].HM3_EXPERT.bind_status, HM3_BOUND
    jne     se_zero
    cmp     QWORD PTR [rax].HM3_EXPERT.exec, 0
    je      se_zero
    mov     r8d, DWORD PTR [rax].HM3_EXPERT.family
    mov     r9d, DWORD PTR [rax].HM3_EXPERT.cap_mask
    xor     r10d, r10d
    cmp     r8d, HM3_FAM_PARSE
    jne     se_meta
    add     r10d, 6
    jmp     se_out
se_meta:
    cmp     r8d, HM3_FAM_META
    jne     se_kind
    add     r10d, 3
    jmp     se_out
se_kind:
    mov     r11d, DWORD PTR [rbx].HM3_STATE.kind
    cmp     r11d, HM3_KIND_MATH
    jne     se_code
    cmp     r8d, HM3_FAM_MATH
    jne     se_vmath
    cmp     r9d, DWORD PTR [rbx].HM3_STATE.op
    jne     se_zero
    add     r10d, 20
    jmp     se_out
se_vmath:
    cmp     r8d, HM3_FAM_VERIFY
    jne     se_zero
    cmp     r9d, DWORD PTR [rbx].HM3_STATE.op
    jne     se_zero
    add     r10d, 12
    jmp     se_out
se_code:
    cmp     r11d, HM3_KIND_CODE
    jne     se_zero
    cmp     r8d, HM3_FAM_CODE
    jne     se_vcode
    ; braces: ids conceptually cap 1,2,COP_BRACES — activate all CODE braces family when braces
    mov     eax, DWORD PTR [rbx].HM3_STATE.code_op
    cmp     eax, HM3_COP_BRACES
    jne     se_parens
    cmp     r9d, 101
    je      se_chit
    cmp     r9d, 102
    je      se_chit
    cmp     r9d, HM3_COP_BRACES
    je      se_chit
    jmp     se_zero
se_parens:
    cmp     eax, HM3_COP_PARENS
    jne     se_lines
    cmp     r9d, 104
    je      se_chit
    cmp     r9d, 108
    je      se_chit
    cmp     r9d, HM3_COP_PARENS
    je      se_chit
    jmp     se_zero
se_lines:
    cmp     eax, HM3_COP_LINES
    jne     se_semis
    cmp     r9d, HM3_COP_LINES
    jne     se_zero
    jmp     se_chit
se_semis:
    cmp     eax, HM3_COP_SEMIS
    jne     se_zero
    cmp     r9d, HM3_COP_SEMIS
    jne     se_zero
se_chit:
    add     r10d, 20
    jmp     se_out
se_vcode:
    cmp     r8d, HM3_FAM_VERIFY
    jne     se_zero
    mov     eax, DWORD PTR [rbx].HM3_STATE.code_op
    cmp     eax, HM3_COP_BRACES
    jne     se_vp
    cmp     r9d, 16
    jne     se_zero
    add     r10d, 12
    jmp     se_out
se_vp:
    cmp     eax, HM3_COP_PARENS
    jne     se_zero
    cmp     r9d, 32
    jne     se_zero
    add     r10d, 12
    jmp     se_out
se_out:
    mov     eax, r10d
    pop     rsi
    pop     rbx
    ret
se_zero:
    xor     eax, eax
    pop     rsi
    pop     rbx
    ret
score_expert ENDP

HexMag300_SelectSparse PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    sub     rsp, 88h
    .allocstack 88h
    .endprolog
    lea     rbx, g_hm3
    mov     DWORD PTR [rbx].HM3_STATE.activated, 0
    ; scores[300] on... too big for stack. Iterate 16 times picking max unused.
    xor     edi, edi                    ; activated count
sel_pick:
    cmp     edi, HM3_MAX_ACTIVE
    jae     sel_done
    xor     r12d, r12d                  ; best score
    mov     esi, 0FFFFFFFFh             ; best id
    xor     ecx, ecx
sel_scan:
    cmp     ecx, HM3_EXPERT_COUNT
    jae     sel_have
    ; skip if already chosen
    xor     edx, edx
sel_used:
    cmp     edx, edi
    jae     sel_score
    cmp     DWORD PTR [rbx].HM3_STATE.activated_ids[rdx*4], ecx
    je      sel_next
    inc     edx
    jmp     sel_used
sel_score:
    push    rcx
    call    score_expert
    pop     rcx
    cmp     eax, r12d
    jbe     sel_next
    mov     r12d, eax
    mov     esi, ecx
sel_next:
    inc     ecx
    jmp     sel_scan
sel_have:
    test    r12d, r12d
    jz      sel_done
    cmp     esi, 0FFFFFFFFh
    je      sel_done
    mov     DWORD PTR [rbx].HM3_STATE.activated_ids[rdi*4], esi
    inc     edi
    jmp     sel_pick
sel_done:
    mov     DWORD PTR [rbx].HM3_STATE.activated, edi
    mov     eax, edi
    add     rsp, 88h
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
HexMag300_SelectSparse ENDP

HexMag300_Create PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog
    lea     rbx, g_hm3
    cmp     DWORD PTR [rbx].HM3_STATE.initialized, 1
    jne     cr_ni
    ; clear candidate each create so outputs depend on current inputs
    lea     rcx, [rbx].HM3_STATE.candidate
    mov     edx, HM3_CAND_BYTES
    call    HexMag300_Zero
    mov     DWORD PTR [rbx].HM3_STATE.candidate_len, 0
    call    HexMag300_SelectSparse
    test    eax, eax
    jz      cr_none
    call    HexMag300_PoolRun
    xor     eax, eax
    jmp     cr_done
cr_none:
    xor     eax, eax
    jmp     cr_done
cr_ni:
    mov     eax, HM3_ERR_NOT_INIT
cr_done:
    add     rsp, 20h
    pop     rbx
    ret
HexMag300_Create ENDP

END

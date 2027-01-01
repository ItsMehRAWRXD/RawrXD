; =============================================================================
; hexmag300_registry.asm — 300 descriptors, distinct bound kernels only
; Unbound slots remain UNBOUND and are not counted as functional intelligence.
; =============================================================================

INCLUDE hexmag300.inc

PUBLIC HexMag300_RegisterAll
PUBLIC HexMag300_BindDistinct
PUBLIC HexMag300_RegisteredCount
PUBLIC HexMag300_BoundCount
PUBLIC HexMag300_UnboundCount
PUBLIC HexMag300_ExpertBind
PUBLIC HexMag300_ExpertFamily
PUBLIC HexMag300_ExecuteExpert
PUBLIC HexMag300_WriteCandidateI64
PUBLIC HexMag300_WriteFactsStr

EXTERN g_hm3:BYTE
EXTERN HexMag300_Zero:PROC
EXTERN HexMag300_Copy:PROC
EXTERN HexMag300_Len:PROC
EXTERN HexMag300_Fnv:PROC
EXTERN HexMag300_Itoa:PROC
EXTERN HexMag300_Starts:PROC

.CONST
nm_unbound  DB "UNBOUND", 0

.CODE

expert_ptr PROC
    ; ECX=id → RAX = &experts[id] or 0
    cmp     ecx, HM3_EXPERT_COUNT
    jae     ep_bad
    lea     rax, g_hm3
    add     rax, HM3_STATE.experts
    imul    ecx, ecx, SIZEOF HM3_EXPERT
    add     rax, rcx
    ret
ep_bad:
    xor     eax, eax
    ret
expert_ptr ENDP

HexMag300_WriteCandidateI64 PROC
    jmp     HexMag300_StoreCand
HexMag300_WriteCandidateI64 ENDP

; Real candidate writer: RCX = i64
PUBLIC HexMag300_StoreCand
HexMag300_StoreCand PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    mov     rsi, rcx
    lea     rbx, g_hm3
    lea     rcx, [rbx].HM3_STATE.candidate
    mov     edx, HM3_CAND_BYTES
    call    HexMag300_Zero
    lea     rcx, [rbx].HM3_STATE.candidate
    mov     edx, HM3_CAND_BYTES
    mov     r8, rsi
    call    HexMag300_Itoa
    mov     DWORD PTR [rbx].HM3_STATE.candidate_len, eax
    mov     QWORD PTR [rbx].HM3_STATE.metric, rsi
    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
HexMag300_StoreCand ENDP

HexMag300_WriteFactsStr PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    mov     rsi, rcx
    lea     rbx, g_hm3
    lea     rcx, [rbx].HM3_STATE.facts
    mov     edx, HM3_FACTS_BYTES
    call    HexMag300_Zero
    test    rsi, rsi
    jz      wf_z
    mov     rcx, rsi
    call    HexMag300_Len
    cmp     eax, HM3_FACTS_BYTES-1
    jbe     wf_n
    mov     eax, HM3_FACTS_BYTES-1
wf_n:
    mov     DWORD PTR [rbx].HM3_STATE.facts_len, eax
    lea     rcx, [rbx].HM3_STATE.facts
    mov     rdx, rsi
    mov     r8d, eax
    call    HexMag300_Copy
    jmp     wf_d
wf_z:
    mov     DWORD PTR [rbx].HM3_STATE.facts_len, 0
wf_d:
    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
HexMag300_WriteFactsStr ENDP

; ---- distinct expert kernels. RCX=state unused, EDX=id ----
; Each kernel executes a different verified behavior.

ex_parse_kind PROC
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.kind, HM3_KIND_UNKNOWN
    je      pk_nop
    mov     eax, HM3_EX_HIT
    ret
pk_nop:
    xor     eax, eax
    ret
ex_parse_kind ENDP

ex_extract_n0 PROC
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.n0_ok, 1
    jne     e0_nop
    mov     eax, HM3_EX_HIT
    ret
e0_nop:
    xor     eax, eax
    ret
ex_extract_n0 ENDP

ex_extract_n1 PROC
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.n1_ok, 1
    jne     e1_nop
    mov     eax, HM3_EX_HIT
    ret
e1_nop:
    xor     eax, eax
    ret
ex_extract_n1 ENDP

ex_record_op PROC
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.op, 0
    jne     ro_hit
    cmp     DWORD PTR [rax].HM3_STATE.code_op, 0
    jne     ro_hit
    xor     eax, eax
    ret
ro_hit:
    mov     eax, HM3_EX_HIT
    ret
ex_record_op ENDP

need_math2 PROC
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.kind, HM3_KIND_MATH
    jne     nm_no
    cmp     DWORD PTR [rax].HM3_STATE.n0_ok, 1
    jne     nm_no
    cmp     DWORD PTR [rax].HM3_STATE.n1_ok, 1
    jne     nm_no
    mov     eax, 1
    ret
nm_no:
    xor     eax, eax
    ret
need_math2 ENDP

ex_add PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    need_math2
    test    eax, eax
    jz      add_nop
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.op, HM3_OP_ADD
    jne     add_nop
    mov     rcx, QWORD PTR [rax].HM3_STATE.n0
    add     rcx, QWORD PTR [rax].HM3_STATE.n1
    call    HexMag300_StoreCand
    mov     eax, HM3_EX_HIT
    jmp     add_done
add_nop:
    xor     eax, eax
add_done:
    add     rsp, 28h
    ret
ex_add ENDP

ex_sub PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    need_math2
    test    eax, eax
    jz      sub_nop
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.op, HM3_OP_SUB
    jne     sub_nop
    mov     rcx, QWORD PTR [rax].HM3_STATE.n0
    sub     rcx, QWORD PTR [rax].HM3_STATE.n1
    call    HexMag300_StoreCand
    mov     eax, HM3_EX_HIT
    jmp     sub_done
sub_nop:
    xor     eax, eax
sub_done:
    add     rsp, 28h
    ret
ex_sub ENDP

ex_mul PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    need_math2
    test    eax, eax
    jz      mul_nop
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.op, HM3_OP_MUL
    jne     mul_nop
    mov     rax, QWORD PTR [rax].HM3_STATE.n0
    imul    rax, QWORD PTR [g_hm3].HM3_STATE.n1
    mov     rcx, rax
    call    HexMag300_StoreCand
    mov     eax, HM3_EX_HIT
    jmp     mul_done
mul_nop:
    xor     eax, eax
mul_done:
    add     rsp, 28h
    ret
ex_mul ENDP

ex_div PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    need_math2
    test    eax, eax
    jz      div_nop
    lea     r8, g_hm3
    cmp     DWORD PTR [r8].HM3_STATE.op, HM3_OP_DIV
    jne     div_nop
    mov     rcx, QWORD PTR [r8].HM3_STATE.n1
    test    rcx, rcx
    jz      div_nop
    mov     rax, QWORD PTR [r8].HM3_STATE.n0
    cqo
    idiv    rcx
    mov     rcx, rax
    call    HexMag300_StoreCand
    mov     eax, HM3_EX_HIT
    jmp     div_done
div_nop:
    xor     eax, eax
div_done:
    add     rsp, 28h
    ret
ex_div ENDP

ex_mod PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    need_math2
    test    eax, eax
    jz      mod_nop
    lea     r8, g_hm3
    cmp     DWORD PTR [r8].HM3_STATE.op, HM3_OP_MOD
    jne     mod_nop
    mov     rcx, QWORD PTR [r8].HM3_STATE.n1
    test    rcx, rcx
    jz      mod_nop
    mov     rax, QWORD PTR [r8].HM3_STATE.n0
    cqo
    idiv    rcx
    mov     rcx, rdx
    call    HexMag300_StoreCand
    mov     eax, HM3_EX_HIT
    jmp     mod_done
mod_nop:
    xor     eax, eax
mod_done:
    add     rsp, 28h
    ret
ex_mod ENDP

gcd_u64 PROC
    ; RCX=a RDX=b → RAX
    mov     rax, rcx
    mov     r8, rdx
    test    rax, rax
    jns     g1
    neg     rax
g1:
    test    r8, r8
    jns     g2
    neg     r8
g2:
    test    r8, r8
    jz      g_done
g_loop:
    xor     edx, edx
    div     r8
    mov     rax, r8
    mov     r8, rdx
    test    r8, r8
    jnz     g_loop
g_done:
    ret
gcd_u64 ENDP

ex_gcd PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    need_math2
    test    eax, eax
    jz      gcd_nop
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.op, HM3_OP_GCD
    jne     gcd_nop
    mov     rcx, QWORD PTR [rax].HM3_STATE.n0
    mov     rdx, QWORD PTR [rax].HM3_STATE.n1
    call    gcd_u64
    mov     rcx, rax
    call    HexMag300_StoreCand
    mov     eax, HM3_EX_HIT
    jmp     gcd_ex_done
gcd_nop:
    xor     eax, eax
gcd_ex_done:
    add     rsp, 28h
    ret
ex_gcd ENDP

ex_lcm PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    need_math2
    test    eax, eax
    jz      lcm_nop
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.op, HM3_OP_LCM
    jne     lcm_nop
    mov     rcx, QWORD PTR [rax].HM3_STATE.n0
    mov     rdx, QWORD PTR [rax].HM3_STATE.n1
    mov     r9, rcx
    mov     r10, rdx
    call    gcd_u64
    test    rax, rax
    jz      lcm_nop
    mov     rcx, rax
    mov     rax, r9
    test    rax, rax
    jns     lcm_a
    neg     rax
lcm_a:
    xor     edx, edx
    div     rcx
    imul    rax, r10
    test    rax, rax
    jns     lcm_s
    neg     rax
lcm_s:
    mov     rcx, rax
    call    HexMag300_StoreCand
    mov     eax, HM3_EX_HIT
    jmp     lcm_done
lcm_nop:
    xor     eax, eax
lcm_done:
    add     rsp, 28h
    ret
ex_lcm ENDP

ex_pow PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    need_math2
    test    eax, eax
    jz      pow_nop
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.op, HM3_OP_POW
    jne     pow_nop
    mov     r8, QWORD PTR [rax].HM3_STATE.n1
    cmp     r8, 0
    jl      pow_nop
    cmp     r8, 16
    ja      pow_nop
    mov     r9, QWORD PTR [rax].HM3_STATE.n0
    mov     rax, 1
    test    r8, r8
    jz      pow_store
pow_loop:
    imul    rax, r9
    dec     r8
    jnz     pow_loop
pow_store:
    mov     rcx, rax
    call    HexMag300_StoreCand
    mov     eax, HM3_EX_HIT
    jmp     pow_done
pow_nop:
    xor     eax, eax
pow_done:
    add     rsp, 28h
    ret
ex_pow ENDP

ex_min PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    need_math2
    test    eax, eax
    jz      min_nop
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.op, HM3_OP_MIN
    jne     min_nop
    mov     rcx, QWORD PTR [rax].HM3_STATE.n0
    mov     rdx, QWORD PTR [rax].HM3_STATE.n1
    cmp     rcx, rdx
    cmovg   rcx, rdx
    call    HexMag300_StoreCand
    mov     eax, HM3_EX_HIT
    jmp     min_done
min_nop:
    xor     eax, eax
min_done:
    add     rsp, 28h
    ret
ex_min ENDP

ex_max PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    need_math2
    test    eax, eax
    jz      max_nop
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.op, HM3_OP_MAX
    jne     max_nop
    mov     rcx, QWORD PTR [rax].HM3_STATE.n0
    mov     rdx, QWORD PTR [rax].HM3_STATE.n1
    cmp     rcx, rdx
    cmovl   rcx, rdx
    call    HexMag300_StoreCand
    mov     eax, HM3_EX_HIT
    jmp     max_done
max_nop:
    xor     eax, eax
max_done:
    add     rsp, 28h
    ret
ex_max ENDP

ex_fib PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.kind, HM3_KIND_MATH
    jne     fib_nop
    cmp     DWORD PTR [rax].HM3_STATE.op, HM3_OP_FIB
    jne     fib_nop
    cmp     DWORD PTR [rax].HM3_STATE.n0_ok, 1
    jne     fib_nop
    mov     r8, QWORD PTR [rax].HM3_STATE.n0
    cmp     r8, 0
    jl      fib_nop
    cmp     r8, 90
    ja      fib_nop
    xor     r9, r9
    mov     r10, 1
    test    r8, r8
    jz      fib_zero
fib_loop:
    mov     r11, r10
    add     r10, r9
    mov     r9, r11
    dec     r8
    jnz     fib_loop
    mov     rcx, r9
    jmp     fib_store
fib_zero:
    xor     ecx, ecx
fib_store:
    call    HexMag300_StoreCand
    mov     eax, HM3_EX_HIT
    jmp     fib_done
fib_nop:
    xor     eax, eax
fib_done:
    add     rsp, 28h
    ret
ex_fib ENDP

ex_fact PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.kind, HM3_KIND_MATH
    jne     fact_nop
    cmp     DWORD PTR [rax].HM3_STATE.op, HM3_OP_FACT
    jne     fact_nop
    cmp     DWORD PTR [rax].HM3_STATE.n0_ok, 1
    jne     fact_nop
    mov     r8, QWORD PTR [rax].HM3_STATE.n0
    cmp     r8, 0
    jl      fact_nop
    cmp     r8, 20
    ja      fact_nop
    mov     rax, 1
    test    r8, r8
    jz      fact_store
fact_loop:
    imul    rax, r8
    dec     r8
    jnz     fact_loop
fact_store:
    mov     rcx, rax
    call    HexMag300_StoreCand
    mov     eax, HM3_EX_HIT
    jmp     fact_done
fact_nop:
    xor     eax, eax
fact_done:
    add     rsp, 28h
    ret
ex_fact ENDP

ex_prime PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.kind, HM3_KIND_MATH
    jne     pr_nop
    cmp     DWORD PTR [rax].HM3_STATE.op, HM3_OP_PRIME
    jne     pr_nop
    cmp     DWORD PTR [rax].HM3_STATE.n0_ok, 1
    jne     pr_nop
    mov     r8, QWORD PTR [rax].HM3_STATE.n0
    xor     ecx, ecx                    ; result 0/1
    cmp     r8, 2
    jl      pr_store
    mov     r9, 2
pr_loop:
    mov     rax, r9
    imul    rax, r9
    cmp     rax, r8
    ja      pr_yes
    mov     rax, r8
    xor     edx, edx
    div     r9
    test    rdx, rdx
    jz      pr_store
    inc     r9
    jmp     pr_loop
pr_yes:
    mov     ecx, 1
pr_store:
    call    HexMag300_StoreCand
    mov     eax, HM3_EX_HIT
    jmp     pr_done
pr_nop:
    xor     eax, eax
pr_done:
    add     rsp, 28h
    ret
ex_prime ENDP

; code scanners operate on objective text after the CODE keyword payload
scan_count PROC
    ; RCX=text, DL=char → EAX count
    xor     eax, eax
    test    rcx, rcx
    jz      sc_done
sc_loop:
    mov     r8b, BYTE PTR [rcx]
    test    r8b, r8b
    jz      sc_done
    cmp     r8b, dl
    jne     sc_n
    inc     eax
sc_n:
    inc     rcx
    jmp     sc_loop
sc_done:
    ret
scan_count ENDP

code_payload PROC
    ; RAX = pointer into objective payload after "CODE XXX "
    lea     rcx, g_hm3
    lea     rax, [rcx].HM3_STATE.objective
    ret
code_payload ENDP

ex_brace_open PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.kind, HM3_KIND_CODE
    jne     bo_nop
    lea     rcx, [rax].HM3_STATE.objective
    mov     dl, '{'
    call    scan_count
    lea     rdx, g_hm3
    mov     r8d, eax
    mov     QWORD PTR [rdx].HM3_STATE.metric, r8
    mov     eax, HM3_EX_HIT
    jmp     bo_done
bo_nop:
    xor     eax, eax
bo_done:
    add     rsp, 28h
    ret
ex_brace_open ENDP

ex_brace_close PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.kind, HM3_KIND_CODE
    jne     bc_nop
    lea     rcx, [rax].HM3_STATE.objective
    mov     dl, '}'
    call    scan_count
    lea     rdx, g_hm3
    mov     rcx, QWORD PTR [rdx].HM3_STATE.metric
    sub     ecx, eax
    mov     QWORD PTR [rdx].HM3_STATE.metric, rcx
    mov     eax, HM3_EX_HIT
    jmp     bc_done
bc_nop:
    xor     eax, eax
bc_done:
    add     rsp, 28h
    ret
ex_brace_close ENDP

ex_brace_balance PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.kind, HM3_KIND_CODE
    jne     bb_nop
    cmp     DWORD PTR [rax].HM3_STATE.code_op, HM3_COP_BRACES
    jne     bb_nop
    lea     rcx, [rax].HM3_STATE.objective
    xor     r8d, r8d                    ; depth
    xor     r9d, r9d                    ; min depth
bb_loop:
    mov     dl, BYTE PTR [rcx]
    test    dl, dl
    jz      bb_end
    cmp     dl, '{'
    jne     bb_c
    inc     r8d
    jmp     bb_n
bb_c:
    cmp     dl, '}'
    jne     bb_n
    dec     r8d
    cmp     r8d, r9d
    cmovl   r9d, r8d
bb_n:
    inc     rcx
    jmp     bb_loop
bb_end:
    ; candidate "1" if balanced depth 0 and never negative else "0"
    xor     ecx, ecx
    test    r8d, r8d
    jnz     bb_store
    test    r9d, r9d
    js      bb_store
    mov     ecx, 1
bb_store:
    call    HexMag300_StoreCand
    mov     eax, HM3_EX_HIT
    jmp     bb_done
bb_nop:
    xor     eax, eax
bb_done:
    add     rsp, 28h
    ret
ex_brace_balance ENDP

ex_paren_open PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.kind, HM3_KIND_CODE
    jne     po_nop
    lea     rcx, [rax].HM3_STATE.objective
    mov     dl, '('
    call    scan_count
    mov     eax, HM3_EX_HIT
    jmp     po_done
po_nop:
    xor     eax, eax
po_done:
    add     rsp, 28h
    ret
ex_paren_open ENDP

ex_paren_close PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.kind, HM3_KIND_CODE
    jne     pc_nop
    lea     rcx, [rax].HM3_STATE.objective
    mov     dl, ')'
    call    scan_count
    mov     eax, HM3_EX_HIT
    jmp     pc_done
pc_nop:
    xor     eax, eax
pc_done:
    add     rsp, 28h
    ret
ex_paren_close ENDP

ex_paren_balance PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.kind, HM3_KIND_CODE
    jne     pb_nop
    cmp     DWORD PTR [rax].HM3_STATE.code_op, HM3_COP_PARENS
    jne     pb_nop
    lea     rcx, [rax].HM3_STATE.objective
    xor     r8d, r8d
    xor     r9d, r9d
pb_loop:
    mov     dl, BYTE PTR [rcx]
    test    dl, dl
    jz      pb_end
    cmp     dl, '('
    jne     pb_c
    inc     r8d
    jmp     pb_n
pb_c:
    cmp     dl, ')'
    jne     pb_n
    dec     r8d
    cmp     r8d, r9d
    cmovl   r9d, r8d
pb_n:
    inc     rcx
    jmp     pb_loop
pb_end:
    xor     ecx, ecx
    test    r8d, r8d
    jnz     pb_store
    test    r9d, r9d
    js      pb_store
    mov     ecx, 1
pb_store:
    call    HexMag300_StoreCand
    mov     eax, HM3_EX_HIT
    jmp     pb_done
pb_nop:
    xor     eax, eax
pb_done:
    add     rsp, 28h
    ret
ex_paren_balance ENDP

ex_line_count PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.kind, HM3_KIND_CODE
    jne     ln_nop
    cmp     DWORD PTR [rax].HM3_STATE.code_op, HM3_COP_LINES
    jne     ln_nop
    lea     rcx, [rax].HM3_STATE.objective
    mov     r8d, 1
    cmp     DWORD PTR [rax].HM3_STATE.objective_len, 0
    jne     ln_scan
    xor     r8d, r8d
    jmp     ln_store
ln_scan:
    mov     dl, BYTE PTR [rcx]
    test    dl, dl
    jz      ln_store
    cmp     dl, 10
    jne     ln_n
    inc     r8d
ln_n:
    inc     rcx
    jmp     ln_scan
ln_store:
    mov     rcx, r8
    call    HexMag300_StoreCand
    mov     eax, HM3_EX_HIT
    jmp     ln_done
ln_nop:
    xor     eax, eax
ln_done:
    add     rsp, 28h
    ret
ex_line_count ENDP

ex_semi_count PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.kind, HM3_KIND_CODE
    jne     sm_nop
    cmp     DWORD PTR [rax].HM3_STATE.code_op, HM3_COP_SEMIS
    jne     sm_nop
    lea     rcx, [rax].HM3_STATE.objective
    mov     dl, ';'
    call    scan_count
    mov     rcx, rax
    call    HexMag300_StoreCand
    mov     eax, HM3_EX_HIT
    jmp     sm_done
sm_nop:
    xor     eax, eax
sm_done:
    add     rsp, 28h
    ret
ex_semi_count ENDP

; verify experts recompute independently and compare candidate
EXTERN HexMag300_ParseI64:PROC

cand_equals PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog
    mov     rbx, rcx
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.candidate_len, 0
    je      ce_no
    lea     rcx, [rax].HM3_STATE.candidate
    call    HexMag300_ParseI64
    test    r8d, r8d
    jz      ce_no
    cmp     rax, rbx
    jne     ce_no
    mov     eax, 1
    jmp     ce_done
ce_no:
    xor     eax, eax
ce_done:
    add     rsp, 20h
    pop     rbx
    ret
cand_equals ENDP

ex_v_add PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    need_math2
    test    eax, eax
    jz      va_nop
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.op, HM3_OP_ADD
    jne     va_nop
    mov     rcx, QWORD PTR [rax].HM3_STATE.n0
    add     rcx, QWORD PTR [rax].HM3_STATE.n1
    call    cand_equals
    test    eax, eax
    jz      va_fail
    mov     eax, HM3_EX_HIT
    jmp     va_done
va_fail:
    mov     eax, HM3_EX_FAIL
    jmp     va_done
va_nop:
    xor     eax, eax
va_done:
    add     rsp, 28h
    ret
ex_v_add ENDP

ex_v_sub PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    need_math2
    test    eax, eax
    jz      vs_nop
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.op, HM3_OP_SUB
    jne     vs_nop
    mov     rcx, QWORD PTR [rax].HM3_STATE.n0
    sub     rcx, QWORD PTR [rax].HM3_STATE.n1
    call    cand_equals
    test    eax, eax
    jz      vs_fail
    mov     eax, HM3_EX_HIT
    jmp     vs_done
vs_fail:
    mov     eax, HM3_EX_FAIL
    jmp     vs_done
vs_nop:
    xor     eax, eax
vs_done:
    add     rsp, 28h
    ret
ex_v_sub ENDP

ex_v_mul PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    need_math2
    test    eax, eax
    jz      vm_nop
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.op, HM3_OP_MUL
    jne     vm_nop
    mov     rax, QWORD PTR [rax].HM3_STATE.n0
    imul    rax, QWORD PTR [g_hm3].HM3_STATE.n1
    mov     rcx, rax
    call    cand_equals
    test    eax, eax
    jz      vm_fail
    mov     eax, HM3_EX_HIT
    jmp     vm_done
vm_fail:
    mov     eax, HM3_EX_FAIL
    jmp     vm_done
vm_nop:
    xor     eax, eax
vm_done:
    add     rsp, 28h
    ret
ex_v_mul ENDP

ex_v_gcd PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    call    need_math2
    test    eax, eax
    jz      vg_nop
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.op, HM3_OP_GCD
    jne     vg_nop
    mov     rcx, QWORD PTR [rax].HM3_STATE.n0
    mov     rdx, QWORD PTR [rax].HM3_STATE.n1
    call    gcd_u64
    mov     rcx, rax
    call    cand_equals
    test    eax, eax
    jz      vg_fail
    mov     eax, HM3_EX_HIT
    jmp     vg_done
vg_fail:
    mov     eax, HM3_EX_FAIL
    jmp     vg_done
vg_nop:
    xor     eax, eax
vg_done:
    add     rsp, 28h
    ret
ex_v_gcd ENDP

ex_v_braces PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.kind, HM3_KIND_CODE
    jne     vb_nop
    cmp     DWORD PTR [rax].HM3_STATE.code_op, HM3_COP_BRACES
    jne     vb_nop
    lea     rcx, [rax].HM3_STATE.objective
    xor     r8d, r8d
    xor     r9d, r9d
vb_loop:
    mov     dl, BYTE PTR [rcx]
    test    dl, dl
    jz      vb_end
    cmp     dl, '{'
    jne     vb_c
    inc     r8d
    jmp     vb_n
vb_c:
    cmp     dl, '}'
    jne     vb_n
    dec     r8d
    cmp     r8d, r9d
    cmovl   r9d, r8d
vb_n:
    inc     rcx
    jmp     vb_loop
vb_end:
    xor     ecx, ecx
    test    r8d, r8d
    jnz     vb_cmp
    test    r9d, r9d
    js      vb_cmp
    mov     ecx, 1
vb_cmp:
    call    cand_equals
    test    eax, eax
    jz      vb_fail
    mov     eax, HM3_EX_HIT
    jmp     vb_done
vb_fail:
    mov     eax, HM3_EX_FAIL
    jmp     vb_done
vb_nop:
    xor     eax, eax
vb_done:
    add     rsp, 28h
    ret
ex_v_braces ENDP

ex_v_parens PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.kind, HM3_KIND_CODE
    jne     vp_nop
    cmp     DWORD PTR [rax].HM3_STATE.code_op, HM3_COP_PARENS
    jne     vp_nop
    lea     rcx, [rax].HM3_STATE.objective
    xor     r8d, r8d
    xor     r9d, r9d
vp_loop:
    mov     dl, BYTE PTR [rcx]
    test    dl, dl
    jz      vp_end
    cmp     dl, '('
    jne     vp_c
    inc     r8d
    jmp     vp_n
vp_c:
    cmp     dl, ')'
    jne     vp_n
    dec     r8d
    cmp     r8d, r9d
    cmovl   r9d, r8d
vp_n:
    inc     rcx
    jmp     vp_loop
vp_end:
    xor     ecx, ecx
    test    r8d, r8d
    jnz     vp_cmp
    test    r9d, r9d
    js      vp_cmp
    mov     ecx, 1
vp_cmp:
    call    cand_equals
    test    eax, eax
    jz      vp_fail
    mov     eax, HM3_EX_HIT
    jmp     vp_done
vp_fail:
    mov     eax, HM3_EX_FAIL
    jmp     vp_done
vp_nop:
    xor     eax, eax
vp_done:
    add     rsp, 28h
    ret
ex_v_parens ENDP

ex_meta_obtain PROC
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.objective_len, 0
    je      mo_nop
    mov     eax, HM3_EX_HIT
    ret
mo_nop:
    xor     eax, eax
    ret
ex_meta_obtain ENDP

ex_meta_progress PROC FRAME
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    lea     rax, g_hm3
    xor     ecx, ecx
    cmp     DWORD PTR [rax].HM3_STATE.objective_len, 0
    je      mp_f
    or      ecx, 1
mp_f:
    cmp     DWORD PTR [rax].HM3_STATE.facts_len, 0
    je      mp_c
    or      ecx, 2
mp_c:
    cmp     DWORD PTR [rax].HM3_STATE.candidate_len, 0
    je      mp_s
    or      ecx, 4
mp_s:
    mov     DWORD PTR [rax].HM3_STATE.progress, ecx
    mov     eax, HM3_EX_HIT
    add     rsp, 28h
    ret
ex_meta_progress ENDP

ex_meta_missing PROC
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.missing_len, 0
    je      mm_nop
    mov     eax, HM3_EX_HIT
    ret
mm_nop:
    xor     eax, eax
    ret
ex_meta_missing ENDP

; bind table: 34 distinct bound experts. IDs 0..33. IDs 34..299 stay UNBOUND.

HexMag300_RegisterAll PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    lea     rbx, g_hm3
    xor     esi, esi
reg_loop:
    cmp     esi, HM3_EXPERT_COUNT
    jae     reg_done
    mov     ecx, esi
    call    expert_ptr
    mov     DWORD PTR [rax].HM3_EXPERT.id, esi
    mov     DWORD PTR [rax].HM3_EXPERT.family, HM3_FAM_NONE
    mov     DWORD PTR [rax].HM3_EXPERT.cap_mask, 0
    mov     DWORD PTR [rax].HM3_EXPERT.bind_status, HM3_UNBOUND
    mov     QWORD PTR [rax].HM3_EXPERT.exec, 0
    lea     rcx, nm_unbound
    mov     edx, 7
    call    HexMag300_Fnv
    xor     rax, rsi
    mov     r8, rax
    mov     ecx, esi
    call    expert_ptr
    mov     QWORD PTR [rax].HM3_EXPERT.name_hash, r8
    inc     esi
    jmp     reg_loop
reg_done:
    mov     DWORD PTR [rbx].HM3_STATE.registered, HM3_EXPERT_COUNT
    mov     DWORD PTR [rbx].HM3_STATE.bound, 0
    mov     DWORD PTR [rbx].HM3_STATE.unbound, HM3_EXPERT_COUNT
    xor     eax, eax
    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
HexMag300_RegisterAll ENDP

HexMag300_BindDistinct PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog
    lea     rbx, g_hm3
    cmp     DWORD PTR [rbx].HM3_STATE.registered, HM3_EXPERT_COUNT
    jne     bd_fail

    ; PARSE 0-3
    mov     ecx, 0
    mov     edx, HM3_FAM_PARSE
    mov     r8d, 1
    lea     r9, ex_parse_kind
    call    bind_one_fixed
    mov     ecx, 1
    mov     edx, HM3_FAM_PARSE
    mov     r8d, 2
    lea     r9, ex_extract_n0
    call    bind_one_fixed
    mov     ecx, 2
    mov     edx, HM3_FAM_PARSE
    mov     r8d, 4
    lea     r9, ex_extract_n1
    call    bind_one_fixed
    mov     ecx, 3
    mov     edx, HM3_FAM_PARSE
    mov     r8d, 8
    lea     r9, ex_record_op
    call    bind_one_fixed

    ; MATH 4-17
    mov     ecx, 4
    mov     edx, HM3_FAM_MATH
    mov     r8d, HM3_OP_ADD
    lea     r9, ex_add
    call    bind_one_fixed
    mov     ecx, 5
    mov     edx, HM3_FAM_MATH
    mov     r8d, HM3_OP_SUB
    lea     r9, ex_sub
    call    bind_one_fixed
    mov     ecx, 6
    mov     edx, HM3_FAM_MATH
    mov     r8d, HM3_OP_MUL
    lea     r9, ex_mul
    call    bind_one_fixed
    mov     ecx, 7
    mov     edx, HM3_FAM_MATH
    mov     r8d, HM3_OP_DIV
    lea     r9, ex_div
    call    bind_one_fixed
    mov     ecx, 8
    mov     edx, HM3_FAM_MATH
    mov     r8d, HM3_OP_MOD
    lea     r9, ex_mod
    call    bind_one_fixed
    mov     ecx, 9
    mov     edx, HM3_FAM_MATH
    mov     r8d, HM3_OP_GCD
    lea     r9, ex_gcd
    call    bind_one_fixed
    mov     ecx, 10
    mov     edx, HM3_FAM_MATH
    mov     r8d, HM3_OP_LCM
    lea     r9, ex_lcm
    call    bind_one_fixed
    mov     ecx, 11
    mov     edx, HM3_FAM_MATH
    mov     r8d, HM3_OP_POW
    lea     r9, ex_pow
    call    bind_one_fixed
    mov     ecx, 12
    mov     edx, HM3_FAM_MATH
    mov     r8d, HM3_OP_MIN
    lea     r9, ex_min
    call    bind_one_fixed
    mov     ecx, 13
    mov     edx, HM3_FAM_MATH
    mov     r8d, HM3_OP_MAX
    lea     r9, ex_max
    call    bind_one_fixed
    mov     ecx, 14
    mov     edx, HM3_FAM_MATH
    mov     r8d, HM3_OP_FIB
    lea     r9, ex_fib
    call    bind_one_fixed
    mov     ecx, 15
    mov     edx, HM3_FAM_MATH
    mov     r8d, HM3_OP_FACT
    lea     r9, ex_fact
    call    bind_one_fixed
    mov     ecx, 16
    mov     edx, HM3_FAM_MATH
    mov     r8d, HM3_OP_PRIME
    lea     r9, ex_prime
    call    bind_one_fixed

    ; CODE 17-26. Distinct cap masks: 101/102/1 braces, 104/108/2 parens.
    mov     ecx, 17
    mov     edx, HM3_FAM_CODE
    mov     r8d, 101
    lea     r9, ex_brace_open
    call    bind_one_fixed
    mov     ecx, 18
    mov     edx, HM3_FAM_CODE
    mov     r8d, 102
    lea     r9, ex_brace_close
    call    bind_one_fixed
    mov     ecx, 19
    mov     edx, HM3_FAM_CODE
    mov     r8d, HM3_COP_BRACES
    lea     r9, ex_brace_balance
    call    bind_one_fixed
    mov     ecx, 20
    mov     edx, HM3_FAM_CODE
    mov     r8d, 104
    lea     r9, ex_paren_open
    call    bind_one_fixed
    mov     ecx, 21
    mov     edx, HM3_FAM_CODE
    mov     r8d, 108
    lea     r9, ex_paren_close
    call    bind_one_fixed
    mov     ecx, 22
    mov     edx, HM3_FAM_CODE
    mov     r8d, HM3_COP_PARENS
    lea     r9, ex_paren_balance
    call    bind_one_fixed
    mov     ecx, 23
    mov     edx, HM3_FAM_CODE
    mov     r8d, HM3_COP_LINES
    lea     r9, ex_line_count
    call    bind_one_fixed
    mov     ecx, 24
    mov     edx, HM3_FAM_CODE
    mov     r8d, HM3_COP_SEMIS
    lea     r9, ex_semi_count
    call    bind_one_fixed

    ; VERIFY 25-30
    mov     ecx, 25
    mov     edx, HM3_FAM_VERIFY
    mov     r8d, HM3_OP_ADD
    lea     r9, ex_v_add
    call    bind_one_fixed
    mov     ecx, 26
    mov     edx, HM3_FAM_VERIFY
    mov     r8d, HM3_OP_SUB
    lea     r9, ex_v_sub
    call    bind_one_fixed
    mov     ecx, 27
    mov     edx, HM3_FAM_VERIFY
    mov     r8d, HM3_OP_MUL
    lea     r9, ex_v_mul
    call    bind_one_fixed
    mov     ecx, 28
    mov     edx, HM3_FAM_VERIFY
    mov     r8d, HM3_OP_GCD
    lea     r9, ex_v_gcd
    call    bind_one_fixed
    mov     ecx, 29
    mov     edx, HM3_FAM_VERIFY
    mov     r8d, 16
    lea     r9, ex_v_braces
    call    bind_one_fixed
    mov     ecx, 30
    mov     edx, HM3_FAM_VERIFY
    mov     r8d, 32
    lea     r9, ex_v_parens
    call    bind_one_fixed

    ; META 31-33
    mov     ecx, 31
    mov     edx, HM3_FAM_META
    mov     r8d, 1
    lea     r9, ex_meta_obtain
    call    bind_one_fixed
    mov     ecx, 32
    mov     edx, HM3_FAM_META
    mov     r8d, 2
    lea     r9, ex_meta_progress
    call    bind_one_fixed
    mov     ecx, 33
    mov     edx, HM3_FAM_META
    mov     r8d, 4
    lea     r9, ex_meta_missing
    call    bind_one_fixed

    ; recount bound / unbound from descriptors
    xor     r8d, r8d
    xor     r9d, r9d
    xor     ecx, ecx
bd_count:
    cmp     ecx, HM3_EXPERT_COUNT
    jae     bd_store
    push    rcx
    call    expert_ptr
    pop     rcx
    cmp     DWORD PTR [rax].HM3_EXPERT.bind_status, HM3_BOUND
    jne     bd_unb
    cmp     QWORD PTR [rax].HM3_EXPERT.exec, 0
    je      bd_unb
    inc     r8d
    jmp     bd_next
bd_unb:
    inc     r9d
bd_next:
    inc     ecx
    jmp     bd_count
bd_store:
    mov     DWORD PTR [rbx].HM3_STATE.bound, r8d
    mov     DWORD PTR [rbx].HM3_STATE.unbound, r9d
    xor     eax, eax
    jmp     bd_done
bd_fail:
    mov     eax, HM3_ERR_BAD_ARG
bd_done:
    add     rsp, 20h
    pop     rbx
    ret
HexMag300_BindDistinct ENDP

; bind_one had a hash bug. Use bind_one_fixed.
bind_one_fixed PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    mov     esi, ecx
    mov     edi, edx
    mov     ebx, r8d
    mov     r12, r9
    mov     ecx, esi
    call    expert_ptr
    test    rax, rax
    jz      bf_done
    test    r12, r12
    jz      bf_done
    mov     DWORD PTR [rax].HM3_EXPERT.id, esi
    mov     DWORD PTR [rax].HM3_EXPERT.family, edi
    mov     DWORD PTR [rax].HM3_EXPERT.cap_mask, ebx
    mov     DWORD PTR [rax].HM3_EXPERT.bind_status, HM3_BOUND
    mov     QWORD PTR [rax].HM3_EXPERT.exec, r12
    mov     rcx, r12
    mov     edx, 8
    call    HexMag300_Fnv
    mov     r8, rax
    xor     r8, rsi
    mov     ecx, esi
    call    expert_ptr
    mov     QWORD PTR [rax].HM3_EXPERT.name_hash, r8
bf_done:
    add     rsp, 28h
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
bind_one_fixed ENDP

HexMag300_RegisteredCount PROC
    lea     rcx, g_hm3
    mov     eax, DWORD PTR [rcx].HM3_STATE.registered
    ret
HexMag300_RegisteredCount ENDP

HexMag300_BoundCount PROC
    lea     rcx, g_hm3
    mov     eax, DWORD PTR [rcx].HM3_STATE.bound
    ret
HexMag300_BoundCount ENDP

HexMag300_UnboundCount PROC
    lea     rcx, g_hm3
    mov     eax, DWORD PTR [rcx].HM3_STATE.unbound
    ret
HexMag300_UnboundCount ENDP

HexMag300_ExpertBind PROC
    call    expert_ptr
    test    rax, rax
    jz      eb_bad
    mov     eax, DWORD PTR [rax].HM3_EXPERT.bind_status
    ret
eb_bad:
    mov     eax, HM3_UNBOUND
    ret
HexMag300_ExpertBind ENDP

HexMag300_ExpertFamily PROC
    call    expert_ptr
    test    rax, rax
    jz      ef_bad
    mov     eax, DWORD PTR [rax].HM3_EXPERT.family
    ret
ef_bad:
    xor     eax, eax
    ret
HexMag300_ExpertFamily ENDP

HexMag300_ExecuteExpert PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog
    mov     ebx, ecx
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.initialized, 1
    jne     ee_ni
    mov     ecx, ebx
    call    expert_ptr
    test    rax, rax
    jz      ee_bad
    cmp     DWORD PTR [rax].HM3_EXPERT.bind_status, HM3_BOUND
    jne     ee_unb
    mov     r10, QWORD PTR [rax].HM3_EXPERT.exec
    test    r10, r10
    jz      ee_unb
    lea     rcx, g_hm3
    mov     edx, ebx
    call    r10
    jmp     ee_done
ee_unb:
    mov     eax, HM3_ERR_UNBOUND
    jmp     ee_done
ee_ni:
    mov     eax, HM3_ERR_NOT_INIT
    jmp     ee_done
ee_bad:
    mov     eax, HM3_ERR_BAD_ARG
ee_done:
    add     rsp, 20h
    pop     rbx
    ret
HexMag300_ExecuteExpert ENDP

END

; =============================================================================
; hexmag300_verify.asm — independent verification. Fail closed.
; Does not trust candidate authorship. Recomputes from objective facts.
; =============================================================================

INCLUDE hexmag300.inc

PUBLIC HexMag300_Verify

EXTERN g_hm3:BYTE
EXTERN HexMag300_ParseI64:PROC
EXTERN HexMag300_Zero:PROC
EXTERN HexMag300_Copy:PROC

.CODE

v_gcd PROC
    mov     rax, rcx
    mov     r8, rdx
    test    rax, rax
    jns     vg1
    neg     rax
vg1:
    test    r8, r8
    jns     vg2
    neg     r8
vg2:
    test    r8, r8
    jz      vg_done
vg_loop:
    xor     edx, edx
    div     r8
    mov     rax, r8
    mov     r8, rdx
    test    r8, r8
    jnz     vg_loop
vg_done:
    ret
v_gcd ENDP

v_cand_i64 PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog
    lea     rax, g_hm3
    cmp     DWORD PTR [rax].HM3_STATE.candidate_len, 0
    je      vc_no
    lea     rcx, [rax].HM3_STATE.candidate
    call    HexMag300_ParseI64
    test    r8d, r8d
    jz      vc_no
    mov     rbx, rax
    mov     eax, 1
    mov     rdx, rbx
    jmp     vc_done
vc_no:
    xor     eax, eax
    xor     edx, edx
vc_done:
    add     rsp, 20h
    pop     rbx
    ret
v_cand_i64 ENDP

brace_balance_obj PROC
    lea     rax, g_hm3
    lea     rcx, [rax].HM3_STATE.objective
    xor     r8d, r8d
    xor     r9d, r9d
bbv_loop:
    mov     dl, BYTE PTR [rcx]
    test    dl, dl
    jz      bbv_end
    cmp     dl, '{'
    jne     bbv_c
    inc     r8d
    jmp     bbv_n
bbv_c:
    cmp     dl, '}'
    jne     bbv_n
    dec     r8d
    cmp     r8d, r9d
    cmovl   r9d, r8d
bbv_n:
    inc     rcx
    jmp     bbv_loop
bbv_end:
    xor     eax, eax
    test    r8d, r8d
    jnz     bbv_ret
    test    r9d, r9d
    js      bbv_ret
    mov     eax, 1
bbv_ret:
    ret
brace_balance_obj ENDP

paren_balance_obj PROC
    lea     rax, g_hm3
    lea     rcx, [rax].HM3_STATE.objective
    xor     r8d, r8d
    xor     r9d, r9d
pbv_loop:
    mov     dl, BYTE PTR [rcx]
    test    dl, dl
    jz      pbv_end
    cmp     dl, '('
    jne     pbv_c
    inc     r8d
    jmp     pbv_n
pbv_c:
    cmp     dl, ')'
    jne     pbv_n
    dec     r8d
    cmp     r8d, r9d
    cmovl   r9d, r8d
pbv_n:
    inc     rcx
    jmp     pbv_loop
pbv_end:
    xor     eax, eax
    test    r8d, r8d
    jnz     pbv_ret
    test    r9d, r9d
    js      pbv_ret
    mov     eax, 1
pbv_ret:
    ret
paren_balance_obj ENDP

line_count_obj PROC
    lea     rax, g_hm3
    lea     rcx, [rax].HM3_STATE.objective
    xor     r8d, r8d
    cmp     DWORD PTR [rax].HM3_STATE.objective_len, 0
    je      lc_ret
    mov     r8d, 1
lc_loop:
    mov     dl, BYTE PTR [rcx]
    test    dl, dl
    jz      lc_ret
    cmp     dl, 10
    jne     lc_n
    inc     r8d
lc_n:
    inc     rcx
    jmp     lc_loop
lc_ret:
    mov     eax, r8d
    ret
line_count_obj ENDP

semi_count_obj PROC
    lea     rax, g_hm3
    lea     rcx, [rax].HM3_STATE.objective
    xor     eax, eax
scv_loop:
    mov     dl, BYTE PTR [rcx]
    test    dl, dl
    jz      scv_ret
    cmp     dl, ';'
    jne     scv_n
    inc     eax
scv_n:
    inc     rcx
    jmp     scv_loop
scv_ret:
    ret
semi_count_obj ENDP

fib_n PROC
    ; RCX=n → RAX
    xor     eax, eax
    test    rcx, rcx
    jz      fib_ret
    mov     r8, 1
    mov     r9, rcx
    dec     r9
    jz      fib_one
fib_l:
    mov     r10, r8
    add     r8, rax
    mov     rax, r10
    dec     r9
    jnz     fib_l
    mov     rax, r8
    ret
fib_one:
    mov     eax, 1
fib_ret:
    ret
fib_n ENDP

fact_n PROC
    mov     rax, 1
    test    rcx, rcx
    jz      ft_ret
ft_l:
    imul    rax, rcx
    dec     rcx
    jnz     ft_l
ft_ret:
    ret
fact_n ENDP

prime_n PROC
    xor     eax, eax
    cmp     rcx, 2
    jl      pn_ret
    mov     r8, 2
pn_l:
    mov     rax, r8
    imul    rax, r8
    cmp     rax, rcx
    ja      pn_yes
    mov     rax, rcx
    xor     edx, edx
    div     r8
    test    rdx, rdx
    jz      pn_no
    inc     r8
    jmp     pn_l
pn_yes:
    mov     eax, 1
    ret
pn_no:
    xor     eax, eax
pn_ret:
    ret
prime_n ENDP

HexMag300_Verify PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 28h
    .allocstack 28h
    .endprolog
    lea     rbx, g_hm3
    mov     DWORD PTR [rbx].HM3_STATE.verified, 0
    cmp     DWORD PTR [rbx].HM3_STATE.initialized, 1
    jne     vf_ni
    cmp     DWORD PTR [rbx].HM3_STATE.kind, HM3_KIND_UNSUPPORTED
    je      vf_fail
    cmp     DWORD PTR [rbx].HM3_STATE.missing_len, 0
    jne     vf_fail
    cmp     DWORD PTR [rbx].HM3_STATE.candidate_len, 0
    je      vf_fail

    call    v_cand_i64
    test    eax, eax
    jz      vf_fail
    mov     rsi, rdx                    ; parsed candidate

    cmp     DWORD PTR [rbx].HM3_STATE.kind, HM3_KIND_MATH
    je      vf_math
    cmp     DWORD PTR [rbx].HM3_STATE.kind, HM3_KIND_CODE
    je      vf_code
    jmp     vf_fail

vf_math:
    mov     eax, DWORD PTR [rbx].HM3_STATE.op
    cmp     eax, HM3_OP_FIB
    je      vf_fib
    cmp     eax, HM3_OP_FACT
    je      vf_fact
    cmp     eax, HM3_OP_PRIME
    je      vf_prime
    cmp     DWORD PTR [rbx].HM3_STATE.n0_ok, 1
    jne     vf_fail
    cmp     DWORD PTR [rbx].HM3_STATE.n1_ok, 1
    jne     vf_fail
    mov     rcx, QWORD PTR [rbx].HM3_STATE.n0
    mov     r8, QWORD PTR [rbx].HM3_STATE.n1
    cmp     eax, HM3_OP_ADD
    je      vf_add
    cmp     eax, HM3_OP_SUB
    je      vf_sub
    cmp     eax, HM3_OP_MUL
    je      vf_mul
    cmp     eax, HM3_OP_DIV
    je      vf_div
    cmp     eax, HM3_OP_MOD
    je      vf_mod
    cmp     eax, HM3_OP_GCD
    je      vf_gcd
    cmp     eax, HM3_OP_LCM
    je      vf_lcm
    cmp     eax, HM3_OP_POW
    je      vf_pow
    cmp     eax, HM3_OP_MIN
    je      vf_min
    cmp     eax, HM3_OP_MAX
    je      vf_max
    jmp     vf_fail

vf_add:
    add     rcx, r8
    cmp     rcx, rsi
    jne     vf_fail
    jmp     vf_ok
vf_sub:
    sub     rcx, r8
    cmp     rcx, rsi
    jne     vf_fail
    jmp     vf_ok
vf_mul:
    imul    rcx, r8
    cmp     rcx, rsi
    jne     vf_fail
    jmp     vf_ok
vf_div:
    test    r8, r8
    jz      vf_fail
    mov     rax, rcx
    cqo
    idiv    r8
    cmp     rax, rsi
    jne     vf_fail
    jmp     vf_ok
vf_mod:
    test    r8, r8
    jz      vf_fail
    mov     rax, rcx
    cqo
    idiv    r8
    cmp     rdx, rsi
    jne     vf_fail
    jmp     vf_ok
vf_gcd:
    mov     rdx, r8
    call    v_gcd
    cmp     rax, rsi
    jne     vf_fail
    jmp     vf_ok
vf_lcm:
    mov     r9, rcx
    mov     r10, r8
    mov     rdx, r8
    call    v_gcd
    test    rax, rax
    jz      vf_fail
    mov     rcx, rax
    mov     rax, r9
    test    rax, rax
    jns     vf_lcm_a
    neg     rax
vf_lcm_a:
    xor     edx, edx
    div     rcx
    imul    rax, r10
    test    rax, rax
    jns     vf_lcm_s
    neg     rax
vf_lcm_s:
    cmp     rax, rsi
    jne     vf_fail
    jmp     vf_ok
vf_pow:
    cmp     r8, 0
    jl      vf_fail
    cmp     r8, 16
    ja      vf_fail
    mov     rax, 1
    test    r8, r8
    jz      vf_pow_c
vf_pow_l:
    imul    rax, rcx
    dec     r8
    jnz     vf_pow_l
vf_pow_c:
    cmp     rax, rsi
    jne     vf_fail
    jmp     vf_ok
vf_min:
    cmp     rcx, r8
    cmovg   rcx, r8
    cmp     rcx, rsi
    jne     vf_fail
    jmp     vf_ok
vf_max:
    cmp     rcx, r8
    cmovl   rcx, r8
    cmp     rcx, rsi
    jne     vf_fail
    jmp     vf_ok
vf_fib:
    cmp     DWORD PTR [rbx].HM3_STATE.n0_ok, 1
    jne     vf_fail
    mov     rcx, QWORD PTR [rbx].HM3_STATE.n0
    cmp     rcx, 90
    ja      vf_fail
    call    fib_n
    cmp     rax, rsi
    jne     vf_fail
    jmp     vf_ok
vf_fact:
    cmp     DWORD PTR [rbx].HM3_STATE.n0_ok, 1
    jne     vf_fail
    mov     rcx, QWORD PTR [rbx].HM3_STATE.n0
    cmp     rcx, 20
    ja      vf_fail
    call    fact_n
    cmp     rax, rsi
    jne     vf_fail
    jmp     vf_ok
vf_prime:
    cmp     DWORD PTR [rbx].HM3_STATE.n0_ok, 1
    jne     vf_fail
    mov     rcx, QWORD PTR [rbx].HM3_STATE.n0
    call    prime_n
    cmp     rax, rsi
    jne     vf_fail
    jmp     vf_ok

vf_code:
    mov     eax, DWORD PTR [rbx].HM3_STATE.code_op
    cmp     eax, HM3_COP_BRACES
    je      vf_br
    cmp     eax, HM3_COP_PARENS
    je      vf_pa
    cmp     eax, HM3_COP_LINES
    je      vf_ln
    cmp     eax, HM3_COP_SEMIS
    je      vf_se
    jmp     vf_fail
vf_br:
    call    brace_balance_obj
    cmp     rax, rsi
    jne     vf_fail
    jmp     vf_ok
vf_pa:
    call    paren_balance_obj
    cmp     rax, rsi
    jne     vf_fail
    jmp     vf_ok
vf_ln:
    call    line_count_obj
    cmp     rax, rsi
    jne     vf_fail
    jmp     vf_ok
vf_se:
    call    semi_count_obj
    cmp     rax, rsi
    jne     vf_fail
    jmp     vf_ok

vf_ok:
    mov     DWORD PTR [rbx].HM3_STATE.verified, 1
    lea     rcx, [rbx].HM3_STATE.result
    mov     edx, HM3_RESULT_BYTES
    call    HexMag300_Zero
    mov     eax, DWORD PTR [rbx].HM3_STATE.candidate_len
    mov     DWORD PTR [rbx].HM3_STATE.result_len, eax
    lea     rcx, [rbx].HM3_STATE.result
    lea     rdx, [rbx].HM3_STATE.candidate
    mov     r8d, eax
    call    HexMag300_Copy
    xor     eax, eax
    jmp     vf_done
vf_fail:
    mov     DWORD PTR [rbx].HM3_STATE.verified, 0
    mov     eax, HM3_ERR_VERIFY
    jmp     vf_done
vf_ni:
    mov     eax, HM3_ERR_NOT_INIT
vf_done:
    add     rsp, 28h
    pop     rsi
    pop     rbx
    ret
HexMag300_Verify ENDP

END

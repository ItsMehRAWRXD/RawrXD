; ==============================================================================
; REAP Genesis ??? Executable State-Graph Compiler & Ground-Truth Verifier
; Pure x64 MASM | Zero Deps | No CRT | Win64 ABI Compliant
;
; BUGFIXES vs previous paste:
;   - RBP preserved in GenesisCompileAndRun (push rbp / pop rbp)
;   - ParseOperandClean restructured to single-exit, RSI/RDI saved
;   - Scratch slots de-overlapped (is_reg / tok_len / val / tok_ptr)
;   - Frame offsets retuned after rbp = entry_rsp - 8 shift
;   - Dead ParseRegOrImm removed (had clobbered-RDX bug)
; ==============================================================================

OPTION CASEMAP:NONE

PUBLIC GenesisCompileAndRun

.const
MAX_GRAPH_NODES         EQU 64
MAX_STATE_REGS          EQU 16

OP_NOP                  EQU 0
OP_SET                  EQU 1
OP_ADD                  EQU 2
OP_SUB                  EQU 3
OP_MUL                  EQU 4
OP_DIV                  EQU 5
OP_ASSERT_EQ            EQU 6
OP_ASSERT_GT            EQU 7
OP_EMIT                 EQU 8

GRAPH_NODE STRUCT
    opcode              DWORD ?
    dst_reg             DWORD ?
    src1_reg            DWORD ?
    src2_reg            DWORD ?
    imm_val             QWORD ?
    next_node           DWORD ?
    verified_flag       DWORD ?
GRAPH_NODE ENDS

.code

; ------------------------------------------------------------------------------
; ParseNextToken(RCX = buf, RDX = len, R8 = cursor,
;                R9 = out_tok_ptr*, [RSP+40] = out_tok_len*) -> RAX = next_cursor
; ------------------------------------------------------------------------------
ParseNextToken PROC FRAME
    .endprolog
    mov     r10, QWORD PTR [rsp + 40]
    mov     QWORD PTR [r9], 0
    mov     QWORD PTR [r10], 0

@@skip_ws:
    cmp     r8, rdx
    jae     @@eof
    movzx   eax, BYTE PTR [rcx + r8]
    cmp     al, ' '
    jbe     @@adv_ws
    cmp     al, ','
    je      @@adv_ws
    cmp     al, ';'
    je      @@adv_ws
    jmp     @@tok_begin
@@adv_ws:
    inc     r8
    jmp     @@skip_ws

@@tok_begin:
    lea     rax, [rcx + r8]
    mov     QWORD PTR [r9], rax
    mov     r11, r8
@@tok_scan:
    cmp     r8, rdx
    jae     @@tok_end
    movzx   eax, BYTE PTR [rcx + r8]
    cmp     al, ' '
    jbe     @@tok_end
    cmp     al, ','
    je      @@tok_end
    cmp     al, ';'
    je      @@tok_end
    inc     r8
    jmp     @@tok_scan

@@tok_end:
    mov     rax, r8
    sub     rax, r11
    mov     QWORD PTR [r10], rax
    mov     rax, r8
    ret

@@eof:
    mov     rax, rdx
    ret
ParseNextToken ENDP

; ------------------------------------------------------------------------------
; ParseOperandClean(RCX = tok_ptr, RDX = tok_len,
;                   R8 = is_reg*, R9 = val*) -> EAX = 1 ok / 0 err
; Single-exit; preserves RSI/RDI; uses ESI as scratch.
; ------------------------------------------------------------------------------
ParseOperandClean PROC FRAME
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    .endprolog

    test    rdx, rdx
    jz      @@poc_err

    movzx   eax, BYTE PTR [rcx]
    or      al, 20h
    cmp     al, 'r'
    jne     @@poc_int

    ; Register path: r0..r15
    cmp     rdx, 2
    jb      @@poc_err
    cmp     rdx, 3
    ja      @@poc_err
    movzx   eax, BYTE PTR [rcx + 1]
    sub     al, '0'
    cmp     al, 9
    ja      @@poc_err
    cmp     rdx, 2
    je      @@poc_reg_ok
    imul    eax, 10
    movzx   esi, BYTE PTR [rcx + 2]
    sub     sil, '0'
    cmp     sil, 9
    ja      @@poc_err
    add     eax, esi
@@poc_reg_ok:
    cmp     eax, MAX_STATE_REGS
    jae     @@poc_err
    mov     DWORD PTR [r8], 1
    mov     QWORD PTR [r9], rax
    mov     eax, 1
    jmp     @@poc_exit

@@poc_int:
    mov     DWORD PTR [r8], 0
    xor     rax, rax
    xor     r10, r10
    mov     r11d, 1

    movzx   esi, BYTE PTR [rcx]
    cmp     sil, '-'
    jne     @@poc_plus
    mov     r11d, -1
    inc     r10
    jmp     @@poc_dig
@@poc_plus:
    cmp     sil, '+'
    jne     @@poc_dig
    inc     r10

@@poc_dig:
    cmp     r10, rdx
    jae     @@poc_err
@@poc_loop:
    cmp     r10, rdx
    jae     @@poc_sign
    movzx   esi, BYTE PTR [rcx + r10]
    sub     sil, '0'
    cmp     sil, 9
    ja      @@poc_err
    imul    rax, 10
    jo      @@poc_err
    add     rax, rsi
    jo      @@poc_err
    inc     r10
    jmp     @@poc_loop

@@poc_sign:
    cmp     r11d, -1
    jne     @@poc_store
    neg     rax
@@poc_store:
    mov     QWORD PTR [r9], rax
    mov     eax, 1
    jmp     @@poc_exit

@@poc_err:
    xor     eax, eax

@@poc_exit:
    pop     rdi
    pop     rsi
    ret
ParseOperandClean ENDP

; ------------------------------------------------------------------------------
; ClassifyOpcode(RCX = tok_ptr, RDX = tok_len) -> EAX = OP_* or 0
; NOTE: char-literal encoding per your ml64.exe ??? verify via dumpbin if
;       Test 2 of the harness fails with ret=0.
; ------------------------------------------------------------------------------
ClassifyOpcode PROC FRAME
    .endprolog
    cmp     rdx, 3
    je      @@len3
    cmp     rdx, 4
    je      @@len4
    cmp     rdx, 9
    je      @@len9
    xor     eax, eax
    ret

@@len3:
    mov     eax, DWORD PTR [rcx]
    and     eax, 00FFFFFFh
    or      eax, 00202020h
    cmp     eax, 'tes'
    je      @@op_set
    cmp     eax, 'dda'
    je      @@op_add
    cmp     eax, 'bus'
    je      @@op_sub
    cmp     eax, 'lum'
    je      @@op_mul
    cmp     eax, 'vid'
    je      @@op_div
    xor     eax, eax
    ret

@@len4:
    mov     eax, DWORD PTR [rcx]
    or      eax, 20202020h
    cmp     eax, 'time'
    je      @@op_emit
    xor     eax, eax
    ret

@@len9:
    mov     eax, DWORD PTR [rcx]
    or      eax, 20202020h
    cmp     eax, 'essa'
    jne     @@unk
    movzx   eax, WORD PTR [rcx + 7]
    or      ax, 2020h
    cmp     ax, 'qe'
    je      @@op_aeq
    cmp     ax, 'tg'
    je      @@op_agt
@@unk:
    xor     eax, eax
    ret

@@op_set:
    mov eax, OP_SET
    ret
@@op_add:
    mov eax, OP_ADD
    ret
@@op_sub:
    mov eax, OP_SUB
    ret
@@op_mul:
    mov eax, OP_MUL
    ret
@@op_div:
    mov eax, OP_DIV
    ret
@@op_aeq:
    mov eax, OP_ASSERT_EQ
    ret
@@op_agt:
    mov eax, OP_ASSERT_GT
    ret
@@op_emit:
    mov eax, OP_EMIT
    ret
ClassifyOpcode ENDP

; ------------------------------------------------------------------------------
; FormatInt64(RCX = val, RDX = out_buf, R8 = max_len) -> RAX = bytes written
; ------------------------------------------------------------------------------
FormatInt64 PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 32
    .allocstack 32
    .endprolog

    cmp     r8, 24
    jb      @@fmt_err

    mov     rax, rcx
    mov     rdi, rdx
    lea     rsi, [rsp + 28]
    mov     BYTE PTR [rsi], 0
    xor     ebx, ebx

    test    rax, rax
    jns     @@conv_loop
    mov     ebx, 1
    neg     rax

@@conv_loop:
    xor     edx, edx
    mov     rcx, 10
    div     rcx
    add     dl, '0'
    dec     rsi
    mov     BYTE PTR [rsi], dl
    test    rax, rax
    jnz     @@conv_loop

    test    ebx, ebx
    jz      @@copy_out
    dec     rsi
    mov     BYTE PTR [rsi], '-'

@@copy_out:
    lea     rcx, [rsp + 28]
    sub     rcx, rsi
    mov     rax, rcx
    rep     movsb
    mov     BYTE PTR [rdi], 0
    add     rsp, 32
    pop     rdi
    pop     rsi
    pop     rbx
    ret

@@fmt_err:
    xor     eax, eax
    add     rsp, 32
    pop     rdi
    pop     rsi
    pop     rbx
    ret
FormatInt64 ENDP

; ------------------------------------------------------------------------------
; GenesisCompileAndRun(RCX = prompt, RDX = prompt_len,
;                      R8 = out_buf, R9 = max_len) -> RAX = bytes emitted
;
; Request-local single-lifespan execution. All state on stack. Fails closed
; (returns 0, writes empty string) on any parse error, overflow, or failed
; assertion. RBP preserved. Frame: rbp = entry_rsp - 8; locals from rbp - 2300.
; ------------------------------------------------------------------------------
GenesisCompileAndRun PROC FRAME
    push    rbp
    .pushreg rbp
    mov     rbp, rsp
    .setframe rbp, 0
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
    sub     rsp, 2312
    .allocstack 2312
    .endprolog

    ; Locals:
    ;   [rbp - 2300] out_buf
    ;   [rbp - 2292] max_len
    ;   [rbp - 2284] tok_ptr
    ;   [rbp - 2276] tok_len
    ;   [rbp - 2268] is_reg
    ;   [rbp - 2264] val
    ;   [rbp - 2240] regs[16]      (128 bytes, ends rbp - 2113)
    ;   [rbp - 2112] graph[64]     (2048 bytes, ends rbp - 65)

    test    rcx, rcx
    jz      @@fail_silent
    test    r8, r8
    jz      @@fail_silent
    cmp     r9, 24
    jb      @@fail_silent

    mov     BYTE PTR [r8], 0
    mov     rbx, rcx
    mov     rsi, rdx
    mov     QWORD PTR [rbp - 2300], r8
    mov     QWORD PTR [rbp - 2292], r9

    lea     rdi, [rbp - 2240]
    xor     eax, eax
    mov     ecx, 16
    rep     stosq

    xor     r12, r12
    xor     r13, r13

@@compile_loop:
    cmp     r12, rsi
    jae     @@phase2_execute
    cmp     r13, MAX_GRAPH_NODES
    jae     @@fail_silent

    mov     rcx, rbx
    mov     rdx, rsi
    mov     r8,  r12
    lea     r9,  [rbp - 2284]
    lea     rax, [rbp - 2276]
    mov     QWORD PTR [rsp + 32], rax
    call    ParseNextToken
    mov     r12, rax

    mov     rdx, QWORD PTR [rbp - 2276]
    test    rdx, rdx
    jz      @@phase2_execute
    mov     rcx, QWORD PTR [rbp - 2284]
    call    ClassifyOpcode
    test    eax, eax
    jz      @@fail_silent
    mov     r14d, eax

    mov     rdi, r13
    shl     rdi, 5
    lea     rdi, [rbp - 2112 + rdi]
    mov     DWORD PTR [rdi + GRAPH_NODE.opcode], r14d
    mov     DWORD PTR [rdi + GRAPH_NODE.verified_flag], 0

    ; operand 1
    mov     rcx, rbx
    mov     rdx, rsi
    mov     r8,  r12
    lea     r9,  [rbp - 2284]
    lea     rax, [rbp - 2276]
    mov     QWORD PTR [rsp + 32], rax
    call    ParseNextToken
    mov     r12, rax

    mov     rcx, QWORD PTR [rbp - 2284]
    mov     rdx, QWORD PTR [rbp - 2276]
    lea     r8,  [rbp - 2268]
    lea     r9,  [rbp - 2264]
    call    ParseOperandClean
    test    eax, eax
    jz      @@fail_silent
    cmp     DWORD PTR [rbp - 2268], 1
    jne     @@fail_silent
    mov     eax, DWORD PTR [rbp - 2264]
    mov     DWORD PTR [rdi + GRAPH_NODE.dst_reg], eax
    mov     DWORD PTR [rdi + GRAPH_NODE.src1_reg], eax

    cmp     r14d, OP_EMIT
    je      @@node_committed

    ; operand 2
    mov     rcx, rbx
    mov     rdx, rsi
    mov     r8,  r12
    lea     r9,  [rbp - 2284]
    lea     rax, [rbp - 2276]
    mov     QWORD PTR [rsp + 32], rax
    call    ParseNextToken
    mov     r12, rax

    mov     rcx, QWORD PTR [rbp - 2284]
    mov     rdx, QWORD PTR [rbp - 2276]
    lea     r8,  [rbp - 2268]
    lea     r9,  [rbp - 2264]
    call    ParseOperandClean
    test    eax, eax
    jz      @@fail_silent

    cmp     r14d, OP_SET
    jne     @@op2_reg
    cmp     DWORD PTR [rbp - 2268], 0
    jne     @@fail_silent
    mov     rax, QWORD PTR [rbp - 2264]
    mov     QWORD PTR [rdi + GRAPH_NODE.imm_val], rax
    jmp     @@node_committed

@@op2_reg:
    cmp     DWORD PTR [rbp - 2268], 1
    jne     @@fail_silent
    mov     eax, DWORD PTR [rbp - 2264]
    mov     DWORD PTR [rdi + GRAPH_NODE.src2_reg], eax

@@node_committed:
    inc     r13
    jmp     @@compile_loop

@@phase2_execute:
    test    r13, r13
    jz      @@fail_silent
    lea     rsi, [rbp - 2240]
    xor     r12, r12
    xor     r14d, r14d
    xor     r15, r15

@@exec_loop:
    cmp     r12, r13
    jae     @@phase3_emit
    mov     rdi, r12
    shl     rdi, 5
    lea     rdi, [rbp - 2112 + rdi]
    mov     eax, DWORD PTR [rdi + GRAPH_NODE.opcode]
    mov     ecx, DWORD PTR [rdi + GRAPH_NODE.dst_reg]
    mov     edx, DWORD PTR [rdi + GRAPH_NODE.src1_reg]
    mov     r8d, DWORD PTR [rdi + GRAPH_NODE.src2_reg]

    cmp     eax, OP_SET
    je      @@ex_set
    cmp     eax, OP_ADD
    je      @@ex_add
    cmp     eax, OP_SUB
    je      @@ex_sub
    cmp     eax, OP_MUL
    je      @@ex_mul
    cmp     eax, OP_DIV
    je      @@ex_div
    cmp     eax, OP_ASSERT_EQ
    je      @@ex_aeq
    cmp     eax, OP_ASSERT_GT
    je      @@ex_agt
    cmp     eax, OP_EMIT
    je      @@ex_emit
    jmp     @@fail_silent

@@ex_set:
    mov     rax, QWORD PTR [rdi + GRAPH_NODE.imm_val]
    mov     QWORD PTR [rsi + rcx*8], rax
    jmp     @@node_verified

@@ex_add:
    mov     rax, QWORD PTR [rsi + rdx*8]
    add     rax, QWORD PTR [rsi + r8*8]
    jo      @@fail_silent
    mov     QWORD PTR [rsi + rcx*8], rax
    jmp     @@node_verified

@@ex_sub:
    mov     rax, QWORD PTR [rsi + rdx*8]
    sub     rax, QWORD PTR [rsi + r8*8]
    jo      @@fail_silent
    mov     QWORD PTR [rsi + rcx*8], rax
    jmp     @@node_verified

@@ex_mul:
    mov     rax, QWORD PTR [rsi + rdx*8]
    imul    rax, QWORD PTR [rsi + r8*8]
    jo      @@fail_silent
    mov     QWORD PTR [rsi + rcx*8], rax
    jmp     @@node_verified

@@ex_div:
    mov     r9, QWORD PTR [rsi + r8*8]
    test    r9, r9
    jz      @@fail_silent
    mov     rax, QWORD PTR [rsi + rdx*8]
    mov     r10, 8000000000000000h
    cmp     rax, r10
    jne     @@do_idiv
    cmp     r9, -1
    je      @@fail_silent
@@do_idiv:
    cqo
    idiv    r9
    mov     QWORD PTR [rsi + rcx*8], rax
    jmp     @@node_verified

@@ex_aeq:
    mov     rax, QWORD PTR [rsi + rdx*8]
    cmp     rax, QWORD PTR [rsi + r8*8]
    jne     @@fail_silent
    jmp     @@node_verified

@@ex_agt:
    mov     rax, QWORD PTR [rsi + rdx*8]
    cmp     rax, QWORD PTR [rsi + r8*8]
    jle     @@fail_silent
    jmp     @@node_verified

@@ex_emit:
    mov     r15, QWORD PTR [rsi + rdx*8]
    mov     r14d, 1

@@node_verified:
    mov     DWORD PTR [rdi + GRAPH_NODE.verified_flag], 1
    inc     r12
    jmp     @@exec_loop

@@phase3_emit:
    test    r14d, r14d
    jz      @@fail_silent
    mov     rcx, r15
    mov     rdx, QWORD PTR [rbp - 2300]
    mov     r8,  QWORD PTR [rbp - 2292]
    call    FormatInt64
    jmp     @@exit

@@fail_silent:
    mov     rax, QWORD PTR [rbp - 2300]
    test    rax, rax
    jz      @@ret_zero
    mov     BYTE PTR [rax], 0
@@ret_zero:
    xor     eax, eax
@@exit:
    add     rsp, 2312
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    pop     rbp
    ret
GenesisCompileAndRun ENDP

END
END

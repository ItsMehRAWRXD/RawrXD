; fabric_runtime.asm - x64 MASM DeepSeek/Kimi runtime setup.
; Configuration, layer binding and YaRN tables. No CRT dependency.

option casemap:none
INCLUDE fabric_model.inc
INCLUDE fabric_runtime.inc

EXTERN FabricArenaAlloc:PROC
EXTERN FabricArenaFree:PROC
EXTERN FabricModelFindTensor:PROC
EXTERN FabricModelFindMeta:PROC
EXTERN FabricModelNum:PROC
EXTERN FabricSpaceStats:PROC
EXTERN FabricExecInit:PROC
EXTERN FabricExecFree:PROC

PUBLIC FabricRuntimeLoad
PUBLIC FabricRuntimeFree

KEY MACRO name, text
name BYTE text, 0
ENDM

.const
KEY kArch, 'general.architecture'
KEY kDs2, 'deepseek2'
KEY kBlocks, 'deepseek2.block_count'
KEY kEmbd, 'deepseek2.embedding_length'
KEY kHeads, 'deepseek2.attention.head_count'
KEY kHeadsKv, 'deepseek2.attention.head_count_kv'
KEY kFf, 'deepseek2.feed_forward_length'
KEY kFfExp, 'deepseek2.expert_feed_forward_length'
KEY kExp, 'deepseek2.expert_count'
KEY kUsed, 'deepseek2.expert_used_count'
KEY kDense, 'deepseek2.leading_dense_block_count'
KEY kShared, 'deepseek2.expert_shared_count'
KEY kQLora, 'deepseek2.attention.q_lora_rank'
KEY kKvLora, 'deepseek2.attention.kv_lora_rank'
KEY kRot, 'deepseek2.rope.dimension_count'
KEY kKeyLen, 'deepseek2.attention.key_length'
KEY kKeyMla, 'deepseek2.attention.key_length_mla'
KEY kValLen, 'deepseek2.attention.value_length'
KEY kValMla, 'deepseek2.attention.value_length_mla'
KEY kVocab, 'deepseek2.vocab_size'
KEY kEps, 'deepseek2.attention.layer_norm_rms_epsilon'
KEY kRScale, 'deepseek2.expert_weights_scale'
KEY kRNorm, 'deepseek2.expert_weights_norm'
KEY kGating, 'deepseek2.expert_gating_func'
KEY kGroup, 'deepseek2.expert_group_count'
KEY kGUsed, 'deepseek2.expert_group_used_count'
KEY kBase, 'deepseek2.rope.freq_base'
KEY kFactor, 'deepseek2.rope.scaling.factor'
KEY kSType, 'deepseek2.rope.scaling.type'
KEY kYarn, 'yarn'
KEY kOrig, 'deepseek2.rope.scaling.original_context_length'
KEY kLogMul, 'deepseek2.rope.scaling.yarn_log_multiplier'

KEY tEmbd, 'token_embd.weight'
KEY tONorm, 'output_norm.weight'
KEY tOut, 'output.weight'
KEY tANorm, 'attn_norm.weight'
KEY tQa, 'attn_q_a.weight'
KEY tQaN, 'attn_q_a_norm.weight'
KEY tQb, 'attn_q_b.weight'
KEY tKva, 'attn_kv_a_mqa.weight'
KEY tKvaN, 'attn_kv_a_norm.weight'
KEY tKb, 'attn_k_b.weight'
KEY tVb, 'attn_v_b.weight'
KEY tKvb, 'attn_kv_b.weight'
KEY tWo, 'attn_output.weight'
KEY tFNorm, 'ffn_norm.weight'
KEY tGate, 'ffn_gate.weight'
KEY tUp, 'ffn_up.weight'
KEY tDown, 'ffn_down.weight'
KEY tRouter, 'ffn_gate_inp.weight'
KEY tBias, 'exp_probs_b.bias'
KEY tGExp, 'ffn_gate_exps.weight'
KEY tUExp, 'ffn_up_exps.weight'
KEY tDExp, 'ffn_down_exps.weight'
KEY tGSh, 'ffn_gate_shexp.weight'
KEY tUSh, 'ffn_up_shexp.weight'
KEY tDSh, 'ffn_down_shexp.weight'

ALIGN 8
kInts LABEL QWORD
QWORD kBlocks, R_NLAYER, kEmbd, R_NEMBD, kHeads, R_NHEAD, kFf, R_NFF, kFfExp, R_NFFEXP
QWORD kExp, R_NEXPERT, kUsed, R_NUSED, kDense, R_NDENSE, kShared, R_NSHARED
QWORD kQLora, R_QLORA, kKvLora, R_KVLORA, kRot, R_ROT, 0, 0
d1      REAL8 1.0
d10k    REAL8 10000.0
d4096   REAL8 4096.0
f1      REAL4 1.0
f2      REAL4 2.0
fm2     REAL4 -2.0
f32     REAL4 32.0
f01     REAL4 0.1
f001    REAL4 0.001
fPi2    REAL4 6.283185307179586

.code

; Meta(model, cstr)
Meta PROC PRIVATE
    xor r8d, r8d
mt_l:
    cmp byte ptr [rdx+r8], 0
    je mt_f
    inc r8
    jmp mt_l
mt_f:
    jmp FabricModelFindMeta
Meta ENDP

TextIs PROC PRIVATE
    xor eax, eax
    test rcx, rcx
    jz ti_o
    mov r8, qword ptr [rcx+K_TEXTLEN]
    mov r9, qword ptr [rcx+K_TEXT]
    xor r10d, r10d
ti_l:
    mov r11b, byte ptr [rdx+r10]
    test r11b, r11b
    jz ti_e
    cmp r10, r8
    jae ti_o
    cmp r11b, byte ptr [r9+r10]
    jne ti_o
    inc r10
    jmp ti_l
ti_e:
    cmp r10, r8
    sete al
ti_o:
    ret
TextIs ENDP

; U32(rt, key, xmm2 fallback) -> EAX
U32 PROC PRIVATE FRAME
    FN_ENTER
    mov rcx, qword ptr [rcx+R_MODEL]
    call FabricModelNum
    cvttsd2si rax, xmm0
    FN_LEAVE
U32 ENDP

; F32(rt, key, xmm2 fallback) -> XMM0
F32 PROC PRIVATE FRAME
    FN_ENTER
    mov rcx, qword ptr [rcx+R_MODEL]
    call FabricModelNum
    cvtsd2ss xmm0, xmm0
    FN_LEAVE
F32 ENDP

; LogF(xmm0) -> ln(x) rounded to float
LogF PROC PRIVATE
    sub rsp, 8
    movss dword ptr [rsp], xmm0
    fldln2
    fld dword ptr [rsp]
    fyl2x
    fstp dword ptr [rsp]
    movss xmm0, dword ptr [rsp]
    add rsp, 8
    ret
LogF ENDP

; PowF(xmm0, xmm1) -> x^y rounded to float
PowF PROC PRIVATE
    sub rsp, 8
    movss dword ptr [rsp], xmm0
    movss dword ptr [rsp+4], xmm1
    fld dword ptr [rsp+4]
    fld dword ptr [rsp]
    fyl2x
    fld st(0)
    frndint
    fsub st(1), st(0)
    fxch st(1)
    f2xm1
    fld1
    faddp st(1), st(0)
    fscale
    fstp st(1)
    fstp dword ptr [rsp]
    movss xmm0, dword ptr [rsp]
    add rsp, 8
    ret
PowF ENDP

; Corr(rt, xmm1 beta) -> xmm0
Corr PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    mulss xmm1, dword ptr fPi2
    movss xmm0, dword ptr [rbx+R_ORIG]
    divss xmm0, xmm1
    call LogF
    mov eax, dword ptr [rbx+R_ROT]
    cvtsi2ss xmm1, rax
    mulss xmm1, xmm0
    movss dword ptr [rsp+40h], xmm1
    movss xmm0, dword ptr [rbx+R_BASE]
    call LogF
    movss xmm1, dword ptr f2
    mulss xmm1, xmm0
    movss xmm0, dword ptr [rsp+40h]
    divss xmm0, xmm1
    FN_LEAVE
Corr ENDP

Yarn PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    lea rdx, kBase
    movsd xmm2, qword ptr d10k
    call F32
    movss dword ptr [rbx+R_BASE], xmm0
    mov rcx, rbx
    lea rdx, kFactor
    movsd xmm2, qword ptr d1
    call F32
    movss dword ptr [rbx+R_FACTOR], xmm0
    mov rcx, qword ptr [rbx+R_MODEL]
    lea rdx, kSType
    call Meta
    mov rcx, rax
    lea rdx, kYarn
    call TextIs
    mov dword ptr [rbx+R_YARN], eax
    mov rcx, rbx
    lea rdx, kOrig
    movsd xmm2, qword ptr d4096
    call F32
    movss dword ptr [rbx+R_ORIG], xmm0
    mov rcx, rbx
    lea rdx, kLogMul
    xorps xmm2, xmm2
    call F32
    divss xmm0, dword ptr f01
    movss dword ptr [rbx+R_LOGMUL], xmm0

    mov rcx, rbx
    movss xmm1, dword ptr f32
    call Corr
    roundss xmm0, xmm0, 1
    xorps xmm1, xmm1
    maxss xmm0, xmm1
    movss dword ptr [rbx+R_LO], xmm0
    mov rcx, rbx
    movss xmm1, dword ptr f1
    call Corr
    roundss xmm0, xmm0, 2
    mov eax, dword ptr [rbx+R_ROT]
    dec eax
    cvtsi2ss xmm1, rax
    minss xmm0, xmm1
    movss dword ptr [rbx+R_HI], xmm0

    mov esi, dword ptr [rbx+R_ROT]
    shr esi, 1
    lea rcx, [rbx+R_ARENA]
    lea rdx, [rsi*4+4]
    call FabricArenaAlloc
    test rax, rax
    jz yn_oom
    mov qword ptr [rbx+R_FREQ], rax
    mov rdi, rax
    xor ebp, ebp
yn_l:
    cmp ebp, esi
    jae yn_m
    cvtsi2ss xmm1, rbp
    movss xmm0, dword ptr fm2
    mulss xmm0, xmm1
    mov eax, dword ptr [rbx+R_ROT]
    cvtsi2ss xmm1, rax
    divss xmm0, xmm1
    movaps xmm1, xmm0
    movss xmm0, dword ptr [rbx+R_BASE]
    call PowF
    movaps xmm1, xmm0
    divss xmm1, dword ptr [rbx+R_FACTOR]
    cmp dword ptr [rbx+R_YARN], 0
    je yn_s
    cvtsi2ss xmm2, rbp
    subss xmm2, dword ptr [rbx+R_LO]
    movss xmm3, dword ptr [rbx+R_HI]
    subss xmm3, dword ptr [rbx+R_LO]
    movss xmm4, dword ptr f001
    maxss xmm3, xmm4
    divss xmm2, xmm3
    xorps xmm3, xmm3
    maxss xmm2, xmm3
    movss xmm3, dword ptr f1
    minss xmm2, xmm3
    movaps xmm4, xmm3
    subss xmm4, xmm2            ; mix
    subss xmm3, xmm4            ; 1 - mix
    mulss xmm1, xmm3
    mulss xmm0, xmm4
    addss xmm1, xmm0
yn_s:
    movss dword ptr [rdi+rbp*4], xmm1
    inc ebp
    jmp yn_l
yn_m:
    mov eax, dword ptr f1
    mov dword ptr [rbx+R_MSCALE], eax
    mov dword ptr [rbx+R_RMUL], eax
    cmp dword ptr [rbx+R_YARN], 0
    je yn_k
    movss xmm0, dword ptr [rbx+R_FACTOR]
    comiss xmm0, dword ptr f1
    jbe yn_k
    call LogF
    movss xmm1, dword ptr [rbx+R_LOGMUL]
    xorps xmm2, xmm2
    ucomiss xmm1, xmm2
    jp yn_lm
    je yn_z
yn_lm:
    movss xmm2, dword ptr f01
    mulss xmm2, xmm1
    mulss xmm2, xmm0
    addss xmm2, dword ptr f1
    movss dword ptr [rbx+R_MSCALE], xmm2
    jmp yn_k
yn_z:
    movss xmm2, dword ptr f01
    mulss xmm2, xmm0
    movss xmm3, dword ptr f1
    addss xmm3, xmm2
    movss dword ptr [rbx+R_MSCALE], xmm3
    movss dword ptr [rbx+R_RMUL], xmm3
yn_k:
    movss xmm0, dword ptr [rbx+R_MSCALE]
    mulss xmm0, xmm0
    mov eax, dword ptr [rbx+R_KLEN]
    cvtsi2ss xmm1, rax
    sqrtss xmm1, xmm1
    divss xmm0, xmm1
    movss dword ptr [rbx+R_KQ], xmm0
    mov eax, 1
    FN_LEAVE
yn_oom:
    xor eax, eax
    FN_LEAVE
Yarn ENDP

; Find(rt, suffix) -> tensor named prefix+suffix
Find PROC PRIVATE
    mov r8, qword ptr [rcx+R_PREFIX]
fd_l:
    mov al, byte ptr [rdx]
    test al, al
    jz fd_f
    mov byte ptr [rcx+R_NAME+r8], al
    inc rdx
    inc r8
    jmp fd_l
fd_f:
    lea rdx, [rcx+R_NAME]
    mov rcx, qword ptr [rcx+R_MODEL]
    jmp FabricModelFindTensor
Find ENDP

; Bind(rt, suffix, d0, d1, d2) -> tensor or 0
Bind PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    mov rsi, r8
    mov rdi, r9
    mov r12, qword ptr [rsp+FN_ARG5]
    call Find
    test rax, rax
    jz bd_miss
    cmp qword ptr [rax+T_DIMS], rsi
    jne bd_shape
    cmp qword ptr [rax+T_DIMS+8], rdi
    jne bd_shape
    cmp qword ptr [rax+T_DIMS+16], r12
    jne bd_shape
    cmp qword ptr [rax+T_DIMS+24], 1
    jne bd_shape
    FN_LEAVE
bd_miss:
    mov ecx, RT_MISSING
    jmp bd_err
bd_shape:
    mov ecx, RT_SHAPE
bd_err:
    cmp qword ptr [rbx+R_ERR], 0
    jne bd_z
    mov qword ptr [rbx+R_ERR], rcx
bd_z:
    xor eax, eax
    FN_LEAVE
Bind ENDP

; Dimension helpers: D(reg, field) loads a config value.
D MACRO reg, field
    mov reg, dword ptr [rbx+field]
ENDM

; BIND slot, name, d0, d1, d2 where d0..d2 are already in r8, r9, r10
BIND MACRO slot, name
    mov rcx, rbx
    lea rdx, name
    mov qword ptr [rsp+20h], r10
    call Bind
    mov qword ptr [rsi+slot], rax
ENDM

B1 MACRO slot, name, a
    D r8d, a
    mov r9d, 1
    mov r10d, 1
    BIND slot, name
ENDM

B2 MACRO slot, name, a, b
    D r8d, a
    D r9d, b
    mov r10d, 1
    BIND slot, name
ENDM

B3 MACRO slot, name, a, b, c
    D r8d, a
    D r9d, b
    D r10d, c
    BIND slot, name
ENDM

; Prefix(rt, layer) writes "blk.N."
Prefix PROC PRIVATE
    lea r8, [rcx+R_NAME]
    mov dword ptr [r8], 2E6B6C62h
    mov eax, edx
    xor r9d, r9d
    mov r10d, 10
    sub rsp, 24
px_d:
    xor edx, edx
    div r10d
    add dl, '0'
    mov byte ptr [rsp+r9], dl
    inc r9
    test eax, eax
    jnz px_d
    mov r11d, 4
px_c:
    dec r9
    mov al, byte ptr [rsp+r9]
    mov byte ptr [r8+r11], al
    inc r11
    test r9, r9
    jnz px_c
    mov byte ptr [r8+r11], '.'
    inc r11
    mov qword ptr [rcx+R_PREFIX], r11
    add rsp, 24
    ret
Prefix ENDP

BindAll PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    mov rsi, rbx
    mov qword ptr [rbx+R_PREFIX], 0
    B2 R_EMBD, tEmbd, R_NEMBD, R_VOCAB
    B1 R_ONORM, tONorm, R_NEMBD
    mov rcx, rbx
    lea rdx, tOut
    call Find
    test rax, rax
    jz ba_tied
    B2 R_OUTPUT, tOut, R_NEMBD, R_VOCAB
    jmp ba_layers
ba_tied:
    mov rax, qword ptr [rbx+R_EMBD]
    mov qword ptr [rbx+R_OUTPUT], rax
ba_layers:
    D eax, R_NLAYER
    imul rdx, rax, LAYER_SIZE
    lea rcx, [rbx+R_ARENA]
    call FabricArenaAlloc
    test rax, rax
    jz ba_oom
    mov qword ptr [rbx+R_LAYERS], rax
    mov rsi, rax
    xor ebp, ebp
ba_l:
    cmp ebp, dword ptr [rbx+R_NLAYER]
    jae ba_o
    mov rcx, rbx
    mov edx, ebp
    call Prefix
    B1 L_ANORM, tANorm, R_NEMBD
    B2 L_QA, tQa, R_NEMBD, R_QLORA
    B1 L_QANORM, tQaN, R_QLORA
    D r8d, R_QLORA
    D r9d, R_NHEAD
    D eax, R_KLEN
    imul r9, rax
    mov r10d, 1
    BIND L_QB, tQb
    D r8d, R_NEMBD
    D r9d, R_KVLORA
    add r9d, dword ptr [rbx+R_ROT]
    mov r10d, 1
    BIND L_KVA, tKva
    B1 L_KVANORM, tKvaN, R_KVLORA
    mov rcx, rbx
    lea rdx, tKb
    call Find
    test rax, rax
    jz ba_fused
    B3 L_KB, tKb, R_NOPE, R_KVLORA, R_NHEAD
    B3 L_VB, tVb, R_KVLORA, R_VDIM, R_NHEAD
    jmp ba_wo
ba_fused:
    D r8d, R_KVLORA
    D eax, R_NOPE
    add eax, dword ptr [rbx+R_VDIM]
    D r9d, R_NHEAD
    imul r9, rax
    mov r10d, 1
    BIND L_KVB, tKvb
ba_wo:
    D r8d, R_NHEAD
    D eax, R_VDIM
    imul r8, rax
    D r9d, R_NEMBD
    mov r10d, 1
    BIND L_WO, tWo
    B1 L_FNORM, tFNorm, R_NEMBD
    cmp ebp, dword ptr [rbx+R_NDENSE]
    jae ba_moe
    B2 L_GATE, tGate, R_NEMBD, R_NFF
    B2 L_UP, tUp, R_NEMBD, R_NFF
    B2 L_DOWN, tDown, R_NFF, R_NEMBD
    jmp ba_n
ba_moe:
    B2 L_ROUTER, tRouter, R_NEMBD, R_NEXPERT
    B1 L_BIAS, tBias, R_NEXPERT
    B3 L_GEXP, tGExp, R_NEMBD, R_NFFEXP, R_NEXPERT
    B3 L_UEXP, tUExp, R_NEMBD, R_NFFEXP, R_NEXPERT
    B3 L_DEXP, tDExp, R_NFFEXP, R_NEMBD, R_NEXPERT
    D r12d, R_NFFEXP
    D eax, R_NSHARED
    imul r12, rax
    D r8d, R_NEMBD
    mov r9, r12
    mov r10d, 1
    BIND L_GSH, tGSh
    D r8d, R_NEMBD
    mov r9, r12
    mov r10d, 1
    BIND L_USH, tUSh
    mov r8, r12
    D r9d, R_NEMBD
    mov r10d, 1
    BIND L_DSH, tDSh
ba_n:
    add rsi, LAYER_SIZE
    inc ebp
    jmp ba_l
ba_oom:
    mov qword ptr [rbx+R_ERR], RT_OOM
ba_o:
    FN_LEAVE
BindAll ENDP

; Span(tensor) -> bytes plus alignment slack
Span PROC PRIVATE
    mov rax, qword ptr [rcx+T_LOGICAL]
    and eax, GRAN-1
    add rax, qword ptr [rcx+T_BYTES]
    ret
Span ENDP

; Windows(rt) -> EAX status
Windows PROC PRIVATE FRAME
    FN_ENTER
    mov rbx, rcx
    lea rdi, [rsp+40h]
    xor eax, eax
    mov ecx, 12
    rep stosq
    lea rcx, [rsp+40h]
    call FabricSpaceStats
    mov r12, qword ptr [rsp+48h]
    mov rax, qword ptr [rbx+R_WINDOW]
    cmp r12, rax
    cmovb rax, r12
    mov qword ptr [rbx+R_WINDOW], rax
    cmp rax, 2*GRAN
    jbe wd_small
    sub rax, GRAN
    mov qword ptr [rbx+R_CHUNK], rax
    mov rsi, qword ptr [rbx+R_LAYERS]
    xor ebp, ebp
wd_l:
    cmp ebp, dword ptr [rbx+R_NLAYER]
    jae wd_ok
    mov edi, L_KB
wd_t:
    mov rcx, qword ptr [rsi+rdi]
    test rcx, rcx
    jz wd_tn
    call Span
    cmp rax, qword ptr [rbx+R_WINDOW]
    ja wd_small
wd_tn:
    add edi, 8
    cmp edi, L_KVB
    jbe wd_t
    mov rcx, qword ptr [rsi+L_KB]
    test rcx, rcx
    jz wd_n
    cmp qword ptr [rsi+L_VB], 0
    je wd_n
    call Span
    lea r13, [rax+2*GRAN]
    mov rcx, qword ptr [rsi+L_VB]
    call Span
    add rax, r13
    cmp rax, r12
    ja wd_budget
wd_n:
    add rsi, LAYER_SIZE
    inc ebp
    jmp wd_l
wd_ok:
    xor eax, eax
    FN_LEAVE
wd_small:
    mov eax, RT_WINDOW
    FN_LEAVE
wd_budget:
    mov eax, RT_BUDGET
    FN_LEAVE
Windows ENDP

CFG MACRO key, fallback
    mov rcx, rbx
    lea rdx, key
    movsd xmm2, qword ptr fallback
    call U32
ENDM

FabricRuntimeLoad PROC FRAME
    FN_ENTER
    mov r12, rcx
    mov r13d, edx
    mov r14, r8
    mov r15, r9
    xor eax, eax
    mov qword ptr [rsp+40h], rax
    mov qword ptr [rsp+48h], rax
    mov qword ptr [rsp+50h], rax
    lea rcx, [rsp+40h]
    mov edx, R_SIZE
    call FabricArenaAlloc
    mov ebp, RT_OOM
    test rax, rax
    jz rl_none
    mov rbx, rax
    mov rax, qword ptr [rsp+40h]
    mov qword ptr [rbx+R_ARENA+A_HEAD], rax
    mov rax, qword ptr [rsp+48h]
    mov qword ptr [rbx+R_ARENA+A_CUR], rax
    mov rax, qword ptr [rsp+50h]
    mov qword ptr [rbx+R_ARENA+A_END], rax
    mov qword ptr [rbx+R_MODEL], r12
    mov eax, dword ptr [r14+O_THREADS]
    mov dword ptr [rbx+R_THREADS], eax
    mov eax, dword ptr [r14+O_MAXCTX]
    mov dword ptr [rbx+R_MAXCTX], eax
    mov eax, dword ptr [r14+O_LIMIT]
    mov dword ptr [rbx+R_LIMIT], eax
    mov rax, qword ptr [r14+O_WINDOW]
    mov qword ptr [rbx+R_WINDOW], rax

    mov ebp, RT_ARCH
    mov rcx, r12
    lea rdx, kArch
    call Meta
    mov rsi, rax
    mov rcx, rsi
    lea rdx, kDs2
    call TextIs
    test eax, eax
    jz rl_fail
    mov rax, qword ptr [rsi+K_TEXT]
    mov qword ptr [rbx+R_ARCH], rax
    mov rax, qword ptr [rsi+K_TEXTLEN]
    mov qword ptr [rbx+R_ARCH+8], rax

    lea rsi, kInts
rl_i:
    mov rdx, qword ptr [rsi]
    test rdx, rdx
    jz rl_id
    mov rcx, rbx
    xorps xmm2, xmm2
    call U32
    mov rcx, qword ptr [rsi+8]
    mov dword ptr [rbx+rcx], eax
    add rsi, 16
    jmp rl_i
rl_id:
    mov rcx, rbx
    lea rdx, kKeyLen
    xorps xmm2, xmm2
    call U32
    mov eax, eax
    cvtsi2sd xmm2, rax
    mov rcx, rbx
    lea rdx, kKeyMla
    call U32
    mov dword ptr [rbx+R_KLEN], eax
    mov rcx, rbx
    lea rdx, kValLen
    xorps xmm2, xmm2
    call U32
    mov eax, eax
    cvtsi2sd xmm2, rax
    mov rcx, rbx
    lea rdx, kValMla
    call U32
    mov dword ptr [rbx+R_VDIM], eax
    cvtsi2sd xmm2, r13
    mov rcx, rbx
    lea rdx, kVocab
    call U32
    mov dword ptr [rbx+R_VOCAB], eax
    mov eax, dword ptr [rbx+R_NHEAD]
    cvtsi2sd xmm2, rax
    mov rcx, rbx
    lea rdx, kHeadsKv
    call U32
    mov dword ptr [rbx+R_NHEADKV], eax
    mov rcx, rbx
    lea rdx, kEps
    xorps xmm2, xmm2
    call F32
    movss dword ptr [rbx+R_EPS], xmm0
    mov rcx, rbx
    lea rdx, kRScale
    movsd xmm2, qword ptr d1
    call F32
    movss dword ptr [rbx+R_RSCALE], xmm0
    mov rcx, rbx
    lea rdx, kRNorm
    xorps xmm2, xmm2
    call U32
    test eax, eax
    setnz al
    movzx eax, al
    mov dword ptr [rbx+R_RNORM], eax

    mov ebp, RT_CONFIG
    cmp dword ptr [rbx+R_NLAYER], 0
    je rl_fail
    cmp dword ptr [rbx+R_NEMBD], 0
    je rl_fail
    cmp dword ptr [rbx+R_NHEAD], 0
    je rl_fail
    cmp dword ptr [rbx+R_QLORA], 0
    je rl_fail
    cmp dword ptr [rbx+R_KVLORA], 0
    je rl_fail
    cmp dword ptr [rbx+R_ROT], 0
    je rl_fail
    mov eax, dword ptr [rbx+R_KLEN]
    cmp eax, dword ptr [rbx+R_ROT]
    jbe rl_fail
    cmp dword ptr [rbx+R_VDIM], 0
    je rl_fail
    cmp dword ptr [rbx+R_VOCAB], r13d
    jne rl_fail
    mov rcx, rbx
    lea rdx, kGating
    xorps xmm2, xmm2
    call U32
    cmp eax, 2
    jne rl_fail
    mov eax, dword ptr [rbx+R_KLEN]
    sub eax, dword ptr [rbx+R_ROT]
    mov dword ptr [rbx+R_NOPE], eax

    CFG kGroup, d1
    mov dword ptr [rbx+R_NGROUP], eax
    CFG kGUsed, d1
    mov dword ptr [rbx+R_NGUSED], eax
    cmp dword ptr [r14+O_GROUP], 0
    jge rl_exp
    cmp dword ptr [rbx+R_NEXPERT], 256
    jne rl_exp
    cmp dword ptr [rbx+R_NLAYER], 61
    jne rl_exp
    mov rcx, r12
    lea rdx, kGroup
    call Meta
    test rax, rax
    jnz rl_exp
    mov dword ptr [rbx+R_NGROUP], 8
    mov dword ptr [rbx+R_NGUSED], 4

rl_exp:
    mov eax, dword ptr [rbx+R_NDENSE]
    cmp eax, dword ptr [rbx+R_NLAYER]
    jae rl_yarn
    mov ecx, dword ptr [rbx+R_NEXPERT]
    mov edx, dword ptr [rbx+R_NUSED]
    mov r8d, dword ptr [rbx+R_NGROUP]
    mov r9d, dword ptr [rbx+R_NGUSED]
    test ecx, ecx
    jz rl_fail
    test edx, edx
    jz rl_fail
    cmp edx, ecx
    ja rl_fail
    test r8d, r8d
    jz rl_fail
    cmp r8d, 1
    je rl_yarn
    test r9d, r9d
    jz rl_fail
    cmp r9d, r8d
    ja rl_fail
    mov r10d, edx
    mov eax, ecx
    xor edx, edx
    div r8d
    test edx, edx
    jnz rl_fail
    cmp eax, 2
    jb rl_fail
    imul eax, r9d
    cmp eax, r10d
    jb rl_fail

rl_yarn:
    mov ebp, RT_OOM
    mov rcx, rbx
    call Yarn
    test eax, eax
    jz rl_fail
    mov rcx, rbx
    call BindAll
    mov rbp, qword ptr [rbx+R_ERR]
    test rbp, rbp
    jnz rl_fail
    mov rcx, rbx
    call Windows
    mov ebp, eax
    test ebp, ebp
    jnz rl_fail
    mov rcx, rbx
    call FabricExecInit
    mov ebp, eax
    test ebp, ebp
    jnz rl_fail
    test r15, r15
    jz rl_ok
    mov dword ptr [r15], 0
rl_ok:
    mov rax, rbx
    FN_LEAVE
rl_fail:
    mov rcx, rbx
    call FabricRuntimeFree
rl_none:
    test r15, r15
    jz rl_z
    mov dword ptr [r15], ebp
rl_z:
    xor eax, eax
    FN_LEAVE
FabricRuntimeLoad ENDP

FabricRuntimeFree PROC FRAME
    FN_ENTER
    test rcx, rcx
    jz rf_o
    mov rbx, rcx
    call FabricExecFree
    lea rcx, [rbx+R_ARENA]
    call FabricArenaFree
rf_o:
    FN_LEAVE
FabricRuntimeFree ENDP

END

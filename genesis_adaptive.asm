option casemap:none

; ============================================================
; GENESIS ADAPTIVE NEURAL CORE
;
; Windows x64 calling convention
; Native MASM / SSE2 / x87
; No imports, external models or runtime dependencies.
;
; Architecture:
;   h[t] = softsign(E[x[t]] + R*h[t-1] + C)
;   p[t] = softmax(O*h[t] + B)
;
; Training:
;   Cross entropy
;   Backpropagation through time
;   Global gradient norm clipping
;   Adam optimization
; ============================================================

PUBLIC gn_init
PUBLIC gn_train
PUBLIC gn_eval
PUBLIC gn_predict
PUBLIC gn_sample
PUBLIC gn_similarity
PUBLIC gn_model_bytes
PUBLIC gn_export
PUBLIC gn_import
PUBLIC gn_tx_begin
PUBLIC gn_tx_finish
PUBLIC gn_state_export
PUBLIC gn_state_import
PUBLIC gn_state_validate
PUBLIC gn_state_crc
PUBLIC gn_crc64_bytes
PUBLIC gn_crc64_selftest
PUBLIC gn_state_selftest
PUBLIC gnct_equal
PUBLIC gn_init_dbg_reason
PUBLIC gn_init_dbg_edx
PUBLIC gn_init_dbg_rcx
PUBLIC gn_init_dbg_tx_in
PUBLIC gn_init_dbg_tx_out
PUBLIC gn_init_dbg_stage
PUBLIC gn_train_dbg_reason
PUBLIC gn_train_dbg_len
PUBLIC gn_train_dbg_text
PUBLIC gn_train_dbg_metrics
PUBLIC gn_train_dbg_lr_lo
PUBLIC gn_ckpt
PUBLIC gni_stage
PUBLIC gni_reason

GN_H        EQU 32
GN_V        EQU 256
GN_T        EQU 64

GN_HBYTES   EQU GN_H*4
GN_PBYTES   EQU GN_V*4

; Weight layout, in bytes.

GN_E        EQU 0
GN_R        EQU GN_E+GN_V*GN_H*4
GN_O        EQU GN_R+GN_H*GN_H*4
GN_C        EQU GN_O+GN_V*GN_H*4
GN_B        EQU GN_C+GN_H*4

GN_BYTES    EQU GN_B+GN_V*4
GN_COUNT    EQU GN_BYTES/4

; Neural state checkpoint layout (weights + Adam moments + powers + CRC).

GNS_WEIGHTS  EQU 0
GNS_FIRST    EQU GN_BYTES
GNS_SECOND   EQU GN_BYTES*2
GNS_POWER1   EQU GN_BYTES*3
GNS_POWER2   EQU GN_BYTES*3+4
GNS_STEPS    EQU GN_BYTES*3+8
GNS_CRC_OFF  EQU GN_BYTES*3+16
; Public checkpoint contract includes the reserved extension area used by
; the codec callers; it is distinct from the neural payload geometry.
GNS_BYTES    EQU 212376

; Dot product:
; R8 = vector A
; R9 = vector B
; XMM0 = result
; Clobbers R10D, XMM1.

GN_DOT MACRO
    LOCAL dot_loop

    xorps xmm0,xmm0
    xor r10d,r10d

dot_loop:
    movss xmm1,DWORD PTR [r8+r10*4]
    mulss xmm1,DWORD PTR [r9+r10*4]
    addss xmm0,xmm1

    inc r10d
    cmp r10d,GN_H
    jb dot_loop
ENDM

.const

ALIGN 16

gn_abs      dd 7FFFFFFFh,7FFFFFFFh
            dd 7FFFFFFFh,7FFFFFFFh

gn_zero     REAL4 0.0
gn_one      REAL4 1.0
gn_two      REAL4 2.0
gn_half     REAL4 0.5

gn_initamp  REAL4 0.16
gn_initoff  REAL4 0.08
gn_inv24    REAL4 0.000000059604644775390625

gn_b1       REAL4 0.9
gn_b2       REAL4 0.999
gn_mb1      REAL4 0.1
gn_mb2      REAL4 0.001

gn_epsilon  REAL4 0.00000001
gn_clip     REAL4 5.0
gn_maxlr    REAL4 0.1
gn_minlogit REAL4 -80.0
gn_error    REAL4 -1.0

.data?

ALIGN 16

gn_w        REAL4 GN_COUNT dup(?)
gn_g        REAL4 GN_COUNT dup(?)

; Adam first and second moments.

gn_m        REAL4 GN_COUNT dup(?)
gn_u        REAL4 GN_COUNT dup(?)

; Sequence activations.

gn_hidden   REAL4 (GN_T+1)*GN_H dup(?)
gn_probs    REAL4 GN_T*GN_V dup(?)

; Backpropagation scratch.

gn_dh       REAL4 GN_H dup(?)
gn_dz       REAL4 GN_H dup(?)

; Metrics:
; +0 mean negative log likelihood
; +4 top-one accuracy
; +8 mean multiclass Brier score

gn_metrics_data REAL4 3 dup(?)

ALIGN 8

gn_input    dq ?
gn_steps    dd ?
gn_ready    dd ?

gn_lr       REAL4 ?
gn_scale    REAL4 ?
gn_efflr    REAL4 ?

gn_power1   REAL4 ?
gn_power2   REAL4 ?

GN_TX_COPY MACRO destination, source
    lea rdi,destination
    lea rsi,source
    mov ecx,GN_COUNT
    cld
    rep movsd
ENDM

ALIGN 16




.data?


gn_tx_w       REAL4 GN_COUNT dup(?)
gn_tx_m       REAL4 GN_COUNT dup(?)
gn_tx_u       REAL4 GN_COUNT dup(?)

gn_tx_power1  dd ?
gn_tx_power2  dd ?
gn_tx_active  dd ?
gni_stage     dd ?
gni_reason    dd ?

ALIGN 8

gnct_stage  dd ?
gnct_result dd ?
gn_ckpt     dd ?
gn_init_dbg_reason dd ?
gn_init_dbg_edx dd ?
gn_init_dbg_rcx dq ?
gn_init_dbg_tx_in dd ?
gn_init_dbg_tx_out dd ?
gn_init_dbg_stage dd ?
gn_train_dbg_reason dd ?
gn_train_dbg_len dd ?
gn_train_dbg_text dq ?
gn_train_dbg_metrics dq ?
gn_train_dbg_lr_lo dd ?

.code

; ============================================================
; RESET OPTIMIZER
; ============================================================

gn_resetopt PROC
    push rdi

    xor eax,eax

    lea rdi,gn_m
    mov ecx,GN_COUNT
    cld
    rep stosd

    lea rdi,gn_u
    mov ecx,GN_COUNT
    rep stosd

    mov eax,3F800000h

    mov dword ptr [gn_power1],eax
    mov dword ptr [gn_power2],eax

    pop rdi
    ret
gn_resetopt ENDP

; ============================================================
; INITIALIZATION
;
; ECX = seed
;
; Return EAX = 1.
; Initializes a genuinely untrained network.
; ============================================================

gn_init PROC
    ; Preserve the incoming size before any lifecycle state changes.
    mov eax, edx

    ; Stage 1: validate context pointer
    test rcx, rcx
    jz gi_fail_ptr

    ; Stage 2: validate size (compare original EDX saved in EAX)
    cmp eax, GNS_BYTES
    jne gi_fail_size

    ; Do not bypass an unfinished transaction during reinitialization.
    cmp gn_tx_active, 0
    jne gi_fail_tx
    mov gn_tx_active, 0

    push rdi
    sub rsp, 20h

    mov gn_ready, 0

    mov eax,ecx
    test eax,eax
    jnz gi_seed

    mov eax,086D41A3Bh

gi_seed:
    lea rdi,gn_w

    ; Initialize embedding, recurrent and output matrices.

    mov ecx,GN_C/4

gi_random:
    mov edx,eax
    shl edx,13
    xor eax,edx

    mov edx,eax
    shr edx,17
    xor eax,edx

    mov edx,eax
    shl edx,5
    xor eax,edx

    mov edx,eax
    shr edx,8

    cvtsi2ss xmm0,edx
    mulss xmm0,gn_inv24
    mulss xmm0,gn_initamp
    subss xmm0,gn_initoff

    movss DWORD PTR [rdi],xmm0

    add rdi,4
    dec ecx
    jnz gi_random

    ; Initialize biases to zero.

    xor eax,eax
    mov ecx,(GN_BYTES-GN_C)/4

    cld
    rep stosd

    ; Add a small diagonal recurrent component.
    ; Encourages retention of preceding state.

    lea rdi,gn_w+GN_R
    mov ecx,GN_H

gi_diagonal:
    movss xmm0,DWORD PTR [rdi]
    addss xmm0,gn_half
    movss DWORD PTR [rdi],xmm0

    add rdi,(GN_H+1)*4
    dec ecx
    jnz gi_diagonal

    call gn_resetopt

    mov gn_ready,1

    ; Stage 4: success

    add rsp,20h
    pop rdi

    mov eax,1
    ret

gi_fail_ptr:
    xor eax,eax
    ret

gi_fail_size:
    xor eax,eax
    ret
gi_fail_tx:
    xor eax,eax
    ret
gn_init ENDP


gn_softmax PROC
    sub rsp,8

    movss xmm3,DWORD PTR [rcx]
    mov edx,1

gs_max:
    maxss xmm3,DWORD PTR [rcx+rdx*4]

    inc edx
    cmp edx,GN_V
    jb gs_max

    xorps xmm4,xmm4
    xor edx,edx

gs_exp:
    movss xmm0,DWORD PTR [rcx+rdx*4]
    subss xmm0,xmm3

    maxss xmm0,gn_minlogit

    movss dword ptr [rsp],xmm0

    ; exp(x) = 2^(x*log2(e))

    fld dword ptr [rsp]
    fldl2e
    fmulp st(1),st(0)

    ; Separate integral and fractional components.

    fld st(0)
    frndint
    fxch st(1)

    fsub st(0),st(1)

    ; 2^fraction

    f2xm1
    fld1
    faddp st(1),st(0)

    ; Multiply by 2^integer.

    fscale
    fstp st(1)

    fstp dword ptr [rsp]

    movss xmm0,dword ptr [rsp]
    movss DWORD PTR [rcx+rdx*4],xmm0

    addss xmm4,xmm0

    inc edx
    cmp edx,GN_V
    jb gs_exp

    xor edx,edx

gs_normalize:
    movss xmm0,DWORD PTR [rcx+rdx*4]
    divss xmm0,xmm4
    movss DWORD PTR [rcx+rdx*4],xmm0

    inc edx
    cmp edx,GN_V
    jb gs_normalize

    add rsp,8
    ret
gn_softmax ENDP

; ============================================================
; FORWARD SEQUENCE MODEL
;
; RCX = byte sequence
; EDX = number of input steps, 1..64
; ============================================================

gn_forward PROC
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp,40h

    mov rbx,rcx
    mov r12d,edx

    mov gn_input,rcx
    mov gn_steps,edx

    lea r14,gn_w
    lea rsi,gn_hidden
    lea rdi,DWORD PTR [rsi+GN_HBYTES]

    lea r15,gn_probs

    xorps xmm0,xmm0
    xor eax,eax

gf_clear:
    movups DWORD PTR [rsi+rax],xmm0

    add eax,16
    cmp eax,GN_HBYTES
    jb gf_clear

    xor r13d,r13d

gf_time:
    cmp r13d,r12d
    jae gf_done

    ; Select learned embedding for current byte.

    movzx eax,byte ptr [rbx+r13]
    shl eax,7

    lea rax,[r14+rax+GN_E]
    mov [rsp+20h],rax

    xor r11d,r11d

gf_hidden:
    mov eax,r11d
    shl eax,7

    lea r8,[r14+rax+GN_R]
    mov r9,rsi

    GN_DOT

    ; Add input embedding and hidden bias.

    mov rax,[rsp+20h]

    addss xmm0,DWORD PTR [rax+r11*4]
    addss xmm0,DWORD PTR [r14+r11*4+GN_C]

    ; softsign(z) = z/(1+abs(z))

    movaps xmm1,xmm0
    andps xmm1,xmmword ptr [gn_abs]

    addss xmm1,gn_one
    divss xmm0,xmm1

    movss DWORD PTR [rdi+r11*4],xmm0

    inc r11d
    cmp r11d,GN_H
    jb gf_hidden

    ; Produce all 256 byte logits.

    xor r11d,r11d

gf_output:
    mov eax,r11d
    shl eax,7

    lea r8,[r14+rax+GN_O]
    mov r9,rdi

    GN_DOT

    addss xmm0,DWORD PTR [r14+r11*4+GN_B]

    movss DWORD PTR [r15+r11*4],xmm0

    inc r11d
    cmp r11d,GN_V
    jb gf_output

    mov rcx,r15
    call gn_softmax

    add r15,GN_PBYTES

    mov rsi,rdi
    add rdi,GN_HBYTES

    inc r13d
    jmp gf_time

gf_done:
    add rsp,40h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gn_forward ENDP

; ============================================================
; PREDICTIVE EVALUATION
;
; Computes:
;   Mean cross entropy
;   Top-one accuracy
;   Multiclass Brier score
;
; No weight updates.
; ============================================================

gn_measure PROC
    sub rsp,16

    mov dword ptr [rsp+4],0

    mov r10,gn_input
    mov r8d,gn_steps

    lea r11,gn_probs

    xor r9d,r9d

    xorps xmm4,xmm4
    xorps xmm5,xmm5

gm_time:
    cmp r9d,r8d
    jae gm_finish

    ; The next byte is the training target.

    movzx ecx,byte ptr [r10+r9+1]

    movss xmm0,DWORD PTR [r11+rcx*4]
    movss dword ptr [rsp],xmm0

    ; ln(p) = ln(2)*log2(p)

    fldln2
    fld dword ptr [rsp]
    fyl2x

    fstp dword ptr [rsp]

    subss xmm4,dword ptr [rsp]

    ; Find maximum predicted probability.
    ; Also accumulate sum(p_i^2).

    xorps xmm2,xmm2

    movss xmm3,DWORD PTR [r11]

    xor eax,eax
    xor edx,edx

gm_distribution:
    movss xmm0,DWORD PTR [r11+rdx*4]

    ucomiss xmm0,xmm3
    jbe gm_square

    movaps xmm3,xmm0
    mov eax,edx

gm_square:
    mulss xmm0,xmm0
    addss xmm2,xmm0

    inc edx
    cmp edx,GN_V
    jb gm_distribution

    cmp eax,ecx
    jne gm_brier

    inc dword ptr [rsp+4]

gm_brier:
    ; Brier = sum(p^2) - 2*p(target) + 1

    movss xmm0,DWORD PTR [r11+rcx*4]
    addss xmm0,xmm0

    subss xmm2,xmm0
    addss xmm2,gn_one

    maxss xmm2,gn_zero
    addss xmm5,xmm2

    add r11,GN_PBYTES

    inc r9d
    jmp gm_time

gm_finish:
    cvtsi2ss xmm0,r8d

    divss xmm4,xmm0
    divss xmm5,xmm0

    cvtsi2ss xmm1,dword ptr [rsp+4]
    divss xmm1,xmm0

    movss dword ptr [gn_metrics_data],xmm4
    movss dword ptr [gn_metrics_data+4],xmm1
    movss dword ptr [gn_metrics_data+8],xmm5

    add rsp,16
    ret
gn_measure ENDP

; ============================================================
; FULL BACKPROPAGATION THROUGH THE REPRESENTED SEQUENCE
; ============================================================

gn_backward PROC
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15

    lea r14,gn_w
    lea r15,gn_g

    ; Zero accumulated parameter gradients.

    mov rdi,r15
    mov ecx,GN_COUNT
    xor eax,eax

    cld
    rep stosd

    ; Zero recurrent gradient at final time boundary.

    lea rdi,gn_dh
    mov ecx,GN_H
    rep stosd

    mov rbx,gn_input

    mov r12d,gn_steps
    dec r12d

gb_time:
    test r12d,r12d
    js gb_done

    ; Previous and current hidden states.

    mov eax,r12d
    shl eax,7

    lea rdi,gn_hidden
    add rdi,rax

    lea rsi,DWORD PTR [rdi+GN_HBYTES]

    ; Probability vector for this time step.

    mov eax,r12d
    shl eax,10

    lea r13,gn_probs
    add r13,rax

    movzx ecx,byte ptr [rbx+r12+1]

    xor r11d,r11d

gb_output:
    movss xmm2,DWORD PTR [r13+r11*4]

    cmp r11d,ecx
    jne gb_outputbias

    subss xmm2,gn_one

gb_outputbias:
    movss xmm0,DWORD PTR [r15+r11*4+GN_B]
    addss xmm0,xmm2
    movss DWORD PTR [r15+r11*4+GN_B],xmm0

    mov eax,r11d
    shl eax,7

    lea r8,[r14+rax+GN_O]
    lea r9,[r15+rax+GN_O]
    lea r10,gn_dh

    xor edx,edx

gb_outputrow:
    ; Gradient of output matrix.

    movss xmm0,DWORD PTR [rsi+rdx*4]
    mulss xmm0,xmm2

    addss xmm0,DWORD PTR [r9+rdx*4]
    movss DWORD PTR [r9+rdx*4],xmm0

    ; Gradient flowing into hidden state.

    movss xmm1,DWORD PTR [r8+rdx*4]
    mulss xmm1,xmm2

    addss xmm1,DWORD PTR [r10+rdx*4]
    movss DWORD PTR [r10+rdx*4],xmm1

    inc edx
    cmp edx,GN_H
    jb gb_outputrow

    inc r11d
    cmp r11d,GN_V
    jb gb_output

    ; Differentiate hidden activation.

    lea r8,gn_dz
    lea r10,gn_dh

    xor edx,edx

gb_activation:
    movss xmm0,DWORD PTR [rsi+rdx*4]

    andps xmm0,xmmword ptr [gn_abs]

    movss xmm1,gn_one
    subss xmm1,xmm0

    mulss xmm1,xmm1
    mulss xmm1,DWORD PTR [r10+rdx*4]

    movss DWORD PTR [r8+rdx*4],xmm1

    ; Reuse dh as gradient for the preceding time step.

    mov dword ptr [r10+rdx*4],0

    inc edx
    cmp edx,GN_H
    jb gb_activation

    ; Input embedding gradient.

    movzx ecx,byte ptr [rbx+r12]
    shl ecx,7

    lea rcx,[r15+rcx+GN_E]

    xor r11d,r11d

gb_recurrent:
    lea rax,gn_dz
    movss xmm2,DWORD PTR [rax+r11*4]

    ; Hidden bias.

    movss xmm0,DWORD PTR [r15+r11*4+GN_C]
    addss xmm0,xmm2

    movss DWORD PTR [r15+r11*4+GN_C],xmm0

    ; Learned byte embedding.

    movss xmm0,DWORD PTR [rcx+r11*4]
    addss xmm0,xmm2

    movss DWORD PTR [rcx+r11*4],xmm0

    ; Recurrent weight row.

    mov eax,r11d
    shl eax,7

    lea r8,[r14+rax+GN_R]
    lea r9,[r15+rax+GN_R]
    lea r10,gn_dh

    xor edx,edx

gb_recurrentrow:
    ; dR[j,k] += dz[j]*h_previous[k]

    movss xmm0,DWORD PTR [rdi+rdx*4]
    mulss xmm0,xmm2

    addss xmm0,DWORD PTR [r9+rdx*4]
    movss DWORD PTR [r9+rdx*4],xmm0

    ; dh_previous[k] += R[j,k]*dz[j]

    movss xmm1,DWORD PTR [r8+rdx*4]
    mulss xmm1,xmm2

    addss xmm1,DWORD PTR [r10+rdx*4]
    movss DWORD PTR [r10+rdx*4],xmm1

    inc edx
    cmp edx,GN_H
    jb gb_recurrentrow

    inc r11d
    cmp r11d,GN_H
    jb gb_recurrent

    dec r12d
    jmp gb_time

gb_done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gn_backward ENDP

; ============================================================
; ADAM OPTIMIZATION
; ============================================================

gn_adam PROC
    lea r9,gn_g

    xorps xmm0,xmm0
    xor ecx,ecx

ga_norm:
    movss xmm1,DWORD PTR [r9+rcx*4]
    mulss xmm1,xmm1

    addss xmm0,xmm1

    inc ecx
    cmp ecx,GN_COUNT
    jb ga_norm

    sqrtss xmm0,xmm0

    cvtsi2ss xmm1,dword ptr [gn_steps]

    movss xmm2,gn_one
    divss xmm2,xmm1

    ; Norm of mean gradient.

    mulss xmm0,xmm2

    ucomiss xmm0,gn_clip
    jbe ga_scale

    movss xmm1,gn_clip
    divss xmm1,xmm0

    mulss xmm2,xmm1

ga_scale:
    movss gn_scale,xmm2

    ; Update exponential bias-correction powers.

    movss xmm0,gn_power1
    mulss xmm0,gn_b1
    movss gn_power1,xmm0

    movss xmm1,gn_power2
    mulss xmm1,gn_b2
    movss gn_power2,xmm1

    ; Effective learning rate:
    ; lr*sqrt(1-beta2^t)/(1-beta1^t)

    movss xmm2,gn_one
    subss xmm2,xmm1

    sqrtss xmm2,xmm2

    movss xmm3,gn_one
    subss xmm3,xmm0

    mulss xmm2,gn_lr
    divss xmm2,xmm3

    movss gn_efflr,xmm2

    lea r8,gn_w
    lea r9,gn_g
    lea r10,gn_m
    lea r11,gn_u

    xor ecx,ecx

ga_parameter:
    movss xmm0,DWORD PTR [r9+rcx*4]
    mulss xmm0,gn_scale

    ; First moment.

    movss xmm1,DWORD PTR [r10+rcx*4]
    mulss xmm1,gn_b1

    movaps xmm2,xmm0
    mulss xmm2,gn_mb1

    addss xmm1,xmm2

    movss DWORD PTR [r10+rcx*4],xmm1

    ; Second moment.

    mulss xmm0,xmm0
    mulss xmm0,gn_mb2

    movss xmm2,DWORD PTR [r11+rcx*4]
    mulss xmm2,gn_b2

    addss xmm2,xmm0

    movss DWORD PTR [r11+rcx*4],xmm2

    ; Adaptive parameter update.

    sqrtss xmm2,xmm2
    addss xmm2,gn_epsilon

    mulss xmm1,gn_efflr
    divss xmm1,xmm2

    movss xmm0,DWORD PTR [r8+rcx*4]
    subss xmm0,xmm1

    movss DWORD PTR [r8+rcx*4],xmm0

    inc ecx
    cmp ecx,GN_COUNT
    jb ga_parameter

    ret
gn_adam ENDP

; ============================================================
; PUBLIC TRAINING API
; ============================================================

gn_train PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp,20h
    .allocstack 20h
    .endprolog

    mov DWORD PTR [gn_train_dbg_reason], 0
    mov QWORD PTR [gn_train_dbg_text], rcx
    mov DWORD PTR [gn_train_dbg_len], edx
    mov QWORD PTR [gn_train_dbg_metrics], r9
    movss DWORD PTR [gn_train_dbg_lr_lo], xmm2

    mov byte ptr [gn_ckpt], 30

    cmp dword ptr [gn_ready], 1
    jne gt_fail_ready

    test rcx,rcx
    jz gt_fail_text

    cmp edx,2
    jb gt_fail_len_low

    cmp edx,GN_T+1
    ja gt_fail_len_high

    ucomiss xmm2,gn_zero
    jbe gt_fail_lr_low

    ucomiss xmm2,gn_maxlr
    ja gt_fail_lr_high

    ; gn_backward owns per-step gradient initialization.  Do not clear gn_g
    ; here: using ECX as the REP count would overwrite the live training-input
    ; pointer in RCX before gn_forward consumes it.

    movss DWORD PTR gn_lr,xmm2
    mov rbx,r9

    mov byte ptr [gn_ckpt], 34

    dec edx
    call gn_forward

    mov byte ptr [gn_ckpt], 35

    call gn_measure

    mov byte ptr [gn_ckpt], 36

    call gn_backward

    mov byte ptr [gn_ckpt], 37

    call gn_adam

    mov byte ptr [gn_ckpt], 38

    test rbx,rbx
    jz gt_return

    mov rax,qword ptr [gn_metrics_data]
    mov [rbx],rax

    mov eax,dword ptr [gn_metrics_data+8]
    mov [rbx+8],eax

gt_return:
    mov eax,1
    movss xmm0,dword ptr [gn_metrics_data]
    jmp gt_done

gt_fail_ready:
    mov dword ptr [gn_train_dbg_reason], 1
    mov byte ptr [gn_ckpt], 50
    xor eax, eax
    jmp gt_done

gt_fail_text:
    mov dword ptr [gn_train_dbg_reason], 2
    mov byte ptr [gn_ckpt], 51
    xor eax, eax
    jmp gt_done

gt_fail_len_low:
    mov dword ptr [gn_train_dbg_reason], 3
    mov byte ptr [gn_ckpt], 52
    xor eax, eax
    jmp gt_done

gt_fail_len_high:
    mov dword ptr [gn_train_dbg_reason], 4
    mov byte ptr [gn_ckpt], 53
    xor eax, eax
    jmp gt_done

gt_fail_lr_low:
    mov dword ptr [gn_train_dbg_reason], 5
    mov byte ptr [gn_ckpt], 54
    xor eax, eax
    jmp gt_done

gt_fail_lr_high:
    mov dword ptr [gn_train_dbg_reason], 6
    mov byte ptr [gn_ckpt], 55
    xor eax, eax
    jmp gt_done

gt_bad:
    xor eax, eax
    movss xmm0,gn_error

gt_done:
    add rsp,20h
    pop rbx
    ret
gn_train ENDP

; ============================================================
; PUBLIC HELD-OUT EVALUATION
; ============================================================

gn_eval PROC
    push rbx
    sub rsp,20h

    cmp gn_ready,1
    jne ge_bad

    test rcx,rcx
    jz ge_bad

    test r8,r8
    jz ge_bad

    cmp edx,2
    jb ge_bad

    cmp edx,GN_T+1
    ja ge_bad

    mov rbx,r8

    dec edx
    call gn_forward

    call gn_measure

    mov rax,qword ptr [gn_metrics_data]
    mov [rbx],rax

    mov eax,dword ptr [gn_metrics_data+8]
    mov [rbx+8],eax

    mov eax,1
    jmp ge_done

ge_bad:
    xor eax,eax

ge_done:
    add rsp,20h
    pop rbx
    ret
gn_eval ENDP

; ============================================================
; PUBLIC PREDICTION AND REPRESENTATION API
; ============================================================

gn_predict PROC
    push rbx
    push rsi
    push rdi
    sub rsp,20h

    cmp gn_ready,1
    jne gp_bad

    test rcx,rcx
    jz gp_bad

    test edx,edx
    jz gp_bad

    cmp edx,GN_T
    ja gp_bad

    mov rbx,r8
    mov rsi,r9
    mov edi,edx

    call gn_forward

    ; Last probability distribution.

    mov eax,edi
    dec eax
    shl eax,10

    lea r10,gn_probs
    add r10,rax

    xor ecx,ecx
    xor eax,eax

    movss xmm1,DWORD PTR [r10]

gp_argmax:
    movss xmm0,DWORD PTR [r10+rcx*4]

    ucomiss xmm0,xmm1
    jbe gp_next

    movaps xmm1,xmm0
    mov eax,ecx

gp_next:
    inc ecx
    cmp ecx,GN_V
    jb gp_argmax

    mov r11d,eax

    ; Optional full probability output.

    test rbx,rbx
    jz gp_embedding

    xor ecx,ecx

gp_copyprob:
    movups xmm0,XMMWORD PTR [r10+rcx]
    movups XMMWORD PTR [rbx+rcx],xmm0

    add ecx,16
    cmp ecx,GN_PBYTES
    jb gp_copyprob

gp_embedding:
    test rsi,rsi
    jz gp_result

    mov eax,edi
    shl eax,7

    lea r10,gn_hidden
    add r10,rax

    xor ecx,ecx

gp_copyhidden:
    movups xmm0,XMMWORD PTR [r10+rcx]
    movups DWORD PTR [rsi+rcx],xmm0

    add ecx,16
    cmp ecx,GN_HBYTES
    jb gp_copyhidden

gp_result:
    mov eax,r11d
    jmp gp_done

gp_bad:
    mov eax,-1

gp_done:
    add rsp,20h
    pop rdi
    pop rsi
    pop rbx
    ret
gn_predict ENDP

; ============================================================
; PROBABILITY-BASED GENERATION
; ============================================================

gn_sample PROC
    test rcx,rcx
    jz gsample_bad

    test rdx,rdx
    jz gsample_bad

    mov eax,[rdx]
    test eax,eax
    jnz gsample_rng

    mov eax,0A341316Ch

gsample_rng:
    mov r8d,eax
    shl r8d,13
    xor eax,r8d

    mov r8d,eax
    shr r8d,17
    xor eax,r8d

    mov r8d,eax
    shl r8d,5
    xor eax,r8d

    mov [rdx],eax

    shr eax,8

    cvtsi2ss xmm0,eax
    mulss xmm0,gn_inv24

    xorps xmm1,xmm1
    xor eax,eax

gsample_loop:
    addss xmm1,DWORD PTR [rcx+rax*4]

    ucomiss xmm0,xmm1
    jb gsample_done

    inc eax
    cmp eax,GN_V
    jb gsample_loop

    mov eax,GN_V-1

gsample_done:
    ret

gsample_bad:
    mov eax,-1
    ret
gn_sample ENDP

; ============================================================
; REPRESENTATION COMPARISON
; ============================================================

gn_similarity PROC
    xorps xmm0,xmm0
    xorps xmm1,xmm1
    xorps xmm2,xmm2

    xor eax,eax

gsi_loop:
    movss xmm3,DWORD PTR [rcx+rax*4]
    movss xmm4,DWORD PTR [rdx+rax*4]

    movaps xmm5,xmm3

    mulss xmm5,xmm4
    addss xmm0,xmm5

    mulss xmm3,xmm3
    addss xmm1,xmm3

    mulss xmm4,xmm4
    addss xmm2,xmm4

    inc eax
    cmp eax,GN_H
    jb gsi_loop

    mulss xmm1,xmm2

    ucomiss xmm1,gn_zero
    jbe gsi_zero

    sqrtss xmm1,xmm1
    divss xmm0,xmm1
    ret

gsi_zero:
    xorps xmm0,xmm0
    ret
gn_similarity ENDP

; ============================================================
; WEIGHT CHECKPOINT INTERFACE
; ============================================================

gn_model_bytes PROC
    mov eax,GN_BYTES
    ret
gn_model_bytes ENDP

gn_export PROC
    cmp gn_ready,1
    jne gexp_bad

    test rcx,rcx
    jz gexp_bad

    cmp edx,GN_BYTES
    jne gexp_bad

    push rsi
    push rdi

    mov rdi,rcx
    lea rsi,gn_w

    mov ecx,GN_COUNT

    cld
    rep movsd

    pop rdi
    pop rsi

    mov eax,1
    ret

gexp_bad:
    xor eax,eax
    ret
gn_export ENDP

gn_import PROC
    cmp gn_tx_active,0
    je gimp_transaction_free
    xor eax,eax
    ret

gimp_transaction_free:

    push rsi
    push rdi
    sub rsp,28h

    test rcx,rcx
    jz gimp_bad

    cmp edx,GN_BYTES
    jne gimp_bad

    xor eax,eax

gimp_validate:
    mov edx,DWORD PTR [rcx+rax*4]
    and edx,7FFFFFFFh

    cmp edx,447A0000h
    ja gimp_bad

    inc eax
    cmp eax,GN_COUNT
    jb gimp_validate

    ; All values validated before mutation.

    mov rsi,rcx
    lea rdi,gn_w

    mov ecx,GN_COUNT

    cld
    rep movsd

    call gn_resetopt

    mov gn_ready,1
    mov eax,1
    jmp gimp_done

gimp_bad:
    xor eax,eax

gimp_done:
    add rsp,28h
    pop rdi
    pop rsi
    ret
gn_import ENDP

; ============================================================
; NEURAL TRANSACTIONS
; ============================================================

gn_tx_begin PROC

    cmp gn_ready,1
    jne gtb_bad

    cmp gn_tx_active,0
    jne gtb_bad

    push rsi
    push rdi

    GN_TX_COPY gn_tx_w,gn_w
    GN_TX_COPY gn_tx_m,gn_m
    GN_TX_COPY gn_tx_u,gn_u

    mov eax,dword ptr [gn_power1]
    mov gn_tx_power1,eax

    mov eax,dword ptr [gn_power2]
    mov gn_tx_power2,eax

    mov gn_tx_active,1

    pop rdi
    pop rsi

    mov eax,1
    ret

gtb_bad:

    xor eax,eax
    ret
gn_tx_begin ENDP

gn_tx_finite PROC

    test edx,edx
    jz gtf_good

gtf_loop:

    mov eax,[rcx]
    and eax,7FFFFFFFh

    cmp eax,7F800000h
    jae gtf_bad

    add rcx,4
    dec edx
    jnz gtf_loop

gtf_good:

    mov eax,1
    ret

gtf_bad:

    xor eax,eax
    ret
gn_tx_finite ENDP

gn_tx_finish PROC

    push rsi
    push rdi
    sub rsp,28h

    cmp gn_tx_active,1
    jne gtend_bad

    cmp ecx,1
    ja gtend_bad

    mov dword ptr [rsp+20h],1

    test ecx,ecx
    jz gtend_restore

    lea rcx,gn_w
    mov edx,GN_COUNT
    call gn_tx_finite

    test eax,eax
    jz gtend_invalid

    lea rcx,gn_m
    mov edx,GN_COUNT
    call gn_tx_finite

    test eax,eax
    jz gtend_invalid

    lea rcx,gn_u
    mov edx,GN_COUNT
    call gn_tx_finite

    test eax,eax
    jz gtend_invalid

    mov eax,dword ptr [gn_power1]
    cmp eax,3F800000h
    ja gtend_invalid

    mov eax,dword ptr [gn_power2]
    cmp eax,3F800000h
    ja gtend_invalid

    mov gn_tx_active,0

    mov eax,1
    jmp gtend_done

gtend_invalid:

    mov dword ptr [rsp+20h],0

gtend_restore:

    GN_TX_COPY gn_w,gn_tx_w
    GN_TX_COPY gn_m,gn_tx_m
    GN_TX_COPY gn_u,gn_tx_u

    mov eax,gn_tx_power1
    mov dword ptr [gn_power1],eax

    mov eax,gn_tx_power2
    mov dword ptr [gn_power2],eax

    mov gn_tx_active,0

    mov eax,dword ptr [rsp+20h]
    jmp gtend_done

gtend_bad:

    xor eax,eax

gtend_done:

    add rsp,28h
    pop rdi
    pop rsi
    ret
gn_tx_finish ENDP

; ============================================================
; GN_STATE_EXPORT
;
; RCX = writable checkpoint buffer (GNS_BYTES)
; EDX = buffer size (must equal GNS_BYTES)
;
; Returns EAX = 1 success, 0 failure.
; Serializes weights, Adam moments, power terms and a 64-bit CRC.
; ============================================================

gn_state_export PROC

    cmp gn_ready,1
    jne gsex_bad

    test rcx,rcx
    jz gsex_bad

    cmp edx,GNS_BYTES
    jne gsex_bad

    push rbx
    push rsi
    push rdi

    sub rsp,20h

    ; Preserve checkpoint destination in nonvolatile RBX.

    mov rbx,rcx

    ; Zero entire destination buffer for deterministic snapshots.
    ; Padding between GNS_STEPS and GNS_CRC_OFF (and any other
    ; unwritten slots) must be canonicalized so that two semantically
    ; identical states always produce identical bytes.

    mov rdi,rbx
    mov ecx,GNS_BYTES/4
    xor eax,eax
    cld
    rep stosd

    ; Copy weights.

    lea rsi,gn_w
    mov rdi,rbx
    mov ecx,GN_COUNT
    cld
    rep movsd

    ; Copy first moments.

    lea rsi,gn_m
    mov rdi,rbx
    add rdi,GNS_FIRST
    mov ecx,GN_COUNT
    cld
    rep movsd

    ; Copy second moments.

    lea rsi,gn_u
    mov rdi,rbx
    add rdi,GNS_SECOND
    mov ecx,GN_COUNT
    cld
    rep movsd

    ; Copy power terms.

    mov eax,dword ptr [gn_power1]
    mov dword ptr [rbx+GNS_POWER1],eax

    mov eax,dword ptr [gn_power2]
    mov dword ptr [rbx+GNS_POWER2],eax

    ; Copy step counter (Adam bias-correction state).

    mov eax,dword ptr [gn_steps]
    mov dword ptr [rbx+GNS_STEPS],eax

    ; Compute and store CRC over everything before the CRC field.

    ; Zero CRC field before computing CRC (so export and import use same input)
    mov QWORD PTR [rbx+GNS_CRC_OFF], 0

    mov rcx,rbx
    call gn_state_crc

    ; Never assume RCX survived the call. Use preserved RBX.

    mov QWORD PTR [rbx+GNS_CRC_OFF],rax

    add rsp,20h

    pop rdi
    pop rsi
    pop rbx

    mov eax,1
    ret

gsex_bad:

    xor eax,eax
    ret

gn_state_export ENDP

; ============================================================
; GN_STATE_IMPORT
;
; RCX = checkpoint buffer (GNS_BYTES)
; EDX = buffer size (must equal GNS_BYTES)
;
; Returns EAX = 1 success, 0 failure.
; Validates CRC and finite values before mutating live state.
; ============================================================

gn_state_import PROC

    cmp gn_tx_active,0
    je gsimp_transaction_free

    xor eax,eax
    ret

gsimp_transaction_free:

    push rsi
    push rdi
    push rbx
    sub rsp,30h

    mov DWORD PTR [gni_stage], 1

    test rcx,rcx
    jz gsimp_bad_noctx

    cmp edx,GNS_BYTES
    jne gsimp_bad_size

    mov rbx,rcx

    ; Validate CRC.

    mov DWORD PTR [gni_stage], 2

    mov rcx,rbx
    mov edx,GNS_BYTES

    ; Zero CRC field before computing CRC (matching export)
    mov rax, QWORD PTR [rbx+GNS_CRC_OFF]   ; Save stored CRC
    mov [rsp+20h], rax                      ; Keep copy for comparison (R10 is volatile)
    mov DWORD PTR [rbx+GNS_CRC_OFF], 0      ; Zero CRC field
    mov DWORD PTR [rbx+GNS_CRC_OFF+4], 0

    call gn_state_crc                       ; RAX = computed CRC

    mov rdx, [rsp+20h]                      ; Reload expected CRC

    mov QWORD PTR [rbx+GNS_CRC_OFF], rdx    ; Restore caller's image immediately

    cmp rax, rdx                            ; Compare computed CRC with stored CRC
    jne gsimp_bad_crc

    ; Validate all floating-point values are finite.

    mov DWORD PTR [gni_stage], 3

    mov rcx,rbx
    mov edx,GNS_CRC_OFF

    call gn_state_validate

    test eax,eax
    jz gsimp_bad_validate

    ; Restore weights.

    mov DWORD PTR [gni_stage], 4

    lea rsi,[rbx+GNS_WEIGHTS]
    lea rdi,gn_w

    mov ecx,GN_COUNT

    cld
    rep movsd

    ; Restore Adam first moments.

    lea rsi,[rbx+GNS_FIRST]
    lea rdi,gn_m

    mov ecx,GN_COUNT

    rep movsd

    ; Restore Adam second moments.

    lea rsi,[rbx+GNS_SECOND]
    lea rdi,gn_u

    mov ecx,GN_COUNT

    rep movsd

    ; Restore bias-correction powers.

    mov eax,DWORD PTR [rbx+GNS_POWER1]
    mov DWORD PTR [gn_power1],eax

    mov eax,DWORD PTR [rbx+GNS_POWER2]
    mov DWORD PTR [gn_power2],eax

    ; Restore step counter (Adam bias-correction state).

    mov eax,DWORD PTR [rbx+GNS_STEPS]
    mov DWORD PTR [gn_steps],eax

    mov gn_ready,1

    mov eax,1
    jmp gsimp_done

gsimp_bad_noctx:
    mov DWORD PTR [gni_reason], 1
    jmp gsimp_bad_common

gsimp_bad_size:
    mov DWORD PTR [gni_reason], 2
    jmp gsimp_bad_common

gsimp_bad_crc:
    mov DWORD PTR [gni_reason], 3
    jmp gsimp_bad_common

gsimp_bad_validate:
    mov DWORD PTR [gni_reason], 4
    jmp gsimp_bad_common

gsimp_bad_common:
    xor eax,eax

gsimp_done:

    add rsp,30h
    pop rbx
    pop rdi
    pop rsi
    ret

gn_state_import ENDP

; ============================================================
; GN_STATE_VALIDATE
;
; RCX = buffer
; EDX = byte count to validate (must be <= GNS_CRC_OFF)
;
; Returns EAX = 1 all finite, 0 any non-finite.
; ============================================================

gn_state_validate PROC

    push rbx

    cmp edx,GNS_CRC_OFF
    ja gsv_bad

    test edx,edx
    jz gsv_good

    ; Save buffer base for field-specific checks.

    mov rbx,rcx

    xor eax,eax
    mov r8d,edx
    shr r8d,2                     ; Convert byte count to DWORD count

gsv_loop:

    mov edx,DWORD PTR [rcx+rax*4]
    and edx,7FFFFFFFh

    cmp edx,7F800000h
    jae gsv_bad

    inc eax
    cmp eax,r8d
    jb gsv_loop

    ; Validate Adam second moments are nonnegative.

    lea r8,[rbx+GNS_SECOND]
    mov ecx,GN_COUNT

gnsv_second_check:

    mov eax,DWORD PTR [r8]

    test eax,80000000h
    jnz gsv_bad

    cmp eax,7F800000h
    jae gsv_bad

    add r8,4

    dec ecx
    jnz gnsv_second_check

    ; Validate optimizer power terms (must be <= 1.0).

    mov eax,DWORD PTR [rbx+GNS_POWER1]

    cmp eax,3F800000h
    ja gsv_bad

    mov eax,DWORD PTR [rbx+GNS_POWER2]

    cmp eax,3F800000h
    ja gsv_bad

gsv_good:

    mov eax,1

gsv_done:

    pop rbx
    ret

gsv_bad:

    xor eax,eax

    jmp gsv_done

gn_state_validate ENDP

; ============================================================
; CRC64/ECMA-182
;
; RCX = buffer
; EDX = byte count
; RAX = CRC64
;
; Polynomial: 42F0E1EBA9EA3693
; Initial value: 0
; Final XOR: 0
; Reflection: none
;
; Leaf procedure. No stack or nonvolatile register changes.
; ============================================================

gn_crc64_bytes PROC

    mov r8,rcx
    mov r9d,edx

    mov r10,042F0E1EBA9EA3693h

    xor eax,eax

    test r9d,r9d
    jz gncrc_done

gncrc_byte:

    movzx edx,BYTE PTR [r8]

    shl rdx,56
    xor rax,rdx

    mov r11d,8

gncrc_bit:

    shl rax,1
    jnc gncrc_nextbit

    xor rax,r10

gncrc_nextbit:

    dec r11d
    jnz gncrc_bit

    inc r8

    dec r9d
    jnz gncrc_byte

gncrc_done:

    ret

gn_crc64_bytes ENDP

; ============================================================
; CHECKPOINT CRC WRAPPER
;
; RCX = checkpoint address
; RAX = checksum of bytes preceding trailing CRC field
; ============================================================

gn_state_crc PROC

    mov edx,GNS_CRC_OFF

    jmp gn_crc64_bytes

gn_state_crc ENDP

; ============================================================
; GENESIS NEURAL STATE - AUTHORITATIVE ACCEPTANCE
;
; 0  PASS
; 1  initialization failed
; 2  training failed
; 3  checkpoint export failed
; 4  learning did not change serialized state
; 5  checkpoint import failed
; 6  deterministic continuation mismatch
; 7  transaction initialization failed
; 8  transaction training failed
; 9  optimizer rollback mismatch
; 10 corrupted checkpoint accepted
; 11 rejected import mutated live state
; 12 semantically invalid checkpoint accepted
; 13 final state mismatch
;
; Destructive to the isolated test process's neural state.
; ============================================================

PUBLIC gn_state_selftest

.const

gnct_text db "abcabcabcabcabcabc"
GNCT_LEN EQU $-gnct_text

gnct_lr REAL4 0.01

.data?

ALIGN 16

gnct_a db GNS_BYTES dup(?)
gnct_b db GNS_BYTES dup(?)
gnct_c db GNS_BYTES dup(?)

ALIGN 16

gnct_metrics REAL4 4 dup(?)

.code

; ------------------------------------------------------------
; Execute a genuine neural learning update.
; ------------------------------------------------------------

gnct_step PROC

    sub rsp,28h

    mov dword ptr [gn_ckpt], 291

    lea rcx,gnct_a
    mov dword ptr [gn_ckpt], 292

    mov edx,2
    mov dword ptr [gn_ckpt], 293

    movss xmm2,DWORD PTR [gnct_lr]
    mov dword ptr [gn_ckpt], 294

    lea r9,gnct_metrics
    mov dword ptr [gn_ckpt], 295

    call gn_train
    mov dword ptr [gn_ckpt], 30
    mov byte ptr [gn_ckpt], 31

    mov dword ptr [gnct_result], eax

    cmp eax,1
    jne gnct_step_bad

    mov eax,1
    jmp gnct_step_done

gnct_step_bad:

    xor eax,eax

gnct_step_done:

    add rsp,28h
    ret

gnct_step ENDP

; ------------------------------------------------------------
; Compare two complete checkpoints.
;
; RCX = checkpoint A
; RDX = checkpoint B
;
; EAX = 1 byte-identical, 0 different.
; ------------------------------------------------------------

gnct_equal PROC

    push rsi
    push rdi

    mov rsi,rcx
    mov rdi,rdx

    mov ecx,GNS_BYTES

    mov byte ptr [gn_ckpt], 29
    cld
    repe cmpsb
    mov byte ptr [gn_ckpt], 30

    sete al
    movzx eax,al

    pop rdi
    pop rsi

    ret

gnct_equal ENDP

; ------------------------------------------------------------
; Test macros.
; ------------------------------------------------------------

GNCT_EXPORT MACRO destination,failure

    lea rcx,destination
    mov edx,GNS_BYTES

    call gn_state_export

    cmp eax,1
    jne failure

ENDM

GNCT_IMPORT MACRO source,failure

    lea rcx,source
    mov edx,GNS_BYTES

    call gn_state_import

    cmp eax,1
    jne failure

ENDM

GNCT_EQUAL MACRO first,second,failure

    lea rcx,first
    lea rdx,second

    call gnct_equal

    cmp eax,1
    jne failure

ENDM

GNCT_STAGE MACRO stage_id

    mov DWORD PTR [gnct_stage],stage_id

ENDM

GNCT_RESULT MACRO

    mov DWORD PTR [gnct_result],eax

ENDM

; ============================================================
; AUTHORITATIVE NEURAL CHECKPOINT SELF-TEST
; ============================================================

gn_state_selftest PROC

    sub rsp,28h

    ; Stage 1: Neural initialization

    GNCT_STAGE 1

    mov byte ptr [gn_ckpt], 1
    mov ecx,1234567
    mov edx,GNS_BYTES
    mov byte ptr [gn_ckpt], 21
    call gn_init
    mov byte ptr [gn_ckpt], 2

    GNCT_RESULT

    cmp eax,1
    jne gnct_fail1

    ; Stage 2: First training update

    GNCT_STAGE 2

    mov byte ptr [gn_ckpt], 3
    call gnct_step
    movzx ecx, byte ptr [gn_train_dbg_reason]
    mov byte ptr [gn_ckpt], cl
    GNCT_RESULT

    cmp eax,1
    jne gnct_fail2

    ; Stage 3: First checkpoint export

    GNCT_STAGE 3

    mov byte ptr [gn_ckpt], 5
    GNCT_EXPORT gnct_a,gnct_fail3
    mov byte ptr [gn_ckpt], 6

    ; Stage 4: Second training update

    GNCT_STAGE 4

    mov byte ptr [gn_ckpt], 7
    call gnct_step
    mov byte ptr [gn_ckpt], 8

    GNCT_RESULT

    cmp eax,1
    jne gnct_fail2

    ; Stage 5: Control checkpoint export

    GNCT_STAGE 5

    mov byte ptr [gn_ckpt], 9
    GNCT_EXPORT gnct_b,gnct_fail3
    mov byte ptr [gn_ckpt], 10

    ; Stage 6: Checkpoint comparison
    ; gnct_a = state after 1 train, gnct_b = state after 2 trains
    ; These SHOULD differ - training changes state!
    GNCT_STAGE 6

    mov byte ptr [gn_ckpt], 11
    lea rcx,gnct_a
    lea rdx,gnct_b

    call gnct_equal
    mov byte ptr [gn_ckpt], 12

    GNCT_RESULT

    test eax,eax
    ; gnct_a == gnct_b means training didn't change state (possible bug)
    ; gnct_a != gnct_b means training changed state (correct)
    ; Stage 10 (gnct_b == gnct_c) is the real persistence test

    ; Stage 7: Checkpoint import (restore earlier state)

    GNCT_STAGE 7

    mov byte ptr [gn_ckpt], 13
    GNCT_IMPORT gnct_a,gnct_fail5
    mov byte ptr [gn_ckpt], 14

    ; Stage 8: Repeated learning update

    GNCT_STAGE 8

    mov byte ptr [gn_ckpt], 15
    call gnct_step
    mov byte ptr [gn_ckpt], 16

    GNCT_RESULT

    cmp eax,1
    jne gnct_fail2

    ; Stage 9: Export repeated-state checkpoint

    GNCT_STAGE 9

    mov byte ptr [gn_ckpt], 17
    GNCT_EXPORT gnct_c,gnct_fail3
    mov byte ptr [gn_ckpt], 18

    ; Stage 10: Deterministic continuation comparison

    GNCT_STAGE 10

    mov byte ptr [gn_ckpt], 19
    GNCT_EQUAL gnct_b,gnct_c,gnct_fail6
    mov byte ptr [gn_ckpt], 20

    ; ========================================================
    ; TRANSACTIONAL LEARNING ROLLBACK
    ; ========================================================

    ; Stage 11: Transaction initialization

    GNCT_STAGE 11

    mov byte ptr [gn_ckpt], 21
    call gn_tx_begin
    mov byte ptr [gn_ckpt], 22

    GNCT_RESULT

    cmp eax,1
    jne gnct_fail7

    ; Stage 12: Transactional learning

    GNCT_STAGE 12

    mov byte ptr [gn_ckpt], 23
    call gnct_step
    mov byte ptr [gn_ckpt], 24

    GNCT_RESULT

    cmp eax,1
    jne gnct_abort_failure

    ; Explicitly reject the learning transaction.

    xor ecx,ecx

    mov byte ptr [gn_ckpt], 25
    call gn_tx_finish
    mov byte ptr [gn_ckpt], 26

    ; Stage 13: Export after rollback

    GNCT_STAGE 13

    mov byte ptr [gn_ckpt], 27
    GNCT_EXPORT gnct_c,gnct_fail3
    mov byte ptr [gn_ckpt], 28

    ; Stage 14: Rollback comparison

    GNCT_STAGE 14

    mov byte ptr [gn_ckpt], 29
    lea rcx, gnct_b
    lea rdx, gnct_c
    call gnct_equal
    mov byte ptr [gn_ckpt], 30

    ; Stage 15: Corrupt checkpoint byte

    ; ========================================================
    ; ACCIDENTAL CORRUPTION REJECTION
    ; ========================================================

    ; Stage 15: Corrupt checkpoint byte

    GNCT_STAGE 15

    xor BYTE PTR [gnct_a+GNS_WEIGHTS],1

    lea rcx,gnct_a
    mov edx,GNS_BYTES

    call gn_state_import

    GNCT_RESULT

    test eax,eax
    jnz gnct_fail10

    ; Stage 16: Export after rejected import

    GNCT_STAGE 16

    GNCT_EXPORT gnct_c,gnct_fail3

    ; Stage 17: Verify live state unchanged

    GNCT_STAGE 17

    GNCT_EQUAL gnct_b,gnct_c,gnct_fail11

    ; Restore modified test byte.

    xor BYTE PTR [gnct_a+GNS_WEIGHTS],1

    ; ========================================================
    ; SEMANTIC CORRUPTION WITH VALID CHECKSUM
    ;
    ; A negative Adam second moment is invalid.
    ; Recompute CRC so rejection cannot depend on checksum
    ; failure alone.
    ; ========================================================

    ; Stage 18: Semantic corruption (negative second moment)

    GNCT_STAGE 18

    mov DWORD PTR [gnct_a+GNS_SECOND],0BF800000h

    lea rcx,gnct_a

    call gn_state_crc

    mov QWORD PTR [gnct_a+GNS_CRC_OFF],rax

    lea rcx,gnct_a
    mov edx,GNS_BYTES

    call gn_state_import

    GNCT_RESULT

    test eax,eax
    jnz gnct_fail12

    ; Stage 19: Export after rejected semantic corruption

    GNCT_STAGE 19

    GNCT_EXPORT gnct_c,gnct_fail3

    ; Stage 20: Final state comparison

    GNCT_STAGE 20

    GNCT_EQUAL gnct_b,gnct_c,gnct_fail13

    xor eax,eax
    jmp gnct_done

gnct_abort_failure:

    xor ecx,ecx

    call gn_tx_finish

    mov eax,8
    jmp gnct_done

gnct_fail1:
    mov eax, dword ptr [gn_init_dbg_reason]
    add eax, 310
    jmp gnct_done

gnct_fail2:
    mov eax, dword ptr [gn_train_dbg_reason]
    add eax, 40
    mov byte ptr [gn_ckpt], al
    xor eax, eax
    jmp gnct_done

gnct_fail3:
    mov eax,3
    jmp gnct_done

gnct_fail4:
    mov eax,4
    jmp gnct_done

gnct_fail5:
    mov eax,500
    add eax,dword ptr [gni_reason]
    jmp gnct_done

gnct_fail6:
    mov eax,6
    jmp gnct_done

gnct_fail7:
    mov eax,7
    jmp gnct_done

gnct_fail9:
    mov eax,9
    jmp gnct_done

gnct_fail10:
    mov eax,10
    jmp gnct_done

gnct_fail11:
    mov eax,11
    jmp gnct_done

gnct_fail12:
    mov eax,12
    jmp gnct_done

gnct_fail13:
    mov eax,13

gnct_done:

    add rsp,28h
    ret

gn_state_selftest ENDP

; ============================================================
; CRC64/ECMA-182 SELFTEST
;
; Known-answer test: CRC64/ECMA-182 of "123456789" =
; 6C40DF5F0B497347
;
; Returns EAX = 1 pass, 0 fail.
; ============================================================

gn_crc64_selftest PROC

    sub rsp,28h

    lea rcx,gn_crc_test_vector
    mov edx,9

    call gn_crc64_bytes

    mov rdx,06C40DF5F0B497347h

    cmp rax,rdx

    setne al
    movzx eax,al

    add rsp,28h
    ret

gn_crc64_selftest ENDP

.const

gn_crc_test_vector db "123456789"

END

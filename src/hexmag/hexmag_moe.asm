;==============================================================================
; hexmag_moe.asm — HexMag Native MoE Runtime (V2)
;
; Architecture: Windows x64 MASM, Microsoft x64 calling convention
; Dependencies: Zero CRT, no third-party runtime, no external calls
; Calling convention:
;   RCX = 1st integer/pointer arg, RDX = 2nd, R8 = 3rd, R9 = 4th
;   XMM0-XMM3 = 1st-4th FP args; return in RAX (int) / XMM0 (float)
;   Volatile: RAX, RCX, RDX, R8-R11, XMM0-XMM5
;   Non-volatile: RBX, RBP, RDI, RSI, R12-R15, XMM6-XMM15
;
; This file implements the shared sparse-expert execution fabric for RawrXD.
; All procedures are allocation-free and caller-buffer-owned.
;==============================================================================

.686P
.XMM
.mmx
.model flat, C

option casemap :none
option dotname

include \masm32\include\windows.inc   ; only for type constants if needed; no runtime link

;------------------------------------------------------------------------------
; Data structures (must match hx_expert_abi.h exactly)
;------------------------------------------------------------------------------

HXPick STRUCT 8
    id      DWORD ?       ; expert index selected
    weight  REAL4 ?       ; normalized routing weight
HXPick ENDS

; HXJob layout (64 bytes, static_assert in C)
;   const float* scores;              ; 0
;   const float* const* experts;      ; 8
;   const float* input;               ; 16
;   float* output;                    ; 24
;   float* scratch;                   ; 32
;   HXPick* picks;                    ; 40
;   uint32_t expert_count;            ; 48
;   uint32_t top_k;                   ; 52
;   uint32_t input_dim;               ; 56
;   uint32_t output_dim;              ; 60
;------------------------------------------------------------------------------.CODE

;------------------------------------------------------------------------------
; hx_route
;   int hx_route(const float* scores, uint32_t expert_count, uint32_t top_k, HXPick* picks)
; Deterministic top-K routing:
;   1. copy scores to a stack buffer (expert_count must be <= 256)
;   2. repeat top_k times: find the max remaining score, emit its index,
;      then mask it with -FLT_MAX so it is not re-selected
;   3. softmax-normalize the selected scores into pick->weight
; Returns number of picks written (clamped to expert_count).
;------------------------------------------------------------------------------
hx_route PROC PUBLIC
    ; RCX=scores, RDX=expert_count, R8=top_k, R9=picks
    push    rbp
    mov     rbp, rsp
    push    rbx
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 96                     ; local buffers + temporaries

    mov     r12, rcx                    ; r12 = scores (caller)
    mov     r13, rdx                    ; r13 = expert_count
    mov     r14, r8                     ; r14 = top_k
    mov     r15, r9                     ; r15 = picks (caller)

    ; clamp top_k to expert_count
    mov     eax, r14d
    cmp     eax, r13d
    cmovg   eax, r13d
    mov     r14d, eax                   ; r14 = effective top_k
    mov     [rsp+40], eax               ; return value candidate

    ; edge cases
    test    r13d, r13d
    jz      route_done
    test    r14d, r14d
    jz      route_done

    ; require expert_count <= 256 for stack-local copy
    cmp     r13d, 256
    ja      route_done

    ; local float copy of scores at [rsp+96], 256*4 = 1024 bytes
    lea     rdi, [rsp+96]               ; rdi = local_scores
    mov     rcx, r13                    ; count (dwords)
    mov     rsi, r12                    ; src
    rep     movsd                       ; copy float array

    ; local index buffer int32[256] at [rsp+1120]; used-mask via score masking
    lea     r12, [rsp+96]               ; r12 = working score copy (masked in place)

    ; picks_written counter at [rsp+44]
    mov     dword ptr [rsp+44], 0

route_outer:
    mov     eax, [rsp+44]
    cmp     eax, r14d
    jge     route_softmax               ; all picks selected

    ; find index of max in r12[0..expert_count-1]
    mov     ecx, r13d                   ; expert_count
    xor     ebx, ebx                    ; best_index = 0
    movss   xmm2, [r12]                 ; best_score = local[0]
    xor     r10, r10                    ; i = 0
route_scan:
    inc     r10d
    cmp     r10d, ecx
    jge     route_scan_done
    movss   xmm0, [r12 + r10*4]
    comiss  xmm0, xmm2
    jbe     route_scan_next             ; if cur <= best, skip
    movss   xmm2, xmm0                  ; best_score = cur
    mov     ebx, r10d                   ; best_index = i
route_scan_next:
    jmp     route_scan
route_scan_done:

    ; emit pick: picks[picks_written].id = best_index
    mov     eax, [rsp+44]
    mov     rcx, r15                    ; picks
    mov     [rcx + rax*8].id, ebx

    ; mask this score: local[best_index] = -FLT_MAX
    movss   xmm0, [rel c_negfltmax]
    movss   [r12 + rbx*4], xmm0

    ; store raw selected score for softmax numerator later: keep in a parallel array?
    ; Instead recompute: we overwrote the score. Keep selected scores in [rsp+200] floats.
    mov     eax, [rsp+44]
    movss   xmm0, [rel c_negfltmax]
    ; we lost the original score. Retrieve: we stored best_score in xmm2 before masking.
    ; Re-fetch from xmm2 (still live). Save to selected_scores array.
    lea     rdi, [rsp+200]
    movss   [rdi + rax*4], xmm2

    inc     dword ptr [rsp+44]          ; picks_written++
    jmp     route_outer

route_softmax:
    ; compute softmax over selected_scores[0..num_picks-1] into pick->weight
    mov     eax, [rsp+44]               ; num_picks
    test    eax, eax
    jz      route_done
    mov     ecx, eax
    lea     rdi, [rsp+200]              ; selected_scores
    ; find max for numerical stability
    movss   xmm2, [rdi]
    xor     r10, r10
route_smax_scan:
    inc     r10d
    cmp     r10d, ecx
    jge     route_smax_done
    movss   xmm0, [rdi + r10*4]
    comiss  xmm0, xmm2
    jbe     route_smax_next
    movss   xmm2, xmm0
route_smax_next:
    jmp     route_smax_scan
route_smax_done:
    ; sum of exp(score - max)
    vxorps  xmm1, xmm1, xmm1            ; sum = 0
    xor     r10, r10
route_sloop:
    cmp     r10d, ecx
    jge     route_sdone
    movss   xmm0, [rdi + r10*4]
    subss   xmm0, xmm2                  ; score - max
    call    hx_exp_internal             ; xmm0 = exp(score - max)
    movss   [rdi + r10*4], xmm0         ; store exp back (reuse buffer)
    addss   xmm1, xmm0                  ; sum += exp
    inc     r10d
    jmp     route_sloop
route_sdone:
    ; normalize: pick->weight = exp / sum
    movss   xmm2, xmm1                  ; xmm2 = sum
    xor     r10, r10
route_nloop:
    cmp     r10d, ecx
    jge     route_done
    movss   xmm0, [rdi + r10*4]         ; exp value
    divss   xmm0, xmm2                  ; / sum
    mov     rcx, r15                    ; picks
    movss   [rcx + r10*8 + 4], xmm0     ; pick->weight
    inc     r10d
    jmp     route_nloop

route_done:
    mov     eax, [rsp+40]               ; return effective top_k
    add     rsp, 96
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    pop     rbp
    ret
hx_route ENDP

c_negfltmax REAL4 -3.402823466e+38

;------------------------------------------------------------------------------
; hx_exp
;   float hx_exp(float x)
; Native x87 exponential via FYL2X/F2XM1: exp(x) = 2^(x/log2(e)).
;------------------------------------------------------------------------------
hx_exp PROC PUBLIC
    ; XMM0 = x
    push    rbp
    mov     rbp, rsp
    sub     rsp, 32
    ; log2(e) = 1.4426950408889634
    mov     rax, 0x3FB8AAE6             ; not enough precision; use memory const
    ; Use a tabled constant for accuracy
    movss   xmm1, [rel c_log2e]
    cvtss2sd xmm1, xmm1
    cvtss2sd xmm0, xmm0
    mulsd   xmm0, xmm1                  ; x * log2(e)
    ; 2^(x) via fldl2t / f2xm1
    movsd   [rsp+8], xmm0
    fld1
    fldl2t
    fld     [rsp+8]
    fmul    st(0), st(1)                ; y = x*log2(e)
    f2xm1                               ; 2^y - 1
    fld1
    faddp   st(1), st(0)                ; +1
    fscale                              ; scale by integer part -> 2^y
    fstp    [rsp+16]
    movsd   xmm0, [rsp+16]
    add     rsp, 32
    pop     rbp
    ret
c_log2e REAL4 1.4426950408889634
hx_exp ENDP

;------------------------------------------------------------------------------
; hx_dense
;   void hx_dense(float* output, const float* input, const float* weights,
;                 uint32_t input_dim, uint32_t output_dim)
; FP32 dense matrix-vector: output[o] = sum_i input[i] * weights[o*input_dim + i]
;------------------------------------------------------------------------------
hx_dense PROC PUBLIC
    ; RCX=output, RDX=input, R8=weights, R9=input_dim, [rsp+40]=output_dim (5th arg on stack)
    push    rbp
    mov     rbp, rsp
    push    rbx
    push    rsi
    push    rdi
    sub     rsp, 32

    mov     rdi, rcx                    ; rdi = output
    mov     rsi, rdx                    ; rsi = input
    mov     rdx, r8                     ; rdx = weights
    mov     ecx, r9d                    ; ecx = input_dim
    mov     r8d, [rbp+40]               ; r8d = output_dim (5th home slot)

    test    ecx, ecx
    jz      dense_done
    test    r8d, r8d
    jz      dense_done

    xor     r10, r10                    ; o = 0
dense_outer:
    cmp     r10d, r8d
    jge     dense_done
    vxorps  xmm0, xmm0, xmm0            ; acc = 0
    xor     r11, r11                    ; i = 0
dense_inner:
    cmp     r11d, ecx
    jge     dense_inner_done
    movss   xmm1, [rsi + r11*4]         ; input[i]
    movss   xmm2, [rdx + r10*4*ecx + r11*4]  ; weights[o*input_dim + i]
    mulss   xmm1, xmm2
    addss   xmm0, xmm1
    inc     r11d
    jmp     dense_inner
dense_inner_done:
    movss   [rdi + r10*4], xmm0         ; output[o] = acc
    inc     r10d
    jmp     dense_outer

dense_done:
    add     rsp, 32
    pop     rdi
    pop     rsi
    pop     rbx
    pop     rbp
    ret
hx_dense ENDP

;------------------------------------------------------------------------------
; hx_mix
;   void hx_mix(float* output, const float* expert_output, uint32_t dimension, float weight)
; output[d] += weight * expert_output[d]   (weighted accumulation)
;------------------------------------------------------------------------------
hx_mix PROC PUBLIC
    ; RCX=output, RDX=expert_output, R8=dimension, XMM0=weight (1st FP arg)
    push    rbp
    mov     rbp, rsp
    push    rbx
    push    rsi
    push    rdi
    sub     rsp, 32

    mov     rdi, rcx                    ; output
    mov     rsi, rdx                    ; expert_output
    mov     ecx, r8d                    ; dimension
    movss   [rsp+8], xmm0               ; weight
    movss   xmm1, [rsp+8]               ; xmm1 = weight

    test    ecx, ecx
    jz      mix_done
    xor     r10, r10                    ; d = 0
mix_loop:
    cmp     r10d, ecx
    jge     mix_done
    movss   xmm2, [rsi + r10*4]         ; expert_output[d]
    mulss   xmm2, xmm1                  ; * weight
    addss   xmm2, [rdi + r10*4]         ; + output[d]
    movss   [rdi + r10*4], xmm2         ; output[d] = result
    inc     r10d
    jmp     mix_loop

mix_done:
    add     rsp, 32
    pop     rdi
    pop     rsi
    pop     rbx
    pop     rbp
    ret
hx_mix ENDP

;------------------------------------------------------------------------------
; hx_forward
;   int hx_forward(const HXJob* job)
; Complete sparse dense-expert forward:
;   1. route scores -> picks (top_k)
;   2. for each pick: hx_dense(expert[pid], input) -> expert_out
;   3. hx_mix(output, expert_out, weight) accumulate
; Returns 0 on success, nonzero on invalid input.
;------------------------------------------------------------------------------
hx_forward PROC PUBLIC
    ; RCX = job pointer
    push    rbp
    mov     rbp, rsp
    push    rbx
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 64

    mov     r12, rcx                    ; r12 = job
    test    r12, r12
    jz      fwd_invalid

    ; load job fields
    mov     rax, [r12+0]                ; scores
    mov     rbx, [r12+8]                ; experts
    mov     rsi, [r12+16]               ; input
    mov     rdi, [r12+24]               ; output
    mov     r13, [r12+32]               ; scratch
    mov     r14, [r12+40]               ; picks
    mov     r15d, [r12+48]              ; expert_count
    mov     [rsp+80], r15d
    mov     r15d, [r12+52]              ; top_k
    mov     [rsp+84], r15d
    mov     r15d, [r12+56]              ; input_dim
    mov     [rsp+88], r15d
    mov     r15d, [r12+60]              ; output_dim
    mov     [rsp+92], r15d

    ; validate pointers
    test    rax, rax
    jz      fwd_invalid
    test    rbx, rbx
    jz      fwd_invalid
    test    rsi, rsi
    jz      fwd_invalid
    test    rdi, rdi
    jz      fwd_invalid
    test    r14, r14
    jz      fwd_invalid

    ; call hx_route(scores, expert_count, top_k, picks)
    mov     rcx, rax
    mov     rdx, [rsp+80]
    mov     r8, [rsp+84]
    mov     r9, r14
    call    hx_route
    mov     [rsp+96], eax               ; num_picks

    ; clear output
    mov     eax, [rsp+92]               ; output_dim
    mov     ecx, eax
    mov     rdi, [r12+24]               ; output
    vxorps  xmm0, xmm0, xmm0
fwd_clear:
    test    ecx, ecx
    jz      fwd_clear_done
    movss   [rdi], xmm0
    add     rdi, 4
    dec     ecx
    jmp     fwd_clear
fwd_clear_done:

    ; for each pick: dense + mix
    mov     eax, [rsp+96]               ; num_picks
    mov     [rsp+100], eax              ; picks_done counter
    xor     r10, r10                    ; pick index i
fwd_pick_loop:
    cmp     r10d, eax
    jge     fwd_done

    ; pick = picks[i]
    mov     rcx, r14
    mov     edx, r10d
    mov     eax, [rcx + rdx*8]          ; pick.id
    mov     [rsp+104], eax              ; pid
    movss   xmm0, [rcx + rdx*8 + 4]     ; pick.weight
    movss   [rsp+108], xmm0

    ; expert pointer = experts[pid]  (experts is float* const*)
    mov     rax, [r12+8]                ; experts
    mov     rax, [rax + rax*8]          ; experts[pid]  (array of pointers, 8 bytes each)
    mov     [rsp+112], rax

    ; hx_dense(scratch, input, experts[pid], input_dim, output_dim)
    mov     rcx, r13                    ; output = scratch
    mov     rdx, [r12+16]               ; input
    mov     r8, [rsp+112]               ; weights = expert ptr
    mov     r9d, [rsp+88]               ; input_dim
    mov     [rsp+40], dword ptr [rsp+92] ; output_dim (5th stack arg)
    call    hx_dense

    ; hx_mix(output, scratch, output_dim, pick.weight)
    mov     rcx, [r12+24]               ; output
    mov     rdx, r13                    ; expert_output = scratch
    mov     r8d, [rsp+92]               ; dimension = output_dim
    movss   xmm0, [rsp+108]             ; weight
    call    hx_mix

    inc     r10d
    jmp     fwd_pick_loop

fwd_done:
    xor     eax, eax                    ; success
    jmp     fwd_exit

fwd_invalid:
    mov     eax, 1                      ; invalid input

fwd_exit:
    add     rsp, 64
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    pop     rbp
    ret
hx_forward ENDP

;------------------------------------------------------------------------------
; hx_project
;   void hx_project(float* out_scores, const float* input, const float* router_weights,
;                   uint32_t input_dim, uint32_t expert_count)
; Learned router projection: out_scores[e] = dot(input, router_weights[e*input_dim ..])
;------------------------------------------------------------------------------
hx_project PROC PUBLIC
    ; RCX=out_scores, RDX=input, R8=router_weights, R9=input_dim, stack=expert_count
    push    rbp
    mov     rbp, rsp
    push    rbx
    push    rsi
    push    rdi
    push    r12
    sub     rsp, 32

    mov     rdi, rcx                    ; out_scores
    mov     rsi, rdx                    ; input
    mov     rdx, r8                     ; router_weights
    mov     ecx, r9d                    ; input_dim
    mov     r8d, [rbp+40]               ; expert_count (5th stack)

    test    ecx, ecx
    jz      proj_done
    test    r8d, r8d
    jz      proj_done

    xor     r10, r10                    ; e = 0
proj_outer:
    cmp     r10d, r8d
    jge     proj_done
    vxorps  xmm0, xmm0, xmm0            ; acc = 0
    xor     r11, r11                    ; i = 0
proj_inner:
    cmp     r11d, ecx
    jge     proj_inner_done
    movss   xmm1, [rsi + r11*4]         ; input[i]
    movss   xmm2, [rdx + r10*4*ecx + r11*4]  ; router_weights[e*input_dim + i]
    mulss   xmm1, xmm2
    addss   xmm0, xmm1
    inc     r11d
    jmp     proj_inner
proj_inner_done:
    movss   [rdi + r10*4], xmm0         ; out_scores[e] = acc
    inc     r10d
    jmp     proj_outer

proj_done:
    add     rsp, 32
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    pop     rbp
    ret
hx_project ENDP

;------------------------------------------------------------------------------
; hx_swiglu
;   void hx_swiglu(float* output, const float* x, uint32_t dim)
; SwiGLU: out[i] = x[i] * sigmoid(x[i])  (gated linear unit, x used as gate)
; sigmoid(x) = 1/(1+exp(-x))
;------------------------------------------------------------------------------
hx_swiglu PROC PUBLIC
    ; RCX=output, RDX=x, R8=dim
    push    rbp
    mov     rbp, rsp
    push    rbx
    push    rsi
    push    rdi
    sub     rsp, 32

    mov     rdi, rcx                    ; output
    mov     rsi, rdx                    ; x
    mov     ecx, r8d                    ; dim
    test    ecx, ecx
    jz      swi_done

    xor     r10, r10                    ; i = 0
swi_loop:
    cmp     r10d, ecx
    jge     swi_done
    movss   xmm0, [rsi + r10*4]         ; x[i]
    movss   xmm1, xmm0
    negss   xmm1                        ; -x
    ; exp(-x)
    call    hx_exp_internal             ; xmm0 = exp(-x)  (note: hx_exp returns in xmm0)
    ; sigmoid = 1 / (1 + exp(-x))
    addss   xmm0, [rel c_one]
    ; compute reciprocal via x87 for precision
    movss   [rsp+8], xmm0
    fld     [rsp+8]
    fld1
    fdivrp  st(1), st(0)                ; 1 / (1+e^-x)
    fstp    [rsp+16]
    movss   xmm1, [rsp+16]              ; sigmoid
    movss   xmm0, [rsi + r10*4]         ; x[i] again
    mulss   xmm0, xmm1                  ; x * sigmoid(x)
    movss   [rdi + r10*4], xmm0
    inc     r10d
    jmp     swi_loop

swi_done:
    add     rsp, 32
    pop     rdi
    pop     rsi
    pop     rbx
    pop     rbp
    ret
hx_exp_internal PROC
    ; xmm0 = input; returns exp(input) in xmm0
    push    rbp
    mov     rbp, rsp
    sub     rsp, 16
    movss   [rsp+8], xmm0
    fld     [rsp+8]
    ; exp(x) = 2^(x*log2(e))
    movss   xmm1, [rel c_log2e]
    cvtss2sd xmm1, xmm1
    cvtss2sd xmm0, [rsp+8]
    mulsd   xmm0, xmm1
    movsd   [rsp+8], xmm0
    fld1
    fldl2t
    fld     [rsp+8]
    fmul    st(0), st(1)
    f2xm1
    fld1
    faddp   st(1), st(0)
    fscale
    fstp    [rsp+16]
    movsd   xmm0, [rsp+16]
    add     rsp, 16
    pop     rbp
    ret
c_one REAL4 1.0
hx_exp_internal ENDP
hx_swiglu ENDP

END
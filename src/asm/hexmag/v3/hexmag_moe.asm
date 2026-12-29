; =============================================================================
; HexMag MoE V3 — Nonlinear Sparse Expert Forward (pure x64 MASM, zero CRT)
; =============================================================================
;
; Self-contained V3 implementation. V1/V2 remain frozen and certified.
; Implements the full nonlinear MoE pipeline:
;
;   gate = dense(input, gate_w)          ; [input_dim] x [input_dim x hidden_dim]
;   up   = dense(input, up_w)             ; [input_dim] x [input_dim x hidden_dim]
;   swiglu(gate, up)                      ; in-place on gate
;   down = dense(swiglu_result, down_w)   ; [hidden_dim] x [hidden_dim x output_dim]
;   output += pick_weight * down          ; weighted aggregation
;
; Microsoft x64 ABI (RCX, RDX, R8, R9). Caller owns all memory.
; Zero external imports. Zero CRT.
;
; HXMoEJob layout:
;   scores@0       QWORD  float*  router scores, length n
;   experts@8      QWORD  HXMoEExpert*  array of n experts
;   input@16       QWORD  float*  input vector, length input_dim
;   output@24      QWORD  float*  output vector, length output_dim (zeroed by caller)
;   scratch@32     QWORD  float*  workspace, length 2*hidden_dim + output_dim
;   picks@40       QWORD  HXPick*   top-k picks output, length k
;   n@48           DWORD  uint32  expert count (<= 65536)
;   k@52           DWORD  uint32  top-k (<= n)
;   input_dim@56   DWORD  uint32
;   hidden_dim@60  DWORD  uint32  gate/up output dimension
;   output_dim@64  DWORD  uint32  down output dimension
;
; HXMoEExpert layout (24 bytes per expert):
;   gate_w@0   QWORD  float*  gate weights [input_dim x hidden_dim] row-major
;   up_w@8     QWORD  float*  up weights   [input_dim x hidden_dim] row-major
;   down_w@16  QWORD  float*  down weights [hidden_dim x output_dim] row-major
;
; Scratch layout (floats):
;   [0 .. hidden_dim)                 -> gate result
;   [hidden_dim .. 2*hidden_dim)      -> up result / swiglu reads it
;   [2*hidden_dim .. 2*hidden_dim+output_dim) -> down result (temp before mix)
;
; Returns 1 success, 0 invalid.

.code

PUBLIC hx_moe_forward

; -----------------------------------------------------------------------------
; hx_dense — row-major dense matrix-vector multiply
;   RCX = out [output_dim]
;   RDX = x   [input_dim]
;   R8  = W   [input_dim x output_dim] row-major
;   R9D = input_dim
;   R10 = output_dim
; -----------------------------------------------------------------------------
hx_dense PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 56
    .allocstack 56
    .endprolog

    mov     rbx, rcx                    ; rbx = out
    mov     rsi, rdx                    ; rsi = x
    mov     rdi, r8                     ; rdi = W
    mov     eax, r9d                    ; eax = input_dim (cols)
    mov     DWORD PTR [rsp+40], eax     ; save input_dim
    mov     eax, r10d                   ; eax = output_dim (rows)
    mov     DWORD PTR [rsp+44], eax     ; save output_dim

    xor     r11d, r11d                  ; r11d = row
dense_row:
    cmp     r11d, DWORD PTR [rsp+44]    ; row < output_dim?
    jae     dense_done
    xorps   xmm0, xmm0                  ; acc = 0
    xor     eax, eax                    ; eax = col
dense_col:
    cmp     eax, DWORD PTR [rsp+40]     ; col < input_dim?
    jae     dense_store
    movss   xmm1, DWORD PTR [rsi+rax*4]     ; x[col]
    mulss   xmm1, DWORD PTR [rdi+rax*4]     ; * W[row*input_dim + col]
    addss   xmm0, xmm1
    inc     eax
    jmp     dense_col
dense_store:
    movss   DWORD PTR [rbx+r11*4], xmm0   ; out[row] = acc
    lea     rdi, [rdi + rax*4]            ; advance W to next row (rax = input_dim)
    inc     r11d
    jmp     dense_row
dense_done:
    add     rsp, 56
    pop     rdi
    pop     rsi
    pop     rbx
    ret
hx_dense ENDP

; -----------------------------------------------------------------------------
; hx_exp_internal — float exp(x), for nonpositive finite x >= -80
;   XMM0 = x, returns XMM0 = exp(x)
; -----------------------------------------------------------------------------
hx_exp_internal PROC
    sub     rsp, 16
    movss   DWORD PTR [rsp], xmm0
    fld     DWORD PTR [rsp]
    fldl2e
    fmulp   st(1), st(0)
    fld     st(0)
    frndint
    fxch    st(1)
    fsub    st(0), st(1)
    f2xm1
    fld1
    faddp   st(1), st(0)
    fscale
    fstp    st(1)
    fstp    DWORD PTR [rsp]
    movss   xmm0, DWORD PTR [rsp]
    add     rsp, 16
    ret
hx_exp_internal ENDP

; -----------------------------------------------------------------------------
; hx_swiglu — SwiGLU: gate = gate * sigmoid(gate) * up
;   RCX = gate [count] (in/out)
;   RDX = up   [count]
;   R8D = count
; -----------------------------------------------------------------------------
hx_swiglu PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 48
    .allocstack 48
    .endprolog

    mov     rbx, rcx                    ; rbx = gate (in/out)
    mov     rsi, rdx                    ; rsi = up
    mov     edi, r8d                    ; edi = count
    mov     DWORD PTR [rsp+32], 0       ; index = 0
sw_loop:
    mov     eax, DWORD PTR [rsp+32]
    cmp     eax, edi
    jae     sw_done
    movss   xmm0, DWORD PTR [rbx+rax*4]     ; gate[i]
    movd    edx, xmm0
    and     edx, 7fffffffh                  ; |gate[i]|
    or      edx, 80000000h                  ; -|gate[i]|
    movd    xmm0, edx                       ; xmm0 = -|gate[i]|
    mov     edx, 0c2a00000h                 ; -88.0f
    movd    xmm1, edx
    maxss   xmm0, xmm1                      ; clamp for exp domain
    call    hx_exp_internal                 ; exp(clamped)
    mov     eax, DWORD PTR [rsp+32]
    movss   xmm1, DWORD PTR [rbx+rax*4]     ; gate[i] (original)
    mov     edx, 3f800000h                  ; 1.0f
    movd    xmm2, edx
    addss   xmm2, xmm0                      ; 1 + exp(gate)
    movd    edx, xmm1
    test    edx, edx
    jns     sw_positive
    mulss   xmm1, xmm0                      ; gate * exp(gate)  (negative gate)
sw_positive:
    divss   xmm1, xmm2                      ; gate * sigmoid(gate)
    mulss   xmm1, DWORD PTR [rsi+rax*4]     ; * up[i]
    movss   DWORD PTR [rbx+rax*4], xmm1     ; gate[i] = result
    inc     DWORD PTR [rsp+32]
    jmp     sw_loop
sw_done:
    add     rsp, 48
    pop     rdi
    pop     rsi
    pop     rbx
    ret
hx_swiglu ENDP

; -----------------------------------------------------------------------------
; hx_mix — out += weight * expert
;   RCX = out [dim]
;   RDX = expert [dim]
;   R8D = dim
;   XMM3 = weight
; -----------------------------------------------------------------------------
hx_mix PROC
    xor     eax, eax
mix_loop:
    cmp     eax, r8d
    jae     mix_done
    movss   xmm0, DWORD PTR [rdx+rax*4]
    mulss   xmm0, xmm3
    addss   xmm0, DWORD PTR [rcx+rax*4]
    movss   DWORD PTR [rcx+rax*4], xmm0
    inc     eax
    jmp     mix_loop
mix_done:
    ret
hx_mix ENDP

; -----------------------------------------------------------------------------
; hx_route — deterministic top-K routing with softmax weights
;   RCX = scores [n], RDX = n, R8D = k, R9 = HXPick* out [k]
;   Returns 1 success, 0 invalid.
; -----------------------------------------------------------------------------
hx_route PROC
    test    rcx, rcx
    jz      route_bad
    test    r9, r9
    jz      route_bad
    test    edx, edx
    jz      route_bad
    cmp     edx, 65536
    ja      route_bad
    test    r8d, r8d
    jz      route_bad
    cmp     r8d, edx
    ja      route_bad
    xor     eax, eax
route_validate:
    mov     r10d, DWORD PTR [rcx+rax*4]
    and     r10d, 7f800000h
    cmp     r10d, 7f800000h
    je      route_bad
    inc     eax
    cmp     eax, edx
    jb      route_validate
    push    rbx
    push    rsi
    push    rdi
    push    r12
    push    r13
    sub     rsp, 48
    mov     rbx, rcx
    mov     esi, edx
    mov     edi, r8d
    mov     r12, r9
    xor     r13d, r13d
route_pick:
    xor     ecx, ecx
    mov     r10d, -1
route_scan:
    xor     eax, eax
route_seen:
    cmp     eax, r13d
    jae     route_candidate
    cmp     ecx, DWORD PTR [r12+rax*8]
    je      route_next
    inc     eax
    jmp     route_seen
route_candidate:
    movss   xmm0, DWORD PTR [rbx+rcx*4]
    cmp     r10d, -1
    je      route_take
    ucomiss xmm0, xmm1
    jbe     route_next
route_take:
    mov     r10d, ecx
    movaps  xmm1, xmm0
route_next:
    inc     ecx
    cmp     ecx, esi
    jb      route_scan
    mov     DWORD PTR [r12+r13*8], r10d
    movss   DWORD PTR [r12+r13*8+4], xmm1
    inc     r13d
    cmp     r13d, edi
    jb      route_pick
    movss   xmm0, DWORD PTR [r12+4]
    movss   DWORD PTR [rsp+32], xmm0
    mov     DWORD PTR [rsp+36], 0
    xor     r13d, r13d
route_exp:
    movss   xmm0, DWORD PTR [r12+r13*8+4]
    subss   xmm0, DWORD PTR [rsp+32]
    mov     eax, 0c2a00000h
    movd    xmm1, eax
    ucomiss xmm0, xmm1
    jb      route_zero
    call    hx_exp_internal
    jmp     route_store
route_zero:
    xorps   xmm0, xmm0
route_store:
    movss   DWORD PTR [r12+r13*8+4], xmm0
    addss   xmm0, DWORD PTR [rsp+36]
    movss   DWORD PTR [rsp+36], xmm0
    inc     r13d
    cmp     r13d, edi
    jb      route_exp
    xor     r13d, r13d
    movss   xmm1, DWORD PTR [rsp+36]
route_norm:
    movss   xmm0, DWORD PTR [r12+r13*8+4]
    divss   xmm0, xmm1
    movss   DWORD PTR [r12+r13*8+4], xmm0
    inc     r13d
    cmp     r13d, edi
    jb      route_norm
    add     rsp, 48
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    mov     eax, 1
    ret
route_bad:
    xor     eax, eax
    ret
hx_route ENDP

; -----------------------------------------------------------------------------
; hx_moe_forward — complete nonlinear sparse expert forward
; -----------------------------------------------------------------------------
hx_moe_forward PROC FRAME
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
    sub     rsp, 112
    .allocstack 112
    .endprolog

    ; ---- Validate job pointer ------------------------------------------------
    test    rcx, rcx
    jz      moe_bad

    mov     rbx, rcx                    ; rbx = job pointer

    ; ---- Validate dimension fields ------------------------------------------
    cmp     DWORD PTR [rbx+56], 0       ; input_dim
    je      moe_fail
    cmp     DWORD PTR [rbx+60], 0       ; hidden_dim
    je      moe_fail
    cmp     DWORD PTR [rbx+64], 0       ; output_dim
    je      moe_fail

    ; ---- Validate pointer fields --------------------------------------------
    cmp     QWORD PTR [rbx+0], 0        ; scores
    je      moe_fail
    cmp     QWORD PTR [rbx+8], 0        ; experts
    je      moe_fail
    cmp     QWORD PTR [rbx+16], 0       ; input
    je      moe_fail
    cmp     QWORD PTR [rbx+24], 0       ; output
    je      moe_fail
    cmp     QWORD PTR [rbx+32], 0       ; scratch
    je      moe_fail
    cmp     QWORD PTR [rbx+40], 0       ; picks
    je      moe_fail

    ; ---- Save dimension values to frame ------------------------------------
    mov     eax, DWORD PTR [rbx+56]     ; input_dim
    mov     DWORD PTR [rsp+96], eax
    mov     eax, DWORD PTR [rbx+60]     ; hidden_dim
    mov     DWORD PTR [rsp+100], eax
    mov     eax, DWORD PTR [rbx+64]     ; output_dim
    mov     DWORD PTR [rsp+104], eax

    ; ---- Route: select top-K experts ----------------------------------------
    mov     rcx, QWORD PTR [rbx+0]      ; scores
    mov     edx, DWORD PTR [rbx+48]     ; n
    mov     r8d, DWORD PTR [rbx+52]     ; k
    mov     r9, QWORD PTR [rbx+40]      ; picks
    call    hx_route
    test    eax, eax
    jz      moe_fail                    ; routing failed

    ; ---- Setup loop variables -----------------------------------------------
    mov     rsi, QWORD PTR [rbx+8]      ; rsi = experts array
    mov     rdi, QWORD PTR [rbx+40]     ; rdi = picks array
    mov     r12, QWORD PTR [rbx+16]     ; r12 = input
    mov     r13, QWORD PTR [rbx+24]     ; r13 = output
    mov     r14, QWORD PTR [rbx+32]     ; r14 = scratch base
    mov     r15d, DWORD PTR [rbx+52]    ; r15d = k (loop count)

    xor     ebx, ebx                    ; ebx = pick index j

moe_next_pick:
    cmp     ebx, r15d
    jae     moe_done

    ; ---- Get expert id and weight from picks[j] ----------------------------
    mov     eax, DWORD PTR [rdi+rbx*8]       ; eax = expert id
    mov     DWORD PTR [rsp+108], eax         ; save expert id
    movd    xmm4, DWORD PTR [rdi+rbx*8+4]    ; xmm4 = pick weight (for later)

    ; expert = &experts[expert_id]  (24 bytes each)
    mov     rcx, rax
    imul    rcx, 24                          ; expert offset = id * 24
    add     rcx, rsi                         ; rcx = &experts[expert_id]
    mov     r8, QWORD PTR [rcx+0]            ; r8 = expert->gate_w
    mov     r9, QWORD PTR [rcx+8]            ; r9 = expert->up_w
    mov     QWORD PTR [rsp+112], rcx         ; save expert ptr (for down_w)
    mov     QWORD PTR [rsp+120], r9          ; save up_w too (may be clobbered)

    ; ---- gate = dense(input, gate_w) ---------------------------------------
    ; out = scratch[0 .. hidden_dim)
    lea     rcx, [r14]                       ; out = scratch[0]
    mov     rdx, r12                         ; x = input
    ; r8 = gate_w
    mov     r9d, DWORD PTR [rsp+96]          ; input_dim
    mov     r10d, DWORD PTR [rsp+100]        ; hidden_dim
    call    hx_dense

    ; ---- up = dense(input, up_w) -------------------------------------------
    ; out = scratch[hidden_dim .. 2*hidden_dim)
    mov     eax, DWORD PTR [rsp+100]         ; eax = hidden_dim
    shl     eax, 2                           ; byte offset = hidden_dim * 4
    lea     rcx, [r14 + rax]                 ; out = scratch + hidden_dim floats
    mov     rdx, r12                         ; x = input
    mov     r8, QWORD PTR [rsp+120]          ; r8 = up_w (restored)
    mov     r9d, DWORD PTR [rsp+96]          ; input_dim
    mov     r10d, DWORD PTR [rsp+100]        ; hidden_dim
    call    hx_dense

    ; ---- swiglu(gate, up, hidden_dim) --------------------------------------
    ; gate = scratch[0], up = scratch[hidden_dim]
    mov     rcx, r14                         ; gate = scratch[0]
    mov     eax, DWORD PTR [rsp+100]         ; eax = hidden_dim
    shl     eax, 2                           ; byte offset
    mov     rdx, r14
    add     rdx, rax                         ; up = scratch + hidden_dim floats
    mov     r8d, DWORD PTR [rsp+100]         ; count = hidden_dim
    call    hx_swiglu

    ; ---- down = dense(swiglu_result, down_w) -------------------------------
    ; out = scratch[2*hidden_dim .. 2*hidden_dim + output_dim)
    mov     eax, DWORD PTR [rsp+100]         ; eax = hidden_dim
    shl     eax, 3                           ; byte offset = 2 * hidden_dim * 4
    lea     rcx, [r14 + rax]                 ; out = scratch + 2*hidden_dim floats
    mov     rdx, r14                         ; x = swiglu result (gate)
    mov     rax, QWORD PTR [rsp+112]         ; rax = expert ptr
    mov     r8, QWORD PTR [rax+16]           ; r8 = down_w
    mov     r9d, DWORD PTR [rsp+100]         ; hidden_dim
    mov     r10d, DWORD PTR [rsp+104]        ; output_dim
    call    hx_dense

    ; ---- mix(output, down, output_dim, weight) -----------------------------
    ; out = output, expert = down result, dim = output_dim, weight = picks[j].weight
    mov     rcx, r13                         ; out = output
    mov     eax, DWORD PTR [rsp+100]         ; eax = hidden_dim
    shl     eax, 3                           ; byte offset = 2 * hidden_dim * 4
    mov     rdx, r14
    add     rdx, rax                         ; down = scratch + 2*hidden_dim floats
    mov     r8d, DWORD PTR [rsp+104]         ; output_dim
    movss   xmm3, DWORD PTR [rdi+rbx*8+4]    ; weight = picks[j].weight
    call    hx_mix

    inc     ebx
    jmp     moe_next_pick

moe_done:
    mov     eax, 1
    jmp     moe_exit

moe_fail:
    xor     eax, eax
moe_exit:
    add     rsp, 112
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret

moe_bad:
    xor     eax, eax
    ret

hx_moe_forward ENDP

END

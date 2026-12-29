; Microsoft x64 ABI. No imports. Caller owns all memory.
; int hx_route(float *scores, uint32_t n, uint32_t k, HXPick *out)
; HXPick = {uint32_t id; float weight;}; scores finite, n <= 65536.
; Returns 1 success, 0 invalid. Output must not overlap scores.
.code
PUBLIC hx_route
PUBLIC hx_exp
PUBLIC hx_mix
PUBLIC hx_dense
PUBLIC hx_forward
hx_exp PROC
    ; float exp(x), intended for nonpositive finite x >= -80
    sub rsp, 16
    movss DWORD PTR [rsp], xmm0
    fld DWORD PTR [rsp]
    fldl2e
    fmulp st(1), st(0)
    fld st(0)
    frndint
    fxch st(1)
    fsub st(0), st(1)
    f2xm1
    fld1
    faddp st(1), st(0)
    fscale
    fstp st(1)
    fstp DWORD PTR [rsp]
    movss xmm0, DWORD PTR [rsp]
    add rsp, 16
    ret
hx_exp ENDP
hx_route PROC
    test rcx, rcx
    jz route_bad
    test r9, r9
    jz route_bad
    test edx, edx
    jz route_bad
    cmp edx, 65536
    ja route_bad
    test r8d, r8d
    jz route_bad
    cmp r8d, edx
    ja route_bad
    xor eax, eax
route_validate:
    mov r10d, DWORD PTR [rcx+rax*4]
    and r10d, 7f800000h
    cmp r10d, 7f800000h
    je route_bad
    inc eax
    cmp eax, edx
    jb route_validate
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    sub rsp, 48
    mov rbx, rcx
    mov esi, edx
    mov edi, r8d
    mov r12, r9
    xor r13d, r13d
route_pick:
    xor ecx, ecx
    mov r10d, -1
route_scan:
    xor eax, eax
route_seen:
    cmp eax, r13d
    jae route_candidate
    cmp ecx, DWORD PTR [r12+rax*8]
    je route_next
    inc eax
    jmp route_seen
route_candidate:
    movss xmm0, DWORD PTR [rbx+rcx*4]
    cmp r10d, -1
    je route_take
    ucomiss xmm0, xmm1
    jbe route_next
route_take:
    mov r10d, ecx
    movaps xmm1, xmm0
route_next:
    inc ecx
    cmp ecx, esi
    jb route_scan
    mov DWORD PTR [r12+r13*8], r10d
    movss DWORD PTR [r12+r13*8+4], xmm1
    inc r13d
    cmp r13d, edi
    jb route_pick
    movss xmm0, DWORD PTR [r12+4]
    movss DWORD PTR [rsp+32], xmm0
    mov DWORD PTR [rsp+36], 0
    xor r13d, r13d
route_exp:
    movss xmm0, DWORD PTR [r12+r13*8+4]
    subss xmm0, DWORD PTR [rsp+32]
    mov eax, 0c2a00000h
    movd xmm1, eax
    ucomiss xmm0, xmm1
    jb route_zero
    call hx_exp
    jmp route_store
route_zero:
    xorps xmm0, xmm0
route_store:
    movss DWORD PTR [r12+r13*8+4], xmm0
    addss xmm0, DWORD PTR [rsp+36]
    movss DWORD PTR [rsp+36], xmm0
    inc r13d
    cmp r13d, edi
    jb route_exp
    xor r13d, r13d
    movss xmm1, DWORD PTR [rsp+36]
route_norm:
    movss xmm0, DWORD PTR [r12+r13*8+4]
    divss xmm0, xmm1
    movss DWORD PTR [r12+r13*8+4], xmm0
    inc r13d
    cmp r13d, edi
    jb route_norm
    add rsp, 48
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    mov eax, 1
    ret
route_bad:
    xor eax, eax
    ret
hx_route ENDP
; void hx_mix(float *out, const float *expert, uint32_t dim, float weight)
; out += weight * expert. Nonoverlapping buffers.
hx_mix PROC
    xor eax, eax
mix_loop:
    cmp eax, r8d
    jae mix_done
    movss xmm0, DWORD PTR [rdx+rax*4]
    mulss xmm0, xmm3
    addss xmm0, DWORD PTR [rcx+rax*4]
    movss DWORD PTR [rcx+rax*4], xmm0
    inc eax
    jmp mix_loop
mix_done:
    ret
hx_mix ENDP
; void hx_dense(float *out, const float *x, const float *w,
;               uint32_t input_dim, uint32_t output_dim)
; row-major W, nonoverlapping buffers; dimensions and sizes caller validated.
hx_dense PROC
    mov r10d, DWORD PTR [rsp+40]
    xor r11d, r11d
dense_row:
    cmp r11d, r10d
    jae dense_done
    xorps xmm0, xmm0
    xor eax, eax
dense_col:
    cmp eax, r9d
    jae dense_store
    movss xmm1, DWORD PTR [rdx+rax*4]
    mulss xmm1, DWORD PTR [r8+rax*4]
    addss xmm0, xmm1
    inc eax
    jmp dense_col
dense_store:
    movss DWORD PTR [rcx+r11*4], xmm0
    lea r8, [r8+r9*4]
    inc r11d
    jmp dense_row
dense_done:
    ret
hx_dense ENDP
 ; int hx_forward(const HXJob *job)
; job layout: scores@0, experts@8, input@16, output@24,
; scratch@32, picks@40, n@48, k@52, input_dim@56, output_dim@60.
; experts is array of pointers to row-major dense weights.
; Caller validates capacities and nonaliasing. Only selected experts execute.
hx_forward PROC
    test rcx, rcx
    jz forward_bad
    push rbx
    push rsi
    push rdi
    sub rsp, 48
    mov rbx, rcx
    cmp DWORD PTR [rbx+56], 0
    je forward_fail
    cmp DWORD PTR [rbx+60], 0
    je forward_fail
    xor eax, eax
forward_ptr:
    cmp QWORD PTR [rbx+rax*8], 0
    je forward_fail
    inc eax
    cmp eax, 6
    jb forward_ptr
    mov rcx, QWORD PTR [rbx]
    mov edx, DWORD PTR [rbx+48]
    mov r8d, DWORD PTR [rbx+52]
    mov r9, QWORD PTR [rbx+40]
    call hx_route
    test eax, eax
    jz forward_fail
    mov rsi, QWORD PTR [rbx+40]
    xor edi, edi
forward_validate:
    mov eax, DWORD PTR [rsi+rdi*8]
    mov rdx, QWORD PTR [rbx+8]
    cmp QWORD PTR [rdx+rax*8], 0
    je forward_fail
    inc edi
    cmp edi, DWORD PTR [rbx+52]
    jb forward_validate
    mov rcx, QWORD PTR [rbx+24]
    xor eax, eax
forward_clear:
    mov DWORD PTR [rcx+rax*4], 0
    inc eax
    cmp eax, DWORD PTR [rbx+60]
    jb forward_clear
    xor edi, edi
forward_expert:
    mov eax, DWORD PTR [rsi+rdi*8]
    mov rdx, QWORD PTR [rbx+8]
    mov r8, QWORD PTR [rdx+rax*8]
    mov rcx, QWORD PTR [rbx+32]
    mov rdx, QWORD PTR [rbx+16]
    mov r9d, DWORD PTR [rbx+56]
    mov eax, DWORD PTR [rbx+60]
    mov DWORD PTR [rsp+32], eax
    call hx_dense
    mov rcx, QWORD PTR [rbx+24]
    mov rdx, QWORD PTR [rbx+32]
    mov r8d, DWORD PTR [rbx+60]
    movss xmm3, DWORD PTR [rsi+rdi*8+4]
    call hx_mix
    inc edi
    cmp edi, DWORD PTR [rbx+52]
    jb forward_expert
    mov eax, 1
    jmp forward_exit
forward_fail:
    xor eax, eax
forward_exit:
    add rsp, 48
    pop rdi
    pop rsi
    pop rbx
    ret
forward_bad:
    xor eax, eax
    ret
hx_forward ENDP
PUBLIC hx_swiglu
PUBLIC hx_project
; hx_project(out, input, router_weights, input_dim, expert_count)
hx_project PROC
    jmp hx_dense
hx_project ENDP
; hx_swiglu(gate, up, count): gate = gate * sigmoid(gate) * up
hx_swiglu PROC
    push rbx
    push rsi
    push rdi
    sub rsp, 48
    mov rbx, rcx
    mov rsi, rdx
    mov edi, r8d
    mov DWORD PTR [rsp+32], 0
sw_loop:
    mov eax, DWORD PTR [rsp+32]
    cmp eax, edi
    jae sw_done
    movss xmm0, DWORD PTR [rbx+rax*4]
    movd edx, xmm0
    and edx, 7fffffffh
    or edx, 80000000h
    movd xmm0, edx
    mov edx, 0c2a00000h
    movd xmm1, edx
    maxss xmm0, xmm1
    call hx_exp
    mov eax, DWORD PTR [rsp+32]
    movss xmm1, DWORD PTR [rbx+rax*4]
    mov edx, 3f800000h
    movd xmm2, edx
    addss xmm2, xmm0
    movd edx, xmm1
    test edx, edx
    jns sw_positive
    mulss xmm1, xmm0
sw_positive:
    divss xmm1, xmm2
    mulss xmm1, DWORD PTR [rsi+rax*4]
    movss DWORD PTR [rbx+rax*4], xmm1
    inc DWORD PTR [rsp+32]
    jmp sw_loop
sw_done:
    add rsp, 48
    pop rdi
    pop rsi
    pop rbx
    ret
hx_swiglu ENDP
END

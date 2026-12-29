; ============================================================================
; gd_sha256.asm — Streaming SHA-256 implementation for model fingerprinting
; Windows x64 MASM, zero CRT, bounded memory
;
; Implements FIPS 180-4 SHA-256 with streaming update API.
; All arithmetic is 32-bit. No heap allocation.
; ============================================================================
OPTION CASEMAP:NONE

INCLUDE gd_inventory.inc

.code

; ---------------------------------------------------------------------------
; ROTR32 — right rotate 32-bit value
; RCX = value, RDX = rotation amount
; RAX = result
; ---------------------------------------------------------------------------
rotr32 PROC
    mov     eax, ecx
    mov     cl, dl
    ror     eax, cl
    ret
rotr32 ENDP

; ---------------------------------------------------------------------------
; CH — choice function: (e & f) ^ (~e & g)
; RCX=e, RDX=f, R8=g
; RAX = result
; ---------------------------------------------------------------------------
ch_func PROC
    mov     eax, ecx
    and     eax, edx
    mov     ecx, ecx
    not     ecx
    and     ecx, r8d
    xor     eax, ecx
    ret
ch_func ENDP

; ---------------------------------------------------------------------------
; MAJ — majority function: (a & b) ^ (a & c) ^ (b & c)
; RCX=a, RDX=b, R8=c
; RAX = result
; ---------------------------------------------------------------------------
maj_func PROC
    mov     eax, ecx
    and     eax, edx
    mov     ecx, edx
    and     ecx, r8d
    xor     eax, ecx
    mov     ecx, ecx
    and     ecx, r8d
    xor     eax, ecx
    ret
maj_func ENDP

; ---------------------------------------------------------------------------
; SIG0 — sigma0: rotr(x,2) ^ rotr(x,13) ^ rotr(x,22)
; RCX = x
; RAX = result
; ---------------------------------------------------------------------------
sig0 PROC
    mov     eax, ecx
    mov     ecx, 2
    ror     eax, cl
    mov     edx, ecx
    mov     ecx, ecx
    mov     ecx, 13
    ror     ecx, cl
    xor     eax, ecx
    mov     ecx, edx
    mov     ecx, 22
    ror     ecx, cl
    xor     eax, ecx
    ret
sig0 ENDP

; ---------------------------------------------------------------------------
; SIG1 — sigma1: rotr(x,6) ^ rotr(x,11) ^ rotr(x,25)
; RCX = x
; RAX = result
; ---------------------------------------------------------------------------
sig1 PROC
    mov     eax, ecx
    mov     ecx, 6
    ror     eax, cl
    mov     edx, ecx
    mov     ecx, 11
    ror     ecx, cl
    xor     eax, ecx
    mov     ecx, edx
    mov     ecx, 25
    ror     ecx, cl
    xor     eax, ecx
    ret
sig1 ENDP

; ---------------------------------------------------------------------------
; SIG2 — sigma2: rotr(x,7) ^ rotr(x,18) ^ shr(x,3)
; RCX = x
; RAX = result
; ---------------------------------------------------------------------------
sig2 PROC
    mov     eax, ecx
    mov     ecx, 7
    ror     eax, cl
    mov     edx, ecx
    mov     ecx, 18
    ror     ecx, cl
    xor     eax, ecx
    mov     ecx, edx
    shr     ecx, 3
    xor     eax, ecx
    ret
sig2 ENDP

; ---------------------------------------------------------------------------
; SIG3 — sigma3: rotr(x,17) ^ rotr(x,19) ^ shr(x,10)
; RCX = x
; RAX = result
; ---------------------------------------------------------------------------
sig3 PROC
    mov     eax, ecx
    mov     ecx, 17
    ror     eax, cl
    mov     edx, ecx
    mov     ecx, 19
    ror     ecx, cl
    xor     eax, ecx
    mov     ecx, edx
    shr     ecx, 10
    xor     eax, ecx
    ret
sig3 ENDP

; ---------------------------------------------------------------------------
; gd_sha256_init — initialize SHA-256 context
; RCX = GD_SHA256_CTX*
; RAX = GD_OK
; ---------------------------------------------------------------------------
gd_sha256_init PROC

    test    rcx, rcx
    jz      sha_init_fail

    mov     [rcx].GD_SHA256_CTX.h0, 0x6a09e667
    mov     [rcx].GD_SHA256_CTX.h1, 0xbb67ae85
    mov     [rcx].GD_SHA256_CTX.h2, 0x3c6ef372
    mov     [rcx].GD_SHA256_CTX.h3, 0xa54ff53a
    mov     [rcx].GD_SHA256_CTX.h4, 0x510e527f
    mov     [rcx].GD_SHA256_CTX.h5, 0x9b05688c
    mov     [rcx].GD_SHA256_CTX.h6, 0x1f83d9ab
    mov     [rcx].GD_SHA256_CTX.h7, 0x5be0cd19

    mov     QWORD PTR [rcx].GD_SHA256_CTX.data_len, 0
    mov     [rcx].GD_SHA256_CTX.buffer_len, 0

    mov     eax, 1
    ret

sha_init_fail:

    xor     eax, eax
    ret

gd_sha256_init ENDP

; ---------------------------------------------------------------------------
; gd_sha256_transform — process one 64-byte block
; RCX = GD_SHA256_CTX*, RDX = pointer to 64-byte block
; ---------------------------------------------------------------------------
gd_sha256_transform PROC FRAME

    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    sub     rsp, 256
    .allocstack 256
    .endprolog

    mov     rbx, rcx                    ; rbx = context
    mov     rsi, rdx                    ; rsi = block data

    ; Load working variables from context
    mov     eax, [rbx].GD_SHA256_CTX.h0
    mov     [rsp+0], eax                ; a
    mov     eax, [rbx].GD_SHA256_CTX.h1
    mov     [rsp+4], eax                ; b
    mov     eax, [rbx].GD_SHA256_CTX.h2
    mov     [rsp+8], eax                ; c
    mov     eax, [rbx].GD_SHA256_CTX.h3
    mov     [rsp+12], eax               ; d
    mov     eax, [rbx].GD_SHA256_CTX.h4
    mov     [rsp+16], eax               ; e
    mov     eax, [rbx].GD_SHA256_CTX.h5
    mov     [rsp+20], eax               ; f
    mov     eax, [rbx].GD_SHA256_CTX.h6
    mov     [rsp+24], eax               ; g
    mov     eax, [rbx].GD_SHA256_CTX.h7
    mov     [rsp+28], eax               ; h

    ; Load message schedule W[0..15] from block (big-endian -> little-endian via bswap)
    xor     rcx, rcx
load_w:

    cmp     rcx, 16
    jae     w_done

    mov     eax, [rsi+rcx*4]
    bswap   eax
    mov     [rsp+32+rcx*4], eax

    inc     rcx
    jmp     load_w

w_done:

    ; Extend W[16..63]
    xor     rcx, rcx
extend_w:

    cmp     rcx, 48
    jae     extend_done

    ; W[i+16] = sig1(W[i+14]) + W[i+9] + sig0(W[i+1]) + W[i]
    mov     edx, rcx
    add     edx, 14
    mov     eax, [rsp+32+edx*4]
    call    sig1
    mov     r8d, eax

    mov     edx, rcx
    add     edx, 9
    mov     eax, [rsp+32+edx*4]
    add     r8d, eax

    mov     edx, rcx
    add     edx, 1
    mov     eax, [rsp+32+edx*4]
    call    sig0
    add     r8d, eax

    mov     edx, rcx
    mov     eax, [rsp+32+edx*4]
    add     r8d, eax

    mov     edx, rcx
    add     edx, 16
    mov     [rsp+32+edx*4], r8d

    inc     rcx
    jmp     extend_w

extend_done:

    ; 64 rounds
    xor     rcx, rcx                    ; round = 0

round_loop:

    cmp     rcx, 64
    jae     rounds_done

    ; T1 = h + SIG1(e) + CH(e,f,g) + K[rcx] + W[rcx]
    mov     eax, [rsp+28]               ; h
    mov     ecx, [rsp+16]               ; e
    call    sig1
    mov     r12d, eax                   ; T1 = SIG1(e)
    add     r12d, [rsp+28]              ; T1 += h

    mov     ecx, [rsp+16]               ; e
    mov     edx, [rsp+20]               ; f
    mov     r8d, [rsp+24]               ; g
    call    ch_func
    add     r12d, eax                   ; T1 += CH(e,f,g)

    ; Add K[rcx]
    mov     eax, rcx
    cmp     eax, 0
    je      k0_val
    cmp     eax, 1
    je      k1_val
    cmp     eax, 2
    je      k2_val
    cmp     eax, 3
    je      k3_val
    cmp     eax, 4
    je      k4_val
    cmp     eax, 5
    je      k5_val
    cmp     eax, 6
    je      k6_val
    cmp     eax, 7
    je      k7_val
    cmp     eax, 8
    je      k8_val
    cmp     eax, 9
    je      k9_val
    cmp     eax, 10
    je      k10_val
    cmp     eax, 11
    je      k11_val
    cmp     eax, 12
    je      k12_val
    cmp     eax, 13
    je      k13_val
    cmp     eax, 14
    je      k14_val
    cmp     eax, 15
    je      k15_val
    cmp     eax, 16
    je      k16_val
    cmp     eax, 17
    je      k17_val
    cmp     eax, 18
    je      k18_val
    cmp     eax, 19
    je      k19_val
    cmp     eax, 20
    je      k20_val
    cmp     eax, 21
    je      k21_val
    cmp     eax, 22
    je      k22_val
    cmp     eax, 23
    je      k23_val
    cmp     eax, 24
    je      k24_val
    cmp     eax, 25
    je      k25_val
    cmp     eax, 26
    je      k26_val
    cmp     eax, 27
    je      k27_val
    cmp     eax, 28
    je      k28_val
    cmp     eax, 29
    je      k29_val
    cmp     eax, 30
    je      k30_val
    cmp     eax, 31
    je      k31_val
    cmp     eax, 32
    je      k32_val
    cmp     eax, 33
    je      k33_val
    cmp     eax, 34
    je      k34_val
    cmp     eax, 35
    je      k35_val
    cmp     eax, 36
    je      k36_val
    cmp     eax, 37
    je      k37_val
    cmp     eax, 38
    je      k38_val
    cmp     eax, 39
    je      k39_val
    cmp     eax, 40
    je      k40_val
    cmp     eax, 41
    je      k41_val
    cmp     eax, 42
    je      k42_val
    cmp     eax, 43
    je      k43_val
    cmp     eax, 44
    je      k44_val
    cmp     eax, 45
    je      k45_val
    cmp     eax, 46
    je      k46_val
    cmp     eax, 47
    je      k47_val
    cmp     eax, 48
    je      k48_val
    cmp     eax, 49
    je      k49_val
    cmp     eax, 50
    je      k50_val
    cmp     eax, 51
    je      k51_val
    cmp     eax, 52
    je      k52_val
    cmp     eax, 53
    je      k53_val
    cmp     eax, 54
    je      k54_val
    cmp     eax, 55
    je      k55_val
    cmp     eax, 56
    je      k56_val
    cmp     eax, 57
    je      k57_val
    cmp     eax, 58
    je      k58_val
    cmp     eax, 59
    je      k59_val
    cmp     eax, 60
    je      k60_val
    cmp     eax, 61
    je      k61_val
    cmp     eax, 62
    je      k62_val
    je      k63_val

k0_val:  mov     eax, 0x428a2f98; jmp k_done
k1_val:  mov     eax, 0x71374491; jmp k_done
k2_val:  mov     eax, 0xb5c0fbcf; jmp k_done
k3_val:  mov     eax, 0xe9b5dba5; jmp k_done
k4_val:  mov     eax, 0x3956c25b; jmp k_done
k5_val:  mov     eax, 0x59f111f1; jmp k_done
k6_val:  mov     eax, 0x923f82a4; jmp k_done
k7_val:  mov     eax, 0xab1c5ed5; jmp k_done
k8_val:  mov     eax, 0xd807aa98; jmp k_done
k9_val:  mov     eax, 0x12835b01; jmp k_done
k10_val: mov     eax, 0x243185be; jmp k_done
k11_val: mov     eax, 0x550c7dc3; jmp k_done
k12_val: mov     eax, 0x72be5d74; jmp k_done
k13_val: mov     eax, 0x80deb1fe; jmp k_done
k14_val: mov     eax, 0x9bdc06a7; jmp k_done
k15_val: mov     eax, 0xc19bf174; jmp k_done
k16_val: mov     eax, 0xe49b69c1; jmp k_done
k17_val: mov     eax, 0xefbe4786; jmp k_done
k18_val: mov     eax, 0x0fc19dc6; jmp k_done
k19_val: mov     eax, 0x240ca1cc; jmp k_done
k20_val: mov     eax, 0x2de92c6f; jmp k_done
k21_val: mov     eax, 0x4a7484aa; jmp k_done
k22_val: mov     eax, 0x5cb0a9dc; jmp k_done
k23_val: mov     eax, 0x76f988da; jmp k_done
k24_val: mov     eax, 0x983e5152; jmp k_done
k25_val: mov     eax, 0xa831c66d; jmp k_done
k26_val: mov     eax, 0xb00327c8; jmp k_done
k27_val: mov     eax, 0xbf597fc7; jmp k_done
k28_val: mov     eax, 0xc6e00bf3; jmp k_done
k29_val: mov     eax, 0xd5a79147; jmp k_done
k30_val: mov     eax, 0x06ca6351; jmp k_done
k31_val: mov     eax, 0x14292967; jmp k_done
k32_val: mov     eax, 0x27b70a85; jmp k_done
k33_val: mov     eax, 0x2e1b2138; jmp k_done
k34_val: mov     eax, 0x4d2c6dfc; jmp k_done
k35_val: mov     eax, 0x53380d13; jmp k_done
k36_val: mov     eax, 0x650a7354; jmp k_done
k37_val: mov     eax, 0x766a0abb; jmp k_done
k38_val: mov     eax, 0x81c2c92e; jmp k_done
k39_val: mov     eax, 0x92722c85; jmp k_done
k40_val: mov     eax, 0xa2bfe8a1; jmp k_done
k41_val: mov     eax, 0xa81a664b; jmp k_done
k42_val: mov     eax, 0xc24b8b70; jmp k_done
k43_val: mov     eax, 0xc76c51a3; jmp k_done
k44_val: mov     eax, 0xd192e819; jmp k_done
k45_val: mov     eax, 0xd6990624; jmp k_done
k46_val: mov     eax, 0xf40e3585; jmp k_done
k47_val: mov     eax, 0x106aa070; jmp k_done
k48_val: mov     eax, 0x19a4c116; jmp k_done
k49_val: mov     eax, 0x1e376c08; jmp k_done
k50_val: mov     eax, 0x2748774c; jmp k_done
k51_val: mov     eax, 0x34b0bcb5; jmp k_done
k52_val: mov     eax, 0x391c0cb3; jmp k_done
k53_val: mov     eax, 0x4ed8aa4a; jmp k_done
k54_val: mov     eax, 0x5b9cca4f; jmp k_done
k55_val: mov     eax, 0x682e6ff3; jmp k_done
k56_val: mov     eax, 0x748f82ee; jmp k_done
k57_val: mov     eax, 0x78a5636f; jmp k_done
k58_val: mov     eax, 0x84c87814; jmp k_done
k59_val: mov     eax, 0x8cc70208; jmp k_done
k60_val: mov     eax, 0x90befffa; jmp k_done
k61_val: mov     eax, 0xa4506ceb; jmp k_done
k62_val: mov     eax, 0xbef9a3f7; jmp k_done
k63_val: mov     eax, 0xc67178f2
k_done:

    add     r12d, eax                   ; T1 += K[rcx]
    mov     edx, rcx
    mov     eax, [rsp+32+edx*4]         ; W[rcx]
    add     r12d, eax                   ; T1 += W[rcx]

    ; T2 = SIG0(a) + MAJ(a,b,c)
    mov     ecx, [rsp+0]                ; a
    call    sig0
    mov     r13d, eax                   ; T2 = SIG0(a)

    mov     ecx, [rsp+0]                ; a
    mov     edx, [rsp+4]                ; b
    mov     r8d, [rsp+8]                ; c
    call    maj_func
    add     r13d, eax                   ; T2 += MAJ(a,b,c)

    ; State update:
    ; h = g; g = f; f = e; e = d + T1; d = c; c = b; b = a; a = T1 + T2
    mov     eax, [rsp+24]               ; g
    mov     [rsp+28], eax               ; h = g
    mov     eax, [rsp+20]               ; f
    mov     [rsp+24], eax               ; g = f
    mov     eax, [rsp+16]               ; e
    mov     [rsp+20], eax               ; f = e
    mov     eax, [rsp+12]               ; d
    add     eax, r12d                   ; e = d + T1
    mov     [rsp+16], eax
    mov     eax, [rsp+8]                ; c
    mov     [rsp+12], eax               ; d = c
    mov     eax, [rsp+4]                ; b
    mov     [rsp+8], eax                ; c = b
    mov     eax, [rsp+0]                ; a
    mov     [rsp+4], eax                ; b = a
    add     eax, r13d                   ; a = T1 + T2
    mov     [rsp+0], eax

    inc     rcx
    jmp round_loop

rounds_done:

    ; Add working vars back to context
    mov     eax, [rsp+0]
    add     [rbx].GD_SHA256_CTX.h0, eax
    mov     eax, [rsp+4]
    add     [rbx].GD_SHA256_CTX.h1, eax
    mov     eax, [rsp+8]
    add     [rbx].GD_SHA256_CTX.h2, eax
    mov     eax, [rsp+12]
    add     [rbx].GD_SHA256_CTX.h3, eax
    mov     eax, [rsp+16]
    add     [rbx].GD_SHA256_CTX.h4, eax
    mov     eax, [rsp+20]
    add     [rbx].GD_SHA256_CTX.h5, eax
    mov     eax, [rsp+24]
    add     [rbx].GD_SHA256_CTX.h6, eax
    mov     eax, [rsp+28]
    add     [rbx].GD_SHA256_CTX.h7, eax

    add     rsp, 256
    pop     rsi
    pop     rbx

    ret

gd_sha256_transform ENDP

; ---------------------------------------------------------------------------
; gd_sha256_update — feed data into hash (bounded, processes full blocks)
; RCX = GD_SHA256_CTX*, RDX = data pointer, R8 = byte count
; RAX = GD_OK (1) or GD_INVALID (0)
; ---------------------------------------------------------------------------
gd_sha256_update PROC

    test    rcx, rcx
    jz      sha_upd_fail
    test    rdx, rdx
    jz      sha_upd_fail

    mov     rax, [rcx].GD_SHA256_CTX.data_len
    add     rax, r8
    mov     [rcx].GD_SHA256_CTX.data_len, rax

    ; Copy data into buffer, process full 64-byte blocks
    mov     rax, r8                     ; bytes to process
    mov     r9, rcx                     ; save ctx
    mov     rcx, [r9].GD_SHA256_CTX.buffer_len
    mov     r10, rdx                    ; data pointer

sha_upd_loop:

    ; If buffer is full, transform and reset
    cmp     rcx, 64
    je      sha_upd_flush

    ; Copy min(remaining_space, remaining_data) bytes
    mov     r11, 64
    sub     r11, rcx                    ; space in buffer
    cmp     rax, r11
    cmova   r11, rax                    ; r11 = bytes to copy this iteration

    ; Copy r11 bytes from r10 to buffer
    xor     r12, r12
sha_upd_copy:

    cmp     r12, r11
    jae     sha_upd_copy_done

    mov     r13b, [r10+r12]
    mov     [r9+GD_SHA256_CTX.buffer+rcx+r12], r13b
    inc     r12
    jmp     sha_upd_copy

sha_upd_copy_done:

    add     rcx, r11                    ; buffer_len += copied
    add     r10, r11                    ; advance data pointer
    sub     rax, r11                    ; remaining bytes
    mov     [r9].GD_SHA256_CTX.buffer_len, rcx

    test    rax, rax
    jz      sha_upd_done                ; no more data

    jmp     sha_upd_loop

sha_upd_flush:

    ; Transform the full block
    lea     rcx, [r9+GD_SHA256_CTX.buffer]
    mov     rdx, rcx
    mov     rcx, r9
    call    gd_sha256_transform

    mov     [r9].GD_SHA256_CTX.buffer_len, 0
    mov     rcx, 0
    jmp     sha_upd_loop

sha_upd_done:

    mov     [r9].GD_SHA256_CTX.buffer_len, rcx

    mov     eax, 1
    ret

sha_upd_fail:

    xor     eax, eax
    ret

gd_sha256_update ENDP

; ---------------------------------------------------------------------------
; gd_sha256_final — finalize hash and output digest (big-endian)
; RCX = GD_SHA256_CTX*, RDX = 32-byte output buffer
; RAX = GD_OK (1) or GD_INVALID (0)
; ---------------------------------------------------------------------------
gd_sha256_final PROC FRAME

    push    rbx
    .pushreg rbx
    sub     rsp, 32
    .allocstack 32
    .endprolog

    test    rcx, rcx
    jz      sha_final_fail
    test    rdx, rdx
    jz      sha_final_fail

    mov     rbx, rcx                    ; rbx = context

    ; Append 0x80 byte to buffer
    mov     ecx, [rbx].GD_SHA256_CTX.buffer_len
    mov     BYTE PTR [rbx+GD_SHA256_CTX.buffer+rcx], 0x80
    inc     ecx

    ; If not enough room for 8-byte length (need 64 total), pad and transform
    cmp     ecx, 56
    ja      sha_final_pad_transform

    ; Pad with zeros up to 56
    xor     edx, edx
sha_final_pad_loop:

    cmp     edx, 56
    jae     sha_final_pad_done

    cmp     ecx, edx
    jae     sha_final_pad_skip

    mov     BYTE PTR [rbx+GD_SHA256_CTX.buffer+edx], 0

sha_final_pad_skip:

    inc     edx
    jmp     sha_final_pad_loop

sha_final_pad_done:

    mov     ecx, 56

sha_final_pad_transform:

    ; Pad rest with zeros up to 64
    xor     edx, edx
sha_final_pad2_loop:

    cmp     edx, 64
    jae     sha_final_pad2_done

    cmp     ecx, edx
    jae     sha_final_pad2_skip

    mov     BYTE PTR [rbx+GD_SHA256_CTX.buffer+edx], 0

sha_final_pad2_skip:

    inc     edx
    jmp     sha_final_pad2_loop

sha_final_pad2_done:

    ; Transform the padded block
    lea     rdx, [rbx+GD_SHA256_CTX.buffer]
    mov     rcx, rbx
    call    gd_sha256_transform

    ; Output digest (big-endian)
    mov     eax, [rbx].GD_SHA256_CTX.h0
    bswap   eax
    mov     [rdx], eax

    mov     eax, [rbx].GD_SHA256_CTX.h1
    bswap   eax
    mov     [rdx+4], eax

    mov     eax, [rbx].GD_SHA256_CTX.h2
    bswap   eax
    mov     [rdx+8], eax

    mov     eax, [rbx].GD_SHA256_CTX.h3
    bswap   eax
    mov     [rdx+12], eax

    mov     eax, [rbx].GD_SHA256_CTX.h4
    bswap   eax
    mov     [rdx+16], eax

    mov     eax, [rbx].GD_SHA256_CTX.h5
    bswap   eax
    mov     [rdx+20], eax

    mov     eax, [rbx].GD_SHA256_CTX.h6
    bswap   eax
    mov     [rdx+24], eax

    mov     eax, [rbx].GD_SHA256_CTX.h7
    bswap   eax
    mov     [rdx+28], eax

    mov     eax, 1
    jmp     sha_final_done

sha_final_fail:

    xor     eax, eax

sha_final_done:

    add     rsp, 32
    pop     rbx

    ret

gd_sha256_final ENDP

END

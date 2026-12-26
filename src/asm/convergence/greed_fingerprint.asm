; ============================================================================
; greed_fingerprint.asm — Streaming SHA-256 model fingerprinting
; GD02: Compute SHA-256 of model files without loading entire file into memory
; Windows x64 MASM, zero CRT, Kernel32-only
; ============================================================================
OPTION CASEMAP:NONE

INCLUDE greed_inventory.inc

EXTERN CreateFileW:PROC
EXTERN ReadFile:PROC
EXTERN CloseHandle:PROC
EXTERN SetFilePointerEx:PROC
EXTERN GetFileSizeEx:PROC

PUBLIC gi_sha256_init
PUBLIC gi_sha256_update
PUBLIC gi_sha256_final
PUBLIC gi_fingerprint_file

.code

; ============================================================================
; SHA-256 round constants K[0..63] (MASM hex: 0FFFFFFFFh format)
; ============================================================================

K_VALUES:
    dd 0428a2f98h, 071374491h, 0b5c0fbcfh, 0e9b5dba5h
    dd 03956c25bh, 059f111f1h, 0923f82a4h, 0ab1c5ed5h
    dd 0d807aa98h, 012835b01h, 0243185beh, 0550c7dc3h
    dd 072be5d74h, 080deb1feh, 09bdc06a7h, 0c19bf174h
    dd 0e49b69c1h, 0efbe4786h, 00fc19dc6h, 0240ca1cch
    dd 02de92c6fh, 04a7484aah, 05cb0a9dch, 076f988dah
    dd 0983e5152h, 0a831c66dh, 0b00327c8h, 0bf597fc7h
    dd 0c6e00bf3h, 0d5a79147h, 006ca6351h, 014292967h
    dd 027b70a85h, 02e1b2138h, 04d2c6dfch, 053380d13h
    dd 0650a7354h, 0766a0abbh, 081c2c92eh, 092722c85h
    dd 0a2bfe8a1h, 0a81a664bh, 0c24b8b70h, 0c76c51a3h
    dd 0d192e819h, 0d6990624h, 0f40e3585h, 0106aa070h
    dd 019a4c116h, 01e376c08h, 02748774ch, 034b0bcb5h
    dd 0391c0cb3h, 04ed8aa4ah, 05b9cca4fh, 0682e6ff3h
    dd 0748f82eeh, 078a5636fh, 084c87814h, 08cc70208h
    dd 090befffaH, 0a4506cebh, 0bef9a3f7h, 0c67178f2h

; ============================================================================
; ROTR32 — right rotate 32-bit value
; RCX = value, RDX = rotation amount
; RAX = result
; ============================================================================

rotr32 PROC
    mov     eax, ecx
    mov     cl, dl
    ror     eax, cl
    ret
rotr32 ENDP

; ============================================================================
; CH — choice function: (e & f) ^ (~e & g)
; RCX=e, RDX=f, R8=g
; RAX = result
; ============================================================================

ch_func PROC
    mov     eax, ecx
    and     eax, edx
    mov     ecx, ecx
    not     ecx
    and     ecx, r8d
    xor     eax, ecx
    ret
ch_func ENDP

; ============================================================================
; MAJ — majority function
; RCX=a, RDX=b, R8=c
; RAX = result
; ============================================================================

maj_func PROC
    ; Repaired in place (2026-12-26): third term is (a & c); was ((b & c) & c).
    mov     eax, ecx
    and     eax, edx                    ; a & b
    mov     r9d, edx
    and     r9d, r8d                    ; b & c
    xor     eax, r9d
    mov     r9d, ecx
    and     r9d, r8d                    ; a & c
    xor     eax, r9d
    ret
maj_func ENDP

; ============================================================================
; SIG0 — sigma0: rotr(x,2) ^ rotr(x,13) ^ rotr(x,22)
; ============================================================================

sig0 PROC
    ; Big Sigma0(x) = ROTR(x,2) ^ ROTR(x,13) ^ ROTR(x,22).
    ; Repaired in place (2026-12-26): the 2nd/3rd terms rotated the count, not x.
    mov     r9d, ecx
    mov     eax, r9d
    ror     eax, 2
    mov     edx, r9d
    ror     edx, 13
    xor     eax, edx
    mov     edx, r9d
    ror     edx, 22
    xor     eax, edx
    ret
sig0 ENDP

; ============================================================================
; SIG1 — sigma1: rotr(x,6) ^ rotr(x,11) ^ rotr(x,25)
; ============================================================================

sig1 PROC
    ; Big Sigma1(x) = ROTR(x,6) ^ ROTR(x,11) ^ ROTR(x,25).
    ; Repaired in place (2026-12-26): the 2nd/3rd terms rotated the count, not x.
    mov     r9d, ecx
    mov     eax, r9d
    ror     eax, 6
    mov     edx, r9d
    ror     edx, 11
    xor     eax, edx
    mov     edx, r9d
    ror     edx, 25
    xor     eax, edx
    ret
sig1 ENDP

; ============================================================================
; SSIG0 - small sigma0 for the message schedule: ROTR(x,7) ^ ROTR(x,18) ^ SHR(x,3)
; RCX = x, RAX = result. Internal helper added with the 2026-12-26 repair.
; ============================================================================
ssig0 PROC
    mov     r9d, ecx
    mov     eax, r9d
    ror     eax, 7
    mov     edx, r9d
    ror     edx, 18
    xor     eax, edx
    mov     edx, r9d
    shr     edx, 3
    xor     eax, edx
    ret
ssig0 ENDP

; ============================================================================
; SSIG1 - small sigma1 for the message schedule: ROTR(x,17) ^ ROTR(x,19) ^ SHR(x,10)
; RCX = x, RAX = result. Internal helper added with the 2026-12-26 repair.
; ============================================================================
ssig1 PROC
    mov     r9d, ecx
    mov     eax, r9d
    ror     eax, 17
    mov     edx, r9d
    ror     edx, 19
    xor     eax, edx
    mov     edx, r9d
    shr     edx, 10
    xor     eax, edx
    ret
ssig1 ENDP

; ============================================================================
; gi_sha256_init — initialize SHA-256 context
; RCX = GI_SHA256_CTX*
; RAX = GI_OK (1)
; ============================================================================

gi_sha256_init PROC

    test    rcx, rcx
    jz      sha_fail

    mov     [rcx].GI_SHA256_CTX.h0, 06a09e667h
    mov     [rcx].GI_SHA256_CTX.h1, 0bb67ae85h
    mov     [rcx].GI_SHA256_CTX.h2, 03c6ef372h
    mov     [rcx].GI_SHA256_CTX.h3, 0a54ff53ah
    mov     [rcx].GI_SHA256_CTX.h4, 0510e527fh
    mov     [rcx].GI_SHA256_CTX.h5, 09b05688ch
    mov     [rcx].GI_SHA256_CTX.h6, 01f83d9abh
    mov     [rcx].GI_SHA256_CTX.h7, 05be0cd19h

    mov     QWORD PTR [rcx].GI_SHA256_CTX.data_len, 0
    mov     [rcx].GI_SHA256_CTX.buffer_len, 0

    mov     eax, GI_OK
    ret

sha_fail:

    xor     eax, eax
    ret

gi_sha256_init ENDP

; ============================================================================
; gi_sha256_transform — process one 64-byte block
; RCX = GI_SHA256_CTX*, RDX = pointer to 64-byte block
; ============================================================================

gi_sha256_transform PROC FRAME

    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    push    r15
    .pushreg r15
    sub     rsp, 320
    .allocstack 320
    .endprolog

    mov     rbx, rcx                    ; rbx = context
    mov     rsi, rdx                    ; rsi = block data

    ; Load working variables from context
    mov     eax, [rbx].GI_SHA256_CTX.h0
    mov     [rsp+0], eax                ; a
    mov     eax, [rbx].GI_SHA256_CTX.h1
    mov     [rsp+4], eax                ; b
    mov     eax, [rbx].GI_SHA256_CTX.h2
    mov     [rsp+8], eax                ; c
    mov     eax, [rbx].GI_SHA256_CTX.h3
    mov     [rsp+12], eax               ; d
    mov     eax, [rbx].GI_SHA256_CTX.h4
    mov     [rsp+16], eax               ; e
    mov     eax, [rbx].GI_SHA256_CTX.h5
    mov     [rsp+20], eax               ; f
    mov     eax, [rbx].GI_SHA256_CTX.h6
    mov     [rsp+24], eax               ; g
    mov     eax, [rbx].GI_SHA256_CTX.h7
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
    xor     r15d, r15d
extend_w:

    cmp     r15d, 48
    jae     extend_done

    ; W[i+16] = sig1(W[i+14]) + W[i+9] + sig0(W[i+1]) + W[i]
    mov     edx, r15d
    add     edx, 14
    mov     eax, [rsp+32+rdx*4]
    mov     ecx, eax                ; repaired 2026-12-26: helpers take x in ECX (was passed in EAX)
    call    ssig1                   ; small sigma1 (schedule)
    mov     r8d, eax

    mov     edx, r15d
    add     edx, 9
    mov     eax, [rsp+32+rdx*4]
    add     r8d, eax

    mov     edx, r15d
    add     edx, 1
    mov     eax, [rsp+32+rdx*4]
    mov     ecx, eax                ; repaired 2026-12-26: helpers take x in ECX (was passed in EAX)
    call    ssig0                   ; small sigma0 (schedule)
    add     r8d, eax

    mov     edx, r15d
    mov     eax, [rsp+32+rdx*4]
    add     r8d, eax

    mov     edx, r15d
    add     edx, 16
    mov     [rsp+32+rdx*4], r8d

    inc     r15d
    jmp     extend_w

extend_done:

    ; 64 rounds
    xor     r15d, r15d                    ; round = 0

round_loop:

    cmp     r15d, 64
    jae     rounds_done

    ; T1 = h + SIG1(e) + CH(e,f,g) + K[r15] + W[r15]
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

    ; Add K[r15]
    mov     ecx, r15d
    lea     rdx, K_VALUES
    mov     eax, DWORD PTR [rdx+rcx*4]
    add     r12d, eax                   ; T1 += K[r15]

    mov     edx, r15d
    mov     eax, [rsp+32+rdx*4]         ; W[r15]
    add     r12d, eax                   ; T1 += W[r15]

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
    mov     eax, r12d                   ; repaired 2026-12-26: a = T1 + T2 (was a + T2)
    add     eax, r13d
    mov     [rsp+0], eax

    inc     r15d
    jmp round_loop

rounds_done:

    ; Add working vars back to context
    mov     eax, [rsp+0]
    add     [rbx].GI_SHA256_CTX.h0, eax
    mov     eax, [rsp+4]
    add     [rbx].GI_SHA256_CTX.h1, eax
    mov     eax, [rsp+8]
    add     [rbx].GI_SHA256_CTX.h2, eax
    mov     eax, [rsp+12]
    add     [rbx].GI_SHA256_CTX.h3, eax
    mov     eax, [rsp+16]
    add     [rbx].GI_SHA256_CTX.h4, eax
    mov     eax, [rsp+20]
    add     [rbx].GI_SHA256_CTX.h5, eax
    mov     eax, [rsp+24]
    add     [rbx].GI_SHA256_CTX.h6, eax
    mov     eax, [rsp+28]
    add     [rbx].GI_SHA256_CTX.h7, eax

    add     rsp, 320
    pop     r15
    pop     r13
    pop     r12
    pop     rsi
    pop     rbx

    ret

gi_sha256_transform ENDP

; ============================================================================
; gi_sha256_update — feed data into hash (bounded, processes full blocks)
; RCX = GI_SHA256_CTX*, RDX = data pointer, R8 = byte count
; RAX = GI_OK (1) or GI_INVALID (0)
; ============================================================================

gi_sha256_update PROC FRAME
    ; Repaired in place (2026-12-26):
    ;  - save/restore nonvolatile R12, R13, R14 (Win64 ABI)
    ;  - a null data pointer with length 0 is a successful no-op
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    push    r14
    .pushreg r14
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    test    rcx, rcx
    jz      sha_upd_fail

    test    r8, r8
    jnz     sha_upd_have_len
    ; Zero-length update: nothing is read, so a null data pointer is accepted.
    mov     eax, GI_OK
    jmp     sha_upd_ret

sha_upd_have_len:
    test    rdx, rdx
    jz      sha_upd_fail

    mov     rax, [rcx].GI_SHA256_CTX.data_len
    add     rax, r8
    mov     [rcx].GI_SHA256_CTX.data_len, rax

    mov     r9, rcx                     ; save ctx
    mov     ecx, [r9].GI_SHA256_CTX.buffer_len
    mov     r10, rdx                    ; data pointer
    mov     rax, r8                     ; bytes to process

sha_upd_loop:

    test    rax, rax
    jz      sha_upd_done

    cmp     ecx, 64
    je      sha_upd_flush

    ; Copy min(remaining_space, remaining_data) bytes
    mov     r11d, 64
    sub     r11d, ecx                    ; r11d = space in buffer
    cmp     rax, r11
    cmovb   r11, rax                     ; r11d = min(space, remaining_data)

    ; Copy r11 bytes from r10 to buffer
    xor     r12, r12
sha_upd_copy:

    cmp     r12, r11
    jae     sha_upd_copy_done

    mov     r13b, [r10+r12]
    lea     r14, [r9+GI_SHA256_CTX.buffer+rcx]
    mov     [r14+r12], r13b
    inc     r12
    jmp     sha_upd_copy

sha_upd_copy_done:

    add     ecx, r11d
    add     r10, r11
    sub     rax, r11
    mov     DWORD PTR [r9].GI_SHA256_CTX.buffer_len, ecx

    test    rax, rax
    jz      sha_upd_done                ; no more data

    jmp     sha_upd_loop

sha_upd_flush:

    lea     rdx, [r9+GI_SHA256_CTX.buffer]
    mov     rcx, r9
    call    gi_sha256_transform

    mov     [r9].GI_SHA256_CTX.buffer_len, 0
    mov     rcx, 0
    jmp     sha_upd_loop

sha_upd_done:

    mov     DWORD PTR [r9].GI_SHA256_CTX.buffer_len, ecx

    mov     eax, GI_OK
    jmp     sha_upd_ret

sha_upd_fail:

    xor     eax, eax

sha_upd_ret:
    add     rsp, 20h
    pop     r14
    pop     r13
    pop     r12
    ret

gi_sha256_update ENDP

; ============================================================================
; gi_sha256_final — finalize hash and output digest (big-endian)
; RCX = GI_SHA256_CTX*, RDX = 32-byte output buffer
; RAX = GI_OK (1) or GI_INVALID (0)
; ============================================================================

gi_sha256_final PROC FRAME
    ; Repaired in place (2026-12-26):
    ;  - preserve the caller's 32-byte output pointer (RDX was clobbered by the
    ;    padding loops and by gi_sha256_transform, causing a write through a
    ;    garbage address / access violation)
    ;  - pad relative to the buffer base (was relative to the 0x80 byte)
    ;  - append the 64-bit big-endian message bit length
    ;  - emit a second padding block when the 0x80 byte leaves no room for the length
    ;  - preserve nonvolatile R14
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    r14
    .pushreg r14
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    test    rcx, rcx
    jz      sha_final_fail
    test    rdx, rdx
    jz      sha_final_fail

    mov     rbx, rcx                    ; rbx = context
    mov     rsi, rdx                    ; rsi = output digest pointer
    lea     r14, [rbx+GI_SHA256_CTX.buffer]   ; r14 = buffer base

    ; Append 0x80
    mov     ecx, [rbx].GI_SHA256_CTX.buffer_len
    mov     BYTE PTR [r14+rcx], 80h
    inc     ecx

    cmp     ecx, 56
    jbe     sha_final_pad_last

    ; No room for the length: zero to 64, transform, start a fresh block
    mov     edx, ecx
sha_final_fill_first:
    cmp     edx, 64
    jae     sha_final_first_done
    mov     BYTE PTR [r14+rdx], 0
    inc     edx
    jmp     sha_final_fill_first
sha_final_first_done:
    mov     rcx, rbx
    mov     rdx, r14
    call    gi_sha256_transform
    xor     ecx, ecx

sha_final_pad_last:
    ; Zero [ecx..56)
    mov     edx, ecx
sha_final_fill_last:
    cmp     edx, 56
    jae     sha_final_length
    mov     BYTE PTR [r14+rdx], 0
    inc     edx
    jmp     sha_final_fill_last

sha_final_length:
    ; 64-bit big-endian bit length at buffer[56..63]
    mov     rax, [rbx].GI_SHA256_CTX.data_len
    shl     rax, 3
    bswap   rax
    mov     [r14+56], rax

    mov     rcx, rbx
    mov     rdx, r14
    call    gi_sha256_transform

    ; Output digest (big-endian) to the caller's buffer
    mov     eax, [rbx].GI_SHA256_CTX.h0
    bswap   eax
    mov     [rsi], eax
    mov     eax, [rbx].GI_SHA256_CTX.h1
    bswap   eax
    mov     [rsi+4], eax
    mov     eax, [rbx].GI_SHA256_CTX.h2
    bswap   eax
    mov     [rsi+8], eax
    mov     eax, [rbx].GI_SHA256_CTX.h3
    bswap   eax
    mov     [rsi+12], eax
    mov     eax, [rbx].GI_SHA256_CTX.h4
    bswap   eax
    mov     [rsi+16], eax
    mov     eax, [rbx].GI_SHA256_CTX.h5
    bswap   eax
    mov     [rsi+20], eax
    mov     eax, [rbx].GI_SHA256_CTX.h6
    bswap   eax
    mov     [rsi+24], eax
    mov     eax, [rbx].GI_SHA256_CTX.h7
    bswap   eax
    mov     [rsi+28], eax

    mov     eax, GI_OK
    jmp     sha_final_done

sha_final_fail:
    xor     eax, eax

sha_final_done:
    add     rsp, 20h
    pop     r14
    pop     rsi
    pop     rbx
    ret
gi_sha256_final ENDP

; ============================================================================
; gi_fingerprint_file — compute SHA-256 of an open file handle via streaming
; RCX = file handle, RDX = 32-byte digest output, R8 = buffer, R9 = buffer size
; RAX = GI_OK (1)
; ============================================================================

gi_fingerprint_file PROC FRAME
    ; Repaired in place (2026-12-26):
    ;  - frame holds shadow space, the ReadFile overlapped argument, bytes-read,
    ;    file size, and the whole GI_SHA256_CTX without overlapping saved registers
    ;  - save/restore nonvolatile RDI and R12
    ;  - pass the stack SHA context by pointer (lea), not by value
    ;  - GetFileSizeEx(handle, &size) and SetFilePointerEx(handle, 0, NULL, FILE_BEGIN)
    ;  - ReadFile overlapped argument is the 5th argument at [rsp+20h]
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    sub     rsp, 0B8h
    .allocstack 0B8h
    .endprolog

    mov     rbx, rcx                    ; rbx = file handle
    mov     rsi, rdx                    ; rsi = digest output
    mov     rdi, r8                     ; rdi = buffer
    mov     r12, r9                     ; r12 = buffer size

    test    rbx, rbx
    jz      fp_fail
    test    rsi, rsi
    jz      fp_fail
    test    rdi, rdi
    jz      fp_fail
    test    r12, r12
    jz      fp_fail

    ; Initialize SHA-256 context on stack
    lea     rcx, [rsp+40h]
    call    gi_sha256_init

    ; Get file size: GetFileSizeEx(hFile, lpFileSize)
    mov     rcx, rbx
    lea     rdx, [rsp+30h]
    call    GetFileSizeEx

    test    eax, eax
    jz      fp_fail

    ; Rewind to the beginning: SetFilePointerEx(hFile, 0, NULL, FILE_BEGIN)
    mov     rcx, rbx
    xor     edx, edx
    xor     r8d, r8d
    xor     r9d, r9d
    call    SetFilePointerEx

    test    eax, eax
    jz      fp_fail

fp_read_loop:

    ; Read chunk
    mov     rcx, rbx                    ; file handle
    mov     rdx, rdi                    ; buffer
    mov     r8, r12                     ; bytes to read
    lea     r9, [rsp+28h]               ; bytes read output
    mov     QWORD PTR [rsp+28h], 0
    mov     QWORD PTR [rsp+20h], 0      ; overlapped = NULL (5th argument)

    call    ReadFile

    test    eax, eax
    jz      fp_fail

    cmp     DWORD PTR [rsp+28h], 0
    je      fp_done                     ; EOF

    ; Feed chunk into SHA-256
    lea     rcx, [rsp+40h]              ; SHA-256 context pointer
    mov     rdx, rdi                    ; buffer data
    mov     r8d, DWORD PTR [rsp+28h]    ; bytes read
    call    gi_sha256_update

    test    eax, eax
    jz      fp_fail

    jmp     fp_read_loop

fp_done:

    ; Finalize hash
    lea     rcx, [rsp+40h]
    mov     rdx, rsi                    ; digest output
    call    gi_sha256_final

    test    eax, eax
    jz      fp_fail

    mov     eax, GI_OK
    jmp     fp_exit

fp_fail:

    xor     eax, eax

fp_exit:

    add     rsp, 0B8h
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx

    ret

gi_fingerprint_file ENDP

END




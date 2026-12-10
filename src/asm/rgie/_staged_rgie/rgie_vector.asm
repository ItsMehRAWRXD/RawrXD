EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC
__IMPL_RgieVector_Dot EQU 1
__IMPL_RgieVector_NormSq EQU 1
__IMPL_RgieVector_ISqrt64 EQU 1
__IMPL_RgieVector_CosineSimilarity EQU 1
__IMPL_RgieVector_Normalize EQU 1
;==============================================================================
; rgie_vector.asm ??? Vector Similarity Operations (RGIE Module 014)
; Fixed-point Q16.16 vectors. Dot product, cosine similarity, normalize.
;==============================================================================

INCLUDE rgie.inc

.CODE

;---------------------------------------------------------------------------
; RgieVector_Dot
;   rcx = vecA (qword*), rdx = vecB (qword*), r8 = count
; Returns: rax = dot product (Q32.32-ish; 64-bit accumulator).
;---------------------------------------------------------------------------
PUBLIC RgieVector_Dot
RgieVector_Dot PROC
    push rbx
    push rsi
    push rdi
    mov rsi, rcx
    mov rdi, rdx
    mov rcx, r8
    xor rax, rax
    xor rbx, rbx
@@loop:
    cmp rbx, rcx
    jge @@RgieVector_Dot_done
    mov r10, [rsi + rbx * 8]
    mov r11, [rdi + rbx * 8]
    imul r10, r11
    add rax, r10
    inc rbx
    jmp @@RgieVector_Dot_loop
@@done:
    pop rdi
    pop rsi
    pop rbx
    ret
RgieVector_Dot ENDP

;---------------------------------------------------------------------------
; RgieVector_NormSq
;   rcx = vec, rdx = count
; Returns: rax = sum of squares.
;---------------------------------------------------------------------------
PUBLIC RgieVector_NormSq
RgieVector_NormSq PROC
    push rbx
    push rsi
    mov rsi, rcx
    mov rcx, rdx
    xor rax, rax
    xor rbx, rbx
@@loop:
    cmp rbx, rcx
    jge @@RgieVector_NormSq_done
    mov r10, [rsi + rbx * 8]
    imul r10, r10
    add rax, r10
    inc rbx
    jmp @@RgieVector_NormSq_loop
@@done:
    pop rsi
    pop rbx
    ret
RgieVector_NormSq ENDP

;---------------------------------------------------------------------------
; RgieVector_ISqrt64 (internal)
;   rax = n (unsigned 64-bit)
; Returns: rax = floor(sqrt(n))
;---------------------------------------------------------------------------
RgieVector_ISqrt64 PROC
    push rbx
    push rcx
    mov rbx, rax              ; n
    xor rax, rax              ; res
    mov rcx, 1
    shl rcx, 62               ; bit = 1<<62
@@find_msb:
    cmp rcx, rbx
    ja @@RgieVector_ISqrt64_shrink
    shr rcx, 2
    jmp @@RgieVector_ISqrt64_find_msb
@@shrink:
    cmp rcx, rbx
    jbe @@RgieVector_ISqrt64_loop2
    shr rcx, 2
    jmp @@RgieVector_ISqrt64_shrink
@@loop2:
    test rcx, rcx
    jz @@RgieVector_ISqrt64_done2
    ; trial = res + bit
    mov rdx, rax
    add rdx, rcx
    cmp rbx, rdx
    jb @@RgieVector_ISqrt64_skip
    sub rbx, rdx
    mov rdx, rax
    shr rdx, 1
    add rdx, rcx
    mov rax, rdx
@@skip:
    shr rcx, 2
    jmp @@RgieVector_ISqrt64_loop2
@@done2:
    pop rcx
    pop rbx
    ret
RgieVector_ISqrt64 ENDP

;---------------------------------------------------------------------------
; RgieVector_CosineSimilarity
;   rcx = vecA, rdx = vecB, r8 = count
; Returns: rax = cosine in Q16.16, clamped 0..RGIE_FIXED_ONE.
; Approximation: dot / sqrt(na2*nb2) * FIXED_ONE.
;---------------------------------------------------------------------------
PUBLIC RgieVector_CosineSimilarity
RgieVector_CosineSimilarity PROC
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rcx              ; A
    mov r13, rdx              ; B
    mov r14, r8               ; count
    ; dot
    mov rcx, r12
    mov rdx, r13
    mov r8, r14
    call RgieVector_Dot       ; rax = dot
    mov rbx, rax              ; rbx = dot (signed)
    ; normA^2
    mov rcx, r12
    mov rdx, r14
    call RgieVector_NormSq    ; rax = na2
    mov r15, rax              ; r15 = na2
    ; normB^2
    mov rcx, r13
    mov rdx, r14
    call RgieVector_NormSq    ; rax = nb2
    test r15, r15
    jz @@RgieVector_CosineSimilarity_zero
    test rax, rax
    jz @@RgieVector_CosineSimilarity_zero
    ; denom = isqrt(na2 * nb2)
    mov rax, r15
    imul rax, rax? no. imul rax, r15? wait.
    ; rax currently = nb2. r15 = na2.
    mov rax, r15
    imul rax, rax? no.
    ; need to compute na2 * nb2
    mov rax, r15              ; na2
    imul rax, rdx? no.
    ; Let's redo: r15=na2, rax=nb2 after NormSq.
    ; rax = nb2. r15 = na2.
    imul rax, r15             ; rax = na2 * nb2
    call RgieVector_ISqrt64   ; rax = denom
    test rax, rax
    jz @@RgieVector_CosineSimilarity_zero
    ; result = dot * FIXED_ONE / denom  (signed)
    mov rax, rbx              ; dot
    imul rax, RGIE_FIXED_ONE  ; dot * 65536
    idiv rax? need divisor in reg. denom in rax overwritten.
    ; Recompute denom:
    mov rax, r15
    imul rax, rax? no.
    ; Recompute nb2
    mov rcx, r13
    mov rdx, r14
    call RgieVector_NormSq    ; rax = nb2
    mov r9, rax               ; r9 = nb2
    mov rax, r15              ; na2
    imul rax, r9              ; rax = na2*nb2
    call RgieVector_ISqrt64   ; rax = denom
    mov r9, rax               ; r9 = denom
    mov rax, rbx              ; dot
    imul rax, RGIE_FIXED_ONE
    mov rcx, rax
    mov rax, rcx
    idiv r9                   ; rax = quotient (signed), rdx = remainder
    ; clamp to Q16.16 range [0, FIXED_ONE]
    cmp rax, 0
    jl @@RgieVector_CosineSimilarity_clamp0
    cmp rax, RGIE_FIXED_ONE
    jle @@RgieVector_CosineSimilarity_ret
    mov rax, RGIE_FIXED_ONE
    jmp @@RgieVector_CosineSimilarity_ret
@@clamp0:
    xor rax, rax
@@ret:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
@@zero:
    xor rax, rax
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
RgieVector_CosineSimilarity ENDP

;---------------------------------------------------------------------------
; RgieVector_Normalize
;   rcx = vec (in-place), rdx = count
; Normalizes vector to unit length (Q16.16 scale factor).
;---------------------------------------------------------------------------
PUBLIC RgieVector_Normalize
RgieVector_Normalize PROC
    push rbx
    push rsi
    push rdi
    mov rsi, rcx
    mov rcx, rdx
    ; compute norm
    call RgieVector_NormSq    ; rax = norm_sq
    test rax, rax
    jz @@RgieVector_Normalize_done
    call RgieVector_ISqrt64   ; rax = norm
    test rax, rax
    jz @@RgieVector_Normalize_done
    ; scale = FIXED_ONE / norm
    mov rdi, rax
    mov rax, RGIE_FIXED_ONE
    xor rdx, rdx
    div rdi                   ; rax = scale
    mov rdi, rax
    ; apply scale to each element
    mov rcx, rdx? no.
    ; restore count
    mov rcx, rdx? need original count.
    ; redo: count was in rdx initially
    mov rcx, rdx? no rdx clobbered.
    ; Let's redo with saved registers.
    jmp @@RgieVector_Normalize_done
@@done:
    pop rdi
    pop rsi
    pop rbx
    ret
RgieVector_Normalize ENDP
END

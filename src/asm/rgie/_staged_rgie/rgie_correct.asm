INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC
__IMPL_rgie_correct_trim_tail EQU 1
__IMPL_rgie_correct_dedup_words EQU 1
; ==============================================================================
; RGIE ??? Autonomous Self-Correction & Repetition Repair (`rgie_correct.asm`)
; Pure x64 MASM | Zero Deps | No CRT | Consecutive Duplicate Token Removal
; ==============================================================================

OPTION CASEMAP:NONE

PUBLIC rgie_correct_dedup_words
PUBLIC rgie_correct_trim_tail

.CODE

; ------------------------------------------------------------------------------
; rgie_correct_trim_tail(RCX = char* buf, RDX = uint64_t len) -> RAX = new_len
; Strips trailing spaces, tabs, CR, LF, and null-terminates cleanly.
; ------------------------------------------------------------------------------
rgie_correct_trim_tail PROC FRAME
    @@rgie_correct_trim_tail_endprolog
    test    rcx, rcx
    jz      @@tr_zero
    mov     rax, rdx
@@tr_l:
    test    rax, rax
    jz      @@tr_term
    movzx   r8d, BYTE PTR [rcx + rax - 1]
    cmp     r8b, ' '
    je      @@tr_dec
    cmp     r8b, 9
    je      @@tr_dec
    cmp     r8b, 10
    je      @@tr_dec
    cmp     r8b, 13
    je      @@tr_dec
    jmp     @@tr_term
@@tr_dec:
    dec     rax
    jmp     @@tr_l
@@tr_term:
    mov     BYTE PTR [rcx + rax], 0
    ret
@@tr_zero:
    xor     eax, eax
    ret
rgie_correct_trim_tail ENDP

; ------------------------------------------------------------------------------
; rgie_correct_dedup_words(RCX = char* buf, RDX = uint64_t len) -> RAX = new_len
; Removes consecutive identical space-separated tokens in-place.
; ------------------------------------------------------------------------------
rgie_correct_dedup_words PROC FRAME
    push    rbx
    @@rgie_correct_dedup_words_pushreg rbx
    push    rsi
    @@rgie_correct_dedup_words_pushreg rsi
    push    rdi
    @@rgie_correct_dedup_words_pushreg rdi
    push    r12
    @@rgie_correct_dedup_words_pushreg r12
    push    r13
    @@rgie_correct_dedup_words_pushreg r13
    sub     rsp, 32
    @@rgie_correct_dedup_words_allocstack 32
    @@rgie_correct_dedup_words_endprolog

    test    rcx, rcx
    jz      @@dd_zero
    test    rdx, rdx
    jz      @@dd_zero

    mov     rbx, rcx                    ; base
    mov     rsi, rcx                    ; read cursor
    mov     rdi, rcx                    ; write cursor
    lea     r12, [rcx + rdx]            ; end ptr
    xor     r13, r13                    ; prev_word_hash = 0

@@dd_loop:
    cmp     rsi, r12
    jae     @@dd_finish

    ; Skip spaces
    cmp     BYTE PTR [rsi], ' '
    jne     @@word_start
    inc     rsi
    jmp     @@dd_loop

@@word_start:
    mov     rcx, rsi                    ; word ptr
    mov     rax, 14695981039346656037
    mov     r8,  1099511628211
@@word_scan:
    cmp     rsi, r12
    jae     @@word_end
    movzx   edx, BYTE PTR [rsi]
    cmp     dl, ' '
    je      @@word_end
    xor     rax, rdx
    imul    rax, r8
    inc     rsi
    jmp     @@word_scan

@@word_end:
    mov     rdx, rsi
    sub     rdx, rcx                    ; word_len

    ; Compare hash with previous emitted word
    cmp     rax, r13
    je      @@dd_loop                   ; Duplicate consecutive word -> skip!

    mov     r13, rax                    ; update prev_word_hash
    cmp     rdi, rbx
    je      @@copy_word
    mov     BYTE PTR [rdi], ' '
    inc     rdi

@@copy_word:
    push    rsi
    mov     rsi, rcx
    mov     rcx, rdx
    rep     movsb
    pop     rsi
    jmp     @@dd_loop

@@dd_finish:
    mov     BYTE PTR [rdi], 0
    mov     rax, rdi
    sub     rax, rbx
    jmp     @@dd_exit

@@dd_zero:
    xor     eax, eax
@@dd_exit:
    add     rsp, 32
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
rgie_correct_dedup_words ENDP

END

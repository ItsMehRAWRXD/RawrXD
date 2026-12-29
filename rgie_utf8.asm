__IMPL_RgieUtf8_IsContinuation EQU 1
__IMPL_RgieUtf8_LeadByteLen EQU 1
__IMPL_RgieUtf8_Validate EQU 1
__IMPL_RgieUtf8_DecodeCodepoints EQU 1
; ============================================================================
; rgie_utf8.asm ??? UTF-8 validation and codepoint decoding (RGIE module 002)
; Pure MASM x64. Validates the RFC 3629 subset: no overlongs, no C0/C1/F5+,
; no surrogates (U+D800..U+DFFF), max U+10FFFF, strict continuation bytes.
; ============================================================================

INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC

.code

;---------------------------------------------------------------------------
; RgieUtf8_IsContinuation
;   dl = byte to test
; Returns: eax = 1 if byte is 0x80..0xBF, else 0
;---------------------------------------------------------------------------
RgieUtf8_IsContinuation PROC
    movzx eax, dl
    cmp eax, 0x80
    jb @@no
    cmp eax, 0xBF
    ja @@no
    mov eax, 1
    ret
@@no:
    xor eax, eax
    ret
RgieUtf8_IsContinuation ENDP

;---------------------------------------------------------------------------
; RgieUtf8_LeadByteLen
;   cl = lead byte
; Returns: al = sequence length (1..4), or 0 if the byte is not a valid lead
;---------------------------------------------------------------------------
RgieUtf8_LeadByteLen PROC
    movzx eax, cl
    cmp al, 7Fh
    jbe @@one              ; 0x00..0x7F  -> 1 byte
    cmp al, 0C2h
    jb @@invalid           ; 0x80..0xC1 cannot be a lead byte
    cmp al, 0DFh
    jbe @@two              ; 0xC2..0xDF  -> 2 bytes
    cmp al, 0EFh
    jbe @@three            ; 0xE0..0xEF  -> 3 bytes
    cmp al, 0F4h
    jbe @@four             ; 0xF0..0xF4  -> 4 bytes
    jmp @@invalid          ; 0xF5+ invalid
@@one:
    mov al, 1
    ret
@@two:
    mov al, 2
    ret
@@three:
    mov al, 3
    ret
@@four:
    mov al, 4
    ret
@@invalid:
    xor al, al
    ret
RgieUtf8_LeadByteLen ENDP

;---------------------------------------------------------------------------
; RgieUtf8_Validate
;   rcx = pointer to UTF-8 input bytes
;   rdx = length in bytes
; Returns: rax = 0 if valid, otherwise byte offset of first invalid sequence
;---------------------------------------------------------------------------
RgieUtf8_Validate PROC
    push rbx
    push rsi
    mov rsi, rcx              ; rsi = input base
    xor rax, rax              ; rax = scan index i
    test rdx, rdx
    jz @@valid
@@next:
    cmp rax, rdx
    jge @@valid
    movzx ebx, byte [rsi + rax]      ; lead byte
    call RgieUtf8_LeadByteLen        ; al = seqlen
    test al, al
    jz @@bad                          ; invalid lead
    movzx r8, al                     ; r8 = sequence length
    ; bounds check: i + seqlen <= len
    mov rcx, rax
    add rcx, r8
    cmp rcx, rdx
    ja @@bad                          ; sequence overruns buffer
    cmp r8, 1
    je @@advance                      ; ASCII needs no continuation checks
    cmp r8, 2
    je @@seq2
    cmp r8, 3
    je @@seq3
    jmp @@seq4
@@seq2:
    movzx edx, byte [rsi + rax + 1]
    call RgieUtf8_IsContinuation
    test eax, eax
    jz @@bad
    jmp @@advance
@@seq3:
    movzx eax, byte [rsi + rax]      ; lead byte
    movzx edx, byte [rsi + rax + 1]  ; second byte
    call RgieUtf8_IsContinuation
    test eax, eax
    jz @@bad
    movzx ecx, byte [rsi + rax + 2]  ; third byte
    call RgieUtf8_IsContinuation
    test ecx, ecx
    jz @@bad
    cmp al, 0E0h
    je @@e0_range                     ; 0xE0: second must be >= 0xA0 (no overlong)
    cmp al, 0EDh
    je @@ed_range                     ; 0xED: second must be <= 0x9F (no surrogate)
    jmp @@advance
@@e0_range:
    cmp dl, 0xA0
    jb @@bad
    jmp @@advance
@@ed_range:
    cmp dl, 0xA0
    jnb @@bad
    jmp @@advance
@@seq4:
    movzx eax, byte [rsi + rax]      ; lead
    movzx edx, byte [rsi + rax + 1]  ; second
    call RgieUtf8_IsContinuation
    test eax, eax
    jz @@bad
    movzx ecx, byte [rsi + rax + 2]  ; third
    call RgieUtf8_IsContinuation
    test ecx, ecx
    jz @@bad
    movzx r8d, byte [rsi + rax + 3]  ; fourth
    call RgieUtf8_IsContinuation
    test r8d, r8d
    jz @@bad
    cmp al, 0F0h
    je @@f0_range                     ; 0xF0: second must be >= 0x90
    cmp al, 0F4h
    je @@f4_range                     ; 0xF4: second must be <= 0x8F
    jmp @@advance
@@f0_range:
    cmp dl, 90h
    jb @@bad
    jmp @@advance
@@f4_range:
    cmp dl, 90h
    jnb @@bad
    jmp @@advance
@@advance:
    add rax, r8
    jmp @@next
@@bad:
    pop rsi
    pop rbx
    ret                             ; rax = offset of bad lead byte
@@valid:
    xor rax, rax
    pop rsi
    pop rbx
    ret
RgieUtf8_Validate ENDP

;---------------------------------------------------------------------------
; RgieUtf8_DecodeCodepoints
;   rcx = input bytes, rdx = length, r8 = output dq buffer, r9 = capacity
; Returns: rax = number of codepoints written (stops on invalid UTF-8)
; Each codepoint is zero-extended into an 8-byte qword.
;---------------------------------------------------------------------------
RgieUtf8_DecodeCodepoints PROC
    push rbx
    push rsi
    push rdi
    mov rsi, rcx              ; rsi = input base
    mov rdi, r8               ; rdi = output base
    xor rbx, rbx              ; rbx = scan index i
    xor r10, r10              ; r10 = count written
    test rdx, rdx
    jz @@done
@@next:
    cmp rbx, rdx
    jge @@done
    movzx eax, byte [rsi + rbx]
    call RgieUtf8_LeadByteLen   ; al = seqlen
    test al, al
    jz @@done
    movzx r8, al                ; r8 = seqlen
    mov rcx, rbx
    add rcx, r8
    cmp rcx, rdx
    ja @@done
    cmp r10, r9
    jge @@done
    xor r11, r11                ; r11 = codepoint value
    cmp r8, 1
    je @@v1
    cmp r8, 2
    je @@v2
    cmp r8, 3
    je @@v3
    jmp @@v4
@@v1:
    movzx r11, byte [rsi + rbx]
    jmp @@store
@@v2:
    movzx eax, byte [rsi + rbx]
    and eax, 0x1F
    shl rax, 6
    mov r11, rax
    movzx eax, byte [rsi + rbx + 1]
    and eax, 0x3F
    add r11, rax
    jmp @@store
@@v3:
    movzx eax, byte [rsi + rbx]
    and eax, 0x0F
    shl rax, 12
    mov r11, rax
    movzx eax, byte [rsi + rbx + 1]
    and eax, 0x3F
    shl rax, 6
    add r11, rax
    movzx eax, byte [rsi + rbx + 2]
    and eax, 0x3F
    add r11, rax
    jmp @@store
@@v4:
    movzx eax, byte [rsi + rbx]
    and eax, 0x07
    shl rax, 18
    mov r11, rax
    movzx eax, byte [rsi + rbx + 1]
    and eax, 0x3F
    shl rax, 12
    add r11, rax
    movzx eax, byte [rsi + rbx + 2]
    and eax, 0x3F
    shl rax, 6
    add r11, rax
    movzx eax, byte [rsi + rbx + 3]
    and eax, 0x3F
    add r11, rax
@@store:
    mov [rdi + r10 * 8], r11
    inc r10
    add rbx, r8
    jmp @@next
@@done:
    mov rax, r10
    pop rdi
    pop rsi
    pop rbx
    ret
RgieUtf8_DecodeCodepoints ENDP

END
END
END
END


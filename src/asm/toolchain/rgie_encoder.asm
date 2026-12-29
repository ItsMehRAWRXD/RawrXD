; ==============================================================================
; rgie_encoder.asm
; MASM64 encoder wrapper functions for RawrXD native compiler pipeline
; Encodes x86-64 machine instructions directly into caller-provided buffers
; ==============================================================================

OPTION CASEMAP:NONE
OPTION DOTNAME

PUBLIC RawrEnc_EmitMovRegImm64
PUBLIC RawrEnc_EmitCallRel32
PUBLIC RawrEnc_EmitRet

.code

;------------------------------------------------------------------------------
; RawrEnc_EmitMovRegImm64
; Encodes: mov rax, imm64   (REX.W + B8 + imm64, 10 bytes total)
; Input:  RCX = dst buffer ptr
;         RDX = destination register index (0..15, e.g. 0 = rax)
;         R8  = immediate 64-bit value
; Output: RAX = bytes written (10 on success, 0 on invalid register)
;------------------------------------------------------------------------------
RawrEnc_EmitMovRegImm64 PROC FRAME
    push    rsi
    .pushreg rsi
    .endprolog

    ; Validate register index (0..15)
    cmp     edx, 15
    ja      @@err

    mov     rsi, rcx              ; RSI = dst buffer

    ; Emit REX.W prefix: 0x48 | (reg >> 3)
    mov     al, 48h
    shr     edx, 3
    test    edx, edx
    jz      @@no_rex
    or      al, 04h               ; set REX.R bit for reg >= 8
@@no_rex:
    mov     BYTE PTR [rsi], al
    inc     rsi

    ; Emit opcode: 0xB8 | (reg & 7)
    mov     al, 0B8h
    mov     ecx, edx
    and     ecx, 7
    or      al, cl
    mov     BYTE PTR [rsi], al
    inc     rsi

    ; Emit imm64 (little-endian)
    mov     rax, r8
    mov     rcx, 8
@@copy_imm:
    dec     rcx
    js      @@done_copy
    mov     dl, BYTE PTR [rax + rcx]
    mov     BYTE PTR [rsi + rcx], dl
    jmp     @@copy_imm
@@done_copy:
    add     rsi, 8

    ; Return bytes written: 1 + 1 + 8 = 10
    mov     rax, 10
    jmp     @@exit

@@err:
    xor     eax, eax
@@exit:
    pop     rsi
    ret
RawrEnc_EmitMovRegImm64 ENDP

;------------------------------------------------------------------------------
; RawrEnc_EmitCallRel32
; Encodes: call rel32         (E8 + rel32, 5 bytes total)
; Input:  RCX = dst buffer ptr
;         RDX = rel32 offset (target - next_ip)
; Output: RAX = bytes written (5 on success)
;------------------------------------------------------------------------------
RawrEnc_EmitCallRel32 PROC FRAME
    push    rsi
    .pushreg rsi
    .endprolog

    mov     rsi, rcx              ; RSI = dst buffer

    ; Emit opcode E8h
    mov     BYTE PTR [rsi], 0E8h
    inc     rsi

    ; Emit rel32 (little-endian)
    mov     rax, rdx
    mov     BYTE PTR [rsi + 0], al
    mov     BYTE PTR [rsi + 1], ah
    shr     rax, 16
    mov     BYTE PTR [rsi + 2], al
    mov     BYTE PTR [rsi + 3], ah

    add     rsi, 4
    mov     rax, 5                ; Return bytes written
    pop     rsi
    ret
RawrEnc_EmitCallRel32 ENDP

;------------------------------------------------------------------------------
; RawrEnc_EmitRet
; Encodes: ret                (C3, 1 byte total)
; Input:  RCX = dst buffer ptr
; Output: RAX = bytes written (1 on success)
;------------------------------------------------------------------------------
RawrEnc_EmitRet PROC FRAME
    push    rsi
    .pushreg rsi
    .endprolog

    mov     rsi, rcx              ; RSI = dst buffer
    mov     BYTE PTR [rsi], 0C3h  ; ret opcode
    mov     rax, 1                ; Return bytes written
    pop     rsi
    ret
RawrEnc_EmitRet ENDP

END

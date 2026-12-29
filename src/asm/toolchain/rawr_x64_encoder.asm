; rawr_x64_encoder.asm — x64 machine code encoder (TC003)
; Pure MASM64, zero CRT dependencies
; Encodes: mov r64, imm64 | call rel32 | ret

option casemap:none

.code

; uint64_t __fastcall RawrEnc_EmitMovRegImm64(
;     uint8_t* dst,      ; RCX
;     uint64_t reg_idx,  ; RDX
;     uint64_t imm64     ; R8
; ) -> bytes written (8 on success, 0 on failure)

RawrEnc_EmitMovRegImm64 PROC FRAME
    push    rbp
    .pushreg rbp
    .setframe rbp, 0
    .endprolog

    mov     rbp, rsp
    sub     rsp, 20h

    ; Validate dst not null
    test    rcx, rcx
    jz      @@err

    ; REX.W prefix (0x48) + register index (lower 3 bits)
    mov     al, 048h                    ; REX.W
    test    rdx, rdx                    ; check reg_idx < 16
    jns     @@valid_reg_idx
    cmp     rdx, 15
    ja      @@err
@@valid_reg_idx:
    mov     ah, 0B0h                    ; mov r64, imm64 opcode base
    or      ah, dl                      ; add lower 3 bits of reg_idx
    mov     byte ptr [rcx], al                   ; byte 0: REX.W
    mov     byte ptr [rcx + 1], ah               ; byte 1: opcode + reg

    ; Immediate 64-bit (little-endian)
    mov     rax, r8                     ; imm64 value
    mov     qword ptr [rcx + 2], rax              ; bytes 2-9: imm64

    mov     rax, 8                      ; return 8 bytes written
    jmp     @@exit

@@err:
    xor     rax, rax
@@exit:
    ret

RawrEnc_EmitMovRegImm64 ENDP

; uint64_t __fastcall RawrEnc_EmitCallRel32(
;     uint8_t* dst,   ; RCX
;     int32_t rel32   ; RDX
; ) -> bytes written (5 on success, 0 on failure)

RawrEnc_EmitCallRel32 PROC FRAME
    push    rbp
    .pushreg rbp
    .setframe rbp, 0
    .endprolog

    mov     rbp, rsp
    sub     rsp, 20h

    test    rcx, rcx
    jz      @@err

    mov     byte ptr [rcx], 0E8h        ; opcode: call rel32
    mov     dword ptr [rcx + 1], edx              ; rel32 (4 bytes)

    mov     rax, 5                      ; return 5 bytes written
    jmp     @@exit

@@err:
    xor     rax, rax

@@exit:
    mov     rsp, rbp
    pop     rbp
    ret

RawrEnc_EmitCallRel32 ENDP

; uint64_t __fastcall RawrEnc_EmitRet(
;     uint8_t* dst   ; RCX
; ) -> bytes written (1 on success, 0 on failure)

RawrEnc_EmitRet PROC FRAME
    push    rbp
    .pushreg rbp
    .setframe rbp, 0
    .endprolog

    mov     rbp, rsp
    sub     rsp, 20h

    test    rcx, rcx
    jz      @@err

    mov     byte ptr [rcx], 0C3h        ; opcode: ret

    mov     rax, 1                      ; return 1 byte written
    jmp     @@exit

@@err:
    xor     rax, rax

@@exit:
    mov     rsp, rbp
    pop     rbp
    ret

RawrEnc_EmitRet ENDP

END
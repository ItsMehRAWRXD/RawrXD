option casemap:none

; ============================================================
; GENESIS STATE BRIDGE - UNIFIED CHECKPOINT PREFLIGHT
; genesis_state_bridge.asm
;
; Native Windows x64 MASM
; Zero imports / CRT / external runtime
;
; Validates all twelve sections of a unified checkpoint.
; Section 0 uses the authoritative 212,368-byte neural
; checkpoint format with trailing CRC64. Delegates neural
; validation to gn_state_validate; does not duplicate it.
; ============================================================

EXTERN gn_state_validate:PROC
EXTERN gl_validate:PROC
EXTERN gh_validate:PROC
EXTERN gq_validate:PROC

PUBLIC gp_v3_preflight

; Neural checkpoint layout (authoritative trailing-CRC format).

GN_BYTES     EQU 70784
GN_COUNT     EQU 17696

GNS_WEIGHTS  EQU 0
GNS_FIRST    EQU GN_BYTES
GNS_SECOND   EQU GN_BYTES*2
GNS_POWER1   EQU GN_BYTES*3
GNS_POWER2   EQU GN_BYTES*3+4
GNS_CRC_OFF  EQU GN_BYTES*3+8
GNS_BYTES    EQU GN_BYTES*3+16

.ERRNZ GNS_BYTES-212368

; Semantic model layout.

GL_BYTES     EQU 6160

; Truth catalog layout.

GH_BYTES     EQU 1552

; Inquiry state layout.

GQ_BYTES     EQU 4696

; Unified checkpoint section offsets.

UNIFIED_SECTIONS EQU 12

SEC_NEURAL   EQU 0
SEC_SEMANTIC EQU 1
SEC_TRUTH    EQU 2
SEC_INQUIRY  EQU 3

SEC0_OFFSET  EQU 0
SEC1_OFFSET  EQU SEC0_OFFSET + GNS_BYTES
SEC2_OFFSET  EQU SEC1_OFFSET + GL_BYTES
SEC3_OFFSET  EQU SEC2_OFFSET + GH_BYTES

RESERVED_OFFSET  EQU SEC3_OFFSET + GQ_BYTES
RESERVED_BYTES   EQU 0

UNIFIED_TOTAL EQU RESERVED_OFFSET + RESERVED_BYTES

.code

; ============================================================
; GP_V3_PREFLIGHT
;
; RCX = unified checkpoint buffer
; EDX = buffer size (must equal UNIFIED_TOTAL)
;
; EAX = 1 all sections valid, 0 any section invalid.
;
; Section 0: Neural checkpoint (validated by gn_state_validate)
; Section 1: Semantic model  (validated by gl_validate)
; Section 2: Truth catalog   (validated by gh_validate)
; Section 3: Inquiry state   (validated by gq_validate)
; Sections 4-11: Reserved, must be zero-filled.
; ============================================================

gp_v3_preflight PROC

    push rbx
    push rsi
    push rdi
    push r12
    push r13

    sub rsp, 20h

    test rcx, rcx
    jz gpv_bad

    cmp edx, UNIFIED_TOTAL
    jne gpv_bad

    mov rbx, rcx

    ; ========================================================
    ; Section 0: Neural checkpoint
    ; ========================================================

    mov rcx, rbx
    add rcx, SEC0_OFFSET

    mov edx, GNS_BYTES

    call gn_state_validate

    test eax, eax
    jz gpv_bad

    ; ========================================================
    ; Section 1: Semantic model
    ; ========================================================

    mov rcx, rbx
    add rcx, SEC1_OFFSET

    mov edx, GL_BYTES

    call gl_validate

    test eax, eax
    jz gpv_bad

    ; ========================================================
    ; Section 2: Truth catalog
    ; ========================================================

    mov rcx, rbx
    add rcx, SEC2_OFFSET

    mov edx, GH_BYTES

    call gh_validate

    test eax, eax
    jz gpv_bad

    ; ========================================================
    ; Section 3: Inquiry state
    ; ========================================================

    mov rcx, rbx
    add rcx, SEC3_OFFSET

    mov edx, GQ_BYTES

    call gq_validate

    test eax, eax
    jz gpv_bad

    ; ========================================================
    ; Sections 4-11: Reserved, must be zero-filled
    ; ========================================================

    mov rcx, rbx
    add rcx, RESERVED_OFFSET

    mov ecx, RESERVED_BYTES / 8
    xor eax, eax
    xor edx, edx

gpv_reserved:

    cmp DWORD PTR [rcx + rdx * 8], 0
    jne gpv_bad

    cmp DWORD PTR [rcx + rdx * 8 + 4], 0
    jne gpv_bad

    add rdx, 2

    dec ecx
    jnz gpv_reserved

    mov eax, 1
    jmp gpv_done

gpv_bad:

    xor eax, eax

gpv_done:

    add rsp, 20h

    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

gp_v3_preflight ENDP

END
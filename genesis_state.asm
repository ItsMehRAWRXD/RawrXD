option casemap:none

; ============================================================
; GENESIS STATE - UNIFIED CHECKPOINT CODEC
; genesis_state.asm
;
; Native Windows x64 MASM
; Zero imports / CRT / external runtime
;
; Provides gp_selftest for checkpoint integrity acceptance.
; Delegates neural validation to gn_state_validate in
; genesis_adaptive.asm. Does not duplicate the neural
; validation algorithm.
; ============================================================

EXTERN gn_state_export:PROC
EXTERN gn_state_import:PROC
EXTERN gn_state_validate:PROC
EXTERN gn_state_crc:PROC
EXTERN gn_init:PROC
EXTERN gn_train:PROC
EXTERN gnct_equal:PROC

PUBLIC gp_selftest

; Unified checkpoint section layout (trailing-CRC format).
; Section 0: Neural checkpoint (212,368 bytes)
; Section 1-11: Reserved for semantic, truth, inquiry, etc.

GN_BYTES     EQU 70784
GN_COUNT     EQU 17696

GNS_WEIGHTS  EQU 0
GNS_FIRST    EQU GN_BYTES
GNS_SECOND   EQU GN_BYTES*2
GNS_POWER1   EQU GN_BYTES*3
GNS_POWER2   EQU GN_BYTES*3+4
GNS_STEPS    EQU GN_BYTES*3+8
GNS_CRC_OFF  EQU GN_BYTES*3+16
GNS_BYTES    EQU GN_BYTES*3+24

.ERRNZ GNS_BYTES-212376

UNIFIED_SECTIONS EQU 12

UNIFIED_NEURAL   EQU 0
UNIFIED_SEMANTIC EQU 1
UNIFIED_TRUTH    EQU 2
UNIFIED_INQUIRY  EQU 3

.data?

ALIGN 16

gp_state  db GNS_BYTES dup(?)
gp_state2 db GNS_BYTES dup(?)
gp_work   db GNS_BYTES dup(?)
gps_ckpt  dd ?

.code

; ============================================================
; GP_SELFTEST
;
; RCX = writable scratch buffer (at least 3 * GNS_BYTES)
;
; EAX:
;   0  all tests passed
;   1..10 failing stage
;  -1 invalid scratch argument
; ============================================================

gp_selftest PROC

    sub rsp, 28h

    mov rbx, rcx

    test rbx, rbx
    jz gps_bad

    ; Stage 1: Neural initialization and export

    mov ecx, 1234567
    mov edx, GNS_BYTES

    call gn_init

    cmp eax, 1
    jne gps_fail_init

    ; Export initial checkpoint

    lea rcx, [rbx + 0 * GNS_BYTES]   ; gp_state
    mov edx, GNS_BYTES

    call gn_state_export

    cmp eax, 1
    jne gps_fail_export

    ; Stage 2: Train and export again

    lea rcx, gps_text
    mov edx, gps_len

    movss xmm2, DWORD PTR [gps_lr]

    lea r9, gps_metrics

    call gn_train

    cmp eax, 1
    jne gps_fail2

    lea rcx, [rbx + 1 * GNS_BYTES]   ; gp_state2
    mov edx, GNS_BYTES

    call gn_state_export

    cmp eax, 1
    jne gps_fail2

    ; Stage 3: Learned-state change detection

    lea rcx, [rbx + 0 * GNS_BYTES]
    lea rdx, [rbx + 1 * GNS_BYTES]

    call gnct_equal

    test eax, eax
    jnz gps_fail3

    ; Stage 4: Import first checkpoint (restore pre-training state)

    lea rcx, [rbx + 0 * GNS_BYTES]
    mov edx, GNS_BYTES

    call gn_state_import

    cmp eax, 1
    jne gps_fail4

    ; Stage 5: Train again after restore

    lea rcx, gps_text
    mov edx, gps_len

    movss xmm2, DWORD PTR [gps_lr]

    lea r9, gps_metrics

    call gn_train

    cmp eax, 1
    jne gps_fail5

    ; Stage 6: Export after restore-train → should match state2

    lea rcx, [rbx + 2 * GNS_BYTES]   ; gp_work
    mov edx, GNS_BYTES

    call gn_state_export

    cmp eax, 1
    jne gps_fail61

    mov byte ptr [gps_ckpt], 61

    lea rcx, [rbx + 1 * GNS_BYTES]   ; gp_state2
    lea rdx, [rbx + 2 * GNS_BYTES]   ; gp_work

    call gnct_equal

    test eax, eax
    jnz gps_fail62

    mov byte ptr [gps_ckpt], 62

    ; Stage 7: Validate neural checkpoint structure

    lea rcx, [rbx + 1 * GNS_BYTES]
    mov edx, GNS_CRC_OFF

    call gn_state_validate

    cmp eax, 1
    jne gps_fail7

    ; Stage 8: Corruption rejection — flip a weight byte

    xor BYTE PTR [rbx + 1 * GNS_BYTES + GNS_WEIGHTS], 1

    lea rcx, [rbx + 1 * GNS_BYTES]
    mov edx, GNS_BYTES

    call gn_state_import

    test eax, eax
    jnz gps_fail8

    ; Stage 9: Restore the corrupted byte

    xor BYTE PTR [rbx + 1 * GNS_BYTES + GNS_WEIGHTS], 1

    ; Stage 10: Semantic corruption with valid CRC → rejected

    mov DWORD PTR [rbx + 1 * GNS_BYTES + GNS_SECOND], 0BF800000h

    lea rcx, [rbx + 1 * GNS_BYTES]

    call gn_state_crc

    mov QWORD PTR [rbx + 1 * GNS_BYTES + GNS_CRC_OFF], rax

    lea rcx, [rbx + 1 * GNS_BYTES]
    mov edx, GNS_BYTES

    call gn_state_import

    test eax, eax
    jnz gps_fail10

    xor eax, eax
    jmp gps_done

gps_fail_init:
    mov eax, 101
    jmp gps_done

gps_fail_export:
    mov eax, 102
    jmp gps_done

gps_fail2:
    mov eax, 2
    jmp gps_done

gps_fail3:
    mov eax, 3
    jmp gps_done

gps_fail4:
    mov eax, 4
    jmp gps_done

gps_fail5:
    mov eax, 5
    jmp gps_done

gps_fail61:
    mov eax, 61
    jmp gps_done

gps_fail62:
    mov eax, 62
    jmp gps_done

gps_fail7:
    mov eax, 7
    jmp gps_done

gps_fail8:
    mov eax, 8
    jmp gps_done

gps_fail10:
    mov eax, 10
    jmp gps_done

gps_bad:

    mov eax, -1

gps_done:

    add rsp, 28h
    ret

gp_selftest ENDP

.const

gps_text db "abcabcabcabcabcabc"
gps_len  EQU $-gps_text

gps_lr   REAL4 0.01

.data?

ALIGN 16

gps_metrics REAL4 4 dup(?)

END
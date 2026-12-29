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
EXTERN gp_measure:PROC
EXTERN gp_pack:PROC
EXTERN gp_validate:PROC
EXTERN gp_section:PROC
EXTERN gp_extract:PROC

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

; ============================================================
; GP_INPUT_SECTION - input to gp_pack
; ============================================================

GP_INPUT_SECTION STRUCT
    section_id      dd      ?
    flags           dd      ?
    data_ptr        dq      ?
    len             dq      ?
GP_INPUT_SECTION ENDS

GP_INPUT_SECTION_SIZE EQU SIZEOF GP_INPUT_SECTION

; ============================================================
; GP_SECTION_DESC - directory entry in packed checkpoint
; ============================================================

GP_SECTION_DESC STRUCT
    section_id      dd      ?
    flags           dd      ?
    pos             dq      ?
    len             dq      ?
GP_SECTION_DESC ENDS

GP_SECTION_DESC_SIZE EQU SIZEOF GP_SECTION_DESC

; ============================================================
; GP_SECTION_VIEW - output from gp_section
; ============================================================

GP_SECTION_VIEW STRUCT
    data_ptr        dq      ?
    len             dq      ?
GP_SECTION_VIEW ENDS

GP_SECTION_VIEW_SIZE EQU SIZEOF GP_SECTION_VIEW

; ============================================================
; GP_HEADER - header of packed checkpoint
; ============================================================

GP_HEADER STRUCT
    magic           dd      ?
    version         dd      ?
    section_count   dd      ?
    flags           dd      ?
    total_size      dq      ?
    reserved        dq      ?
GP_HEADER ENDS

GP_HEADER_SIZE EQU SIZEOF GP_HEADER

GP_MAGIC     EQU 31305047h       ; 'GP01' little-endian
GP_VERSION   EQU 1
GP_MAX_SECTIONS EQU 12
GP_ALIGN_MASK EQU 7              ; 8-byte alignment

.data?

ALIGN 16

gp_state  db GNS_BYTES dup(?)
gp_state2 db GNS_BYTES dup(?)
gp_work   db GNS_BYTES dup(?)
gps_ckpt  dd ?

.data

ALIGN 16

; Two test sections for codec selftest
gpc_test_sections GP_INPUT_SECTION <0,0,0,0>, <0,0,0,0>
gpc_test_data_a   db "ABC"
gpc_test_data_b   db "DEFGH"
gpc_buffer        db GNS_BYTES dup(?)
gpc_view          GP_SECTION_VIEW <0,0>
gpc_view2         GP_SECTION_VIEW <0,0>
gpc_total_size    dq 0

; Codec selftest diagnostics
gpc_diag_stage    dd 0
gpc_diag_reason   dd 0
gpc_diag_measure  dq 0
gpc_diag_pack     dq 0
gpc_diag_validate dq 0
gpc_diag_section  dq 0

; gn_train parameters for gp_selftest stages 2 and 5
gps_text  db "state training pattern"
gps_len   EQU $-gps_text
gps_lr    REAL4 0.01

.data?

ALIGN 16

gps_metrics REAL4 4 dup(?)

.code

; ============================================================
; gp_selftest - Test GP multi-section codec
; RCX = scratch buffer (at least 3 * GNS_BYTES)
; EAX = 0 all passed, nonzero failure stage
; ============================================================

gp_selftest PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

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

    ; Stage 6: Export after restore-train -> should match state2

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
    jz gps_fail62

    mov byte ptr [gps_ckpt], 62

    ; Stage 7: Validate neural checkpoint structure

    lea rcx, [rbx + 1 * GNS_BYTES]
    mov edx, GNS_CRC_OFF

    call gn_state_validate

    cmp eax, 1
    jne gps_fail7

    ; Stage 8: Corruption rejection -- flip a weight byte

    xor BYTE PTR [rbx + 1 * GNS_BYTES + GNS_WEIGHTS], 1

    lea rcx, [rbx + 1 * GNS_BYTES]
    mov edx, GNS_BYTES

    call gn_state_import

    test eax, eax
    jnz gps_fail8

    ; Stage 9: Restore the corrupted byte

    xor BYTE PTR [rbx + 1 * GNS_BYTES + GNS_WEIGHTS], 1

    ; Stage 10: Semantic corruption with valid CRC -> rejected

    mov DWORD PTR [rbx + 1 * GNS_BYTES + GNS_SECOND], 0BF800000h

    lea rcx, [rbx + 1 * GNS_BYTES]

    call gn_state_crc

    mov QWORD PTR [rbx + 1 * GNS_BYTES + GNS_CRC_OFF], rax

    lea rcx, [rbx + 1 * GNS_BYTES]
    mov edx, GNS_BYTES

    call gn_state_import

    test eax, eax
    jnz gps_fail10

    ; Stage 11: GP codec selftest
    mov rcx, rbx                        ; gp_scratch as full 3*GNS_BYTES buffer
    call gp_codec_selftest
    test eax, eax
    jne gps_fail11_diag

    xor eax, eax
    jmp gps_done

gps_fail11_diag:
    ; Propagate granular diagnostic exit code: 2000 + stage*10 + reason
    mov eax, DWORD PTR [gpc_diag_stage]
    add eax, 2000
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

    add rsp, 20h
    pop rbx
    ret

gp_selftest ENDP

; ============================================================
; gp_codec_selftest - Test GP multi-section codec
; RCX = scratch buffer (at least 3 * GNS_BYTES)
; EAX = 0 all passed, nonzero failure stage
; ============================================================

gp_codec_selftest PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    push    r15
    .pushreg r15
    sub     rsp, 38h
    .allocstack 38h
    .endprolog

    ; Initialize codec diagnostics
    xor     eax, eax
    mov     DWORD PTR [gpc_diag_stage], eax
    mov     DWORD PTR [gpc_diag_reason], eax

    mov rbx, rcx
    test rbx, rbx
    jz gpcs_fail

    ; Stage 1: Build test sections
    lea rdx, gpc_test_sections
    mov ecx, 2

    ; Section 0: "ABC" (3 bytes)
    mov DWORD PTR [rdx + GP_INPUT_SECTION.section_id], 0
    mov DWORD PTR [rdx + GP_INPUT_SECTION.flags], 0
    mov rax, OFFSET gpc_test_data_a
    mov QWORD PTR [rdx + GP_INPUT_SECTION.data_ptr], rax
    mov QWORD PTR [rdx + GP_INPUT_SECTION.len], 3

    ; Section 1: "DEFGH" (5 bytes)
    add rdx, GP_INPUT_SECTION_SIZE
    mov DWORD PTR [rdx + GP_INPUT_SECTION.section_id], 1
    mov DWORD PTR [rdx + GP_INPUT_SECTION.flags], 0
    mov rax, OFFSET gpc_test_data_b
    mov QWORD PTR [rdx + GP_INPUT_SECTION.data_ptr], rax
    mov QWORD PTR [rdx + GP_INPUT_SECTION.len], 5

    ; Stage 2: Measure
    lea rcx, gpc_test_sections
    mov edx, 2
    lea r8, gpc_total_size
    mov DWORD PTR [gpc_diag_stage], 1
    call gp_measure
    mov QWORD PTR [gpc_diag_measure], rax
    test eax, eax
    jz gpcs_fail1

    mov rax, [gpc_total_size]
    cmp rax, 104          ; 32 header + 2*24 desc + 3 + 5 + 8 crc = 104
    jne gpcs_fail1

    ; Stage 3: Pack
    lea rcx, gpc_buffer
    mov rdx, [gpc_total_size]
    lea r8, gpc_test_sections
    mov r9d, 2
    mov DWORD PTR [gpc_diag_stage], 2
    call gp_pack
    mov QWORD PTR [gpc_diag_pack], rax
    cmp eax, 1
    jne gpcs_fail2

    ; Stage 4: Validate
    lea rcx, gpc_buffer
    mov rdx, [gpc_total_size]
    mov DWORD PTR [gpc_diag_stage], 3
    call gp_validate
    mov QWORD PTR [gpc_diag_validate], rax
    test eax, eax
    jz gpcs_fail3

    ; Stage 5: Extract section 0
    lea rcx, gpc_buffer
    mov rdx, [gpc_total_size]
    mov r8d, 0
    lea r9, gpc_view
    mov DWORD PTR [gpc_diag_stage], 4
    call gp_section
    mov QWORD PTR [gpc_diag_section], rax
    test eax, eax
    jz gpcs_fail4

    mov rsi, [gpc_view.data_ptr]
    mov r8d, DWORD PTR [gpc_view + GP_SECTION_VIEW.len]
    cmp r8d, 3
    jne gpcs_fail5
    cmp DWORD PTR [rsi], 0434241h   ; "ABC"
    jne gpcs_fail5

    ; Stage 6: Extract section 1
    mov ebx, 1
    lea rcx, gpc_buffer
    mov rdx, [gpc_total_size]
    mov r8d, 1
    lea r9, gpc_view2
    mov DWORD PTR [gpc_diag_stage], 5
    call gp_section
    mov QWORD PTR [gpc_diag_section], rax
    test eax, eax
    jz gpcs_fail6

    mov rsi, [gpc_view2.data_ptr]
    mov r8d, DWORD PTR [gpc_view2 + GP_SECTION_VIEW.len]
    cmp r8d, 5
    jne gpcs_fail7
    cmp DWORD PTR [rsi], 047464544h ; "DEFG"
    jne gpcs_fail7
    cmp BYTE PTR [rsi + 4], 48h     ; 'H'
    jne gpcs_fail7

    ; Stage 7: Corruption rejection
    mov ebx, 7
    mov byte ptr [gpc_buffer], 0FFh         ; Corrupt magic field
    lea rcx, gpc_buffer
    mov rdx, [gpc_total_size]
    mov DWORD PTR [gpc_diag_stage], 6
    call gp_validate
    mov QWORD PTR [gpc_diag_validate], rax
    test eax, eax
    jnz gpcs_fail8

    ; Restore
    mov byte ptr [gpc_buffer], 47h         ; 'G' — restore magic

    ; Stage 8: Truncation rejection
    mov ebx, 8
    lea rcx, gpc_buffer
    mov edx, 1         ; Truncated to 1 byte — far below total_size
    mov DWORD PTR [gpc_diag_stage], 7
    call gp_validate
    mov QWORD PTR [gpc_diag_validate], rax
    test eax, eax
    jnz gpcs_fail9

    xor eax, eax
    jmp gpcs_done

gpcs_fail1: mov DWORD PTR [gpc_diag_reason], 1; mov eax, 1; jmp gpcs_done
gpcs_fail2: mov DWORD PTR [gpc_diag_reason], 2; mov eax, 2; jmp gpcs_done
gpcs_fail3: mov DWORD PTR [gpc_diag_reason], 3; mov eax, 3; jmp gpcs_done
gpcs_fail4: mov DWORD PTR [gpc_diag_reason], 4; mov eax, 4; jmp gpcs_done
gpcs_fail5: mov DWORD PTR [gpc_diag_reason], 5; mov eax, 5; jmp gpcs_done
gpcs_fail6: mov DWORD PTR [gpc_diag_reason], 6; mov eax, 6; jmp gpcs_done
gpcs_fail7: mov DWORD PTR [gpc_diag_reason], 7; mov eax, 7; jmp gpcs_done
gpcs_fail8: mov DWORD PTR [gpc_diag_reason], 8; mov eax, 8; jmp gpcs_done
gpcs_fail9: mov DWORD PTR [gpc_diag_reason], 9; mov eax, 9; jmp gpcs_done

gpcs_fail:
    mov eax, -1

gpcs_done:
    add     rsp, 38h
    pop     r15
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
gp_codec_selftest ENDP

; gp_selftest and gp_codec_selftest exercise the canonical gp_* codec
; (genesis_gp_codec.asm). Duplicate implementations removed from this module.

END

END

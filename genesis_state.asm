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
PUBLIC gp_measure
PUBLIC gp_pack
PUBLIC gp_validate
PUBLIC gp_section
PUBLIC gp_extract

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

; ============================================================
; gp_measure - compute packed container size
;   RCX = pInputSections (GP_INPUT_SECTION*)
;   RDX = sectionCount   (DWORD)
;   R8  = pOutTotalBytes   (QWORD*)
; Returns: EAX = 1 on success, 0 on failure
; ============================================================

gp_measure PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    .endprolog

    xor     eax, eax
    test    rcx, rcx
    jz      gp_measure_done
    test    r8, r8
    jz      gp_measure_done
    cmp     edx, GP_MAX_SECTIONS
    ja      gp_measure_done

    mov     rsi, rcx
    mov     r12d, edx
    mov     r13, r8

    ; base offset = header + section descriptors (running offset)
    mov     rax, r12
    imul    rax, GP_SECTION_DESC_SIZE
    jc      gp_measure_done
    add     rax, GP_HEADER_SIZE
    jc      gp_measure_done

    xor     ebx, ebx
gp_measure_loop:
    cmp     ebx, r12d
    jae     gp_measure_store

    ; Get section length from descriptor
    mov     rdx, rbx
    imul    rdx, GP_INPUT_SECTION_SIZE
    lea     rdx, [rsi + rdx]
    mov     r9d, DWORD PTR [rdx + GP_INPUT_SECTION.len]
    test    r9d, r9d
    jz      gp_measure_next

    ; Get data pointer
    mov     r10, [rdx + GP_INPUT_SECTION.data_ptr]
    test    r10, r10
    jz      gp_measure_done

    ; Align running offset to 8 bytes
    mov     rcx, rax
    add     rcx, GP_ALIGN_MASK
    and     rcx, not GP_ALIGN_MASK
    mov     rax, rcx

    ; Add section length to running offset
    add     rax, r9
    jc      gp_measure_done

gp_measure_next:
    inc     ebx
    jmp gp_measure_loop

gp_measure_store:
    ; Align running offset to 8 bytes before CRC trailer
    mov     rcx, rax
    add     rcx, GP_ALIGN_MASK
    and     rcx, not GP_ALIGN_MASK
    mov     rax, rcx

    ; Add 8-byte CRC trailer
    add     rax, 8
    jc      gp_measure_done

    mov     [r13], rax
    mov     eax, 1

gp_measure_done:
    pop     r13
    pop     r12
    pop     rsi
    pop     rbx
    ret
gp_measure ENDP

; ============================================================
; gp_pack - serialize sections into buffer
;   RCX  = pDstBuf        (void*)
;   RDX  = dstCapacity    (QWORD)
;   R8   = pInputSections (const GP_INPUT_SECTION*)
;   R9D  = sectionCount   (DWORD)
; Returns: EAX = 1 on success, 0 on failure
; ============================================================

GP_PACK_PUSHES      EQU 7
GP_PACK_LOCAL_BYTES EQU 30h
GP_PACK_FRAME_DELTA EQU GP_PACK_PUSHES*8+GP_PACK_LOCAL_BYTES

GP_PACK_ARG5_OFF EQU GP_PACK_FRAME_DELTA+28h
GP_PACK_ARG6_OFF EQU GP_PACK_FRAME_DELTA+30h

.ERRNZ (GP_PACK_FRAME_DELTA-68h)
.ERRNZ ((GP_PACK_FRAME_DELTA AND 0Fh)-8)
.ERRNZ (GP_PACK_ARG5_OFF-90h)
.ERRNZ (GP_PACK_ARG6_OFF-98h)

gp_pack PROC FRAME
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
    push    r14
    .pushreg r14
    push    r15
    .pushreg r15
    sub     rsp, GP_PACK_LOCAL_BYTES
    .allocstack GP_PACK_LOCAL_BYTES
    .endprolog

    xor     eax, eax
    test    rcx, rcx
    jz      gp_pack_done
    test    r8, r8
    jz      gp_pack_done
    cmp     r9d, GP_MAX_SECTIONS
    ja      gp_pack_done

    mov     r12, rcx                        ; pDstBuf
    mov     r13, rdx                        ; dstCapacity
    mov     r14, r8                         ; pInputSections
    mov     r15d, r9d                       ; sectionCount

    ; Measure required buffer size
    mov     rcx, r14
    mov     edx, r15d
    lea     r8, [rsp + 20h]
    call    gp_measure
    test    eax, eax
    jz      gp_pack_done

    mov     rax, [rsp + 20h]                ; totalRequired
    cmp     r13, rax
    jb      gp_pack_done

    ; Zero header + section directory
    mov     rcx, r15
    imul    rcx, GP_SECTION_DESC_SIZE
    add     rcx, GP_HEADER_SIZE
    mov     rdi, r12
    xor     eax, eax
    cld
    rep     stosb

    ; Write GP_HEADER
    mov     dword ptr [r12 + GP_HEADER.magic], GP_MAGIC
    mov     dword ptr [r12 + GP_HEADER.version], GP_VERSION
    mov     dword ptr [r12 + GP_HEADER.section_count], r15d
    mov     dword ptr [r12 + GP_HEADER.flags], 0
    mov     rcx, [rsp + 20h]
    mov     [r12 + GP_HEADER.total_size], rcx
    mov     qword ptr [r12 + GP_HEADER.reserved], 0

    ; Cursor for next payload byte
    mov     rbx, r15
    imul    rbx, GP_SECTION_DESC_SIZE
    add     rbx, GP_HEADER_SIZE           ; RBX = running payload offset

    xor     r11d, r11d                    ; section index i = 0
gp_pack_loop:
    cmp     r11d, r15d
    jae     gp_pack_ok

    ; Align destination to 8 bytes
    add     rbx, GP_ALIGN_MASK
    jc      gp_pack_done
    and     rbx, not GP_ALIGN_MASK

    ; Source descriptor pointer
    mov     rax, r11
    imul    rax, GP_SECTION_DESC_SIZE
    lea     r8, [r14 + rax]

    ; Destination descriptor pointer
    mov     rax, r11
    imul    rax, GP_SECTION_DESC_SIZE
    add     rax, GP_HEADER_SIZE
    lea     r9, [r12 + rax]

    ; Copy section_id, flags
    mov     eax, [r8 + GP_INPUT_SECTION.section_id]
    mov     [r9 + GP_SECTION_DESC.section_id], eax
    mov     eax, [r8 + GP_INPUT_SECTION.flags]
    mov     [r9 + GP_SECTION_DESC.flags], eax
    mov     qword ptr [r9 + GP_SECTION_DESC.pos], rbx
    mov     r10, [r8 + GP_INPUT_SECTION.len]
    mov     qword ptr [r9 + GP_SECTION_DESC.len], r10

    ; Verify offset + length <= total_size
    mov     rcx, [rsp + 20h]
    cmp     rbx, rcx
    ja      gp_pack_done
    sub     rcx, rbx
    cmp     r10, rcx
    ja      gp_pack_done

    ; Copy payload bytes if length > 0
    test    r10, r10
    jz      gp_pack_advance

    mov     rax, r11                        ; save index before rep movsb clobbers RCX
    mov     r11, [r8 + GP_INPUT_SECTION.data_ptr]
    test    r11, r11
    jz      gp_pack_done

    lea     rdi, [r12 + rbx]
    mov     rsi, r11
    mov     rcx, r10
    cld
    rep     movsb

    mov     r11, rax                        ; restore index

gp_pack_advance:
    add     rbx, r10
    jc      gp_pack_done
    inc     r11d
    jmp gp_pack_loop

gp_pack_ok:
    mov     eax, 1

gp_pack_done:
    add     rsp, GP_PACK_LOCAL_BYTES
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
gp_pack ENDP

; ============================================================
; gp_validate - verify container integrity
;   RCX  = pContainer    (const void*)
;   RDX  = containerSize (QWORD)
; Returns: EAX = 1 if valid, 0 otherwise
; ============================================================

gp_validate PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    push    r14
    .pushreg r14
    .endprolog

    xor     eax, eax
    test    rcx, rcx
    jz      gpv_done
    cmp     rdx, GP_HEADER_SIZE
    jb      gpv_done

    mov     rsi, rcx
    mov     r12, rdx

    ; Check magic, version, reserved, total_size
    cmp     dword ptr [rsi + GP_HEADER.magic], GP_MAGIC
    jne     gpv_done
    cmp     dword ptr [rsi + GP_HEADER.version], GP_VERSION
    jne     gpv_done
    cmp     qword ptr [rsi + GP_HEADER.reserved], 0
    jne     gpv_done

    mov     eax, [rsi + GP_HEADER.section_count]
    cmp     eax, GP_MAX_SECTIONS
    ja      gpv_done

    mov     r13, [rsi + GP_HEADER.total_size]
    cmp     r13, r12
    ja      gpv_done

    ; Compute dataStart = header + section_count * descriptor
    imul    rax, GP_SECTION_DESC_SIZE
    jc      gpv_done
    add     rax, GP_HEADER_SIZE          ; rax = dataStart
    jc      gpv_done
    cmp     rax, r13
    ja      gpv_done

    mov     r8d, [rsi + GP_HEADER.section_count]  ; reload section count for loop
    xor     ebx, ebx                      ; section index

gpv_loop:
    cmp     ebx, r8d
    jae     gpv_ok

    mov     rax, rbx
    imul    rax, GP_SECTION_DESC_SIZE
    lea     r9, [rsi + rax + GP_HEADER_SIZE]

    mov     rax, [r9 + GP_SECTION_DESC.pos]
    mov     rdx, [r9 + GP_SECTION_DESC.len]

    cmp     rax, r12                      ; pos < containerSize
    jae     gpv_done
    cmp     rax, r13                      ; pos < total_size
    jae     gpv_done
    mov     rcx, r13
    sub     rcx, rax
    cmp     rdx, rcx
    ja      gpv_done

    inc     ebx
    jmp gpv_loop

gpv_ok:
    mov     eax, 1

gpv_done:
    pop     r14
    pop     r13
    pop     r12
    pop     rsi
    pop     rbx
    ret
gp_validate ENDP

; ============================================================
; gp_section - locate section by ID
;   RCX  = pContainer    (const void*)
;   RDX  = containerSize (QWORD)
;   R8D  = sectionId     (DWORD)
;   R9   = pOutView      (GP_SECTION_VIEW*)
; Returns: EAX = 1 if found, 0 otherwise
; ============================================================

gp_section PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    push    r14
    .pushreg r14
    sub     rsp, 20h
    .allocstack 20h
    .endprolog

    test    r9, r9
    jz      gp_section_done

    mov     qword ptr [r9 + GP_SECTION_VIEW.data_ptr], 0
    mov     qword ptr [r9 + GP_SECTION_VIEW.len], 0

    mov     rsi, rcx
    mov     r12, rdx
    mov     r14d, r8d
    mov     r13, r9

    ; Validate container first
    call    gp_validate
    test    eax, eax
    jz      gp_section_done

    mov     r8d, [rsi + GP_HEADER.section_count]
    mov     r10, [rsi + GP_HEADER.total_size]
    xor     ebx, ebx

gpv_scan:
    cmp     ebx, r8d
    jae     gp_section_done

    mov     rax, rbx
    imul    rax, GP_SECTION_DESC_SIZE
    lea     r9, [rsi + rax + GP_HEADER_SIZE]

    cmp     dword ptr [r9 + GP_SECTION_DESC.section_id], r14d
    je      gpv_found

    inc     ebx
    jmp gpv_scan

gpv_found:
    mov     rax, [r9 + GP_SECTION_DESC.pos]
    mov     rdx, [r9 + GP_SECTION_DESC.len]

    cmp     rax, r12                      ; pos < containerSize
    jae     gp_section_done
    cmp     rax, r10                      ; pos < totalSize
    jae     gp_section_done
    mov     rcx, r10
    sub     rcx, rax
    cmp     rdx, rcx
    ja      gp_section_done

    lea     rcx, [rsi + rax]
    mov     [r13 + GP_SECTION_VIEW.data_ptr], rcx
    mov     [r13 + GP_SECTION_VIEW.len], rdx
    mov     eax, 1

gp_section_done:
    add rsp, 20h
    pop     r14
    pop     r13
    pop     r12
    pop     rsi
    pop     rbx
    ret
gp_section ENDP

; ============================================================
; gp_extract - copy section payload out
;   RCX        = pContainer    (const void*)
;   RDX        = containerSize (QWORD)
;   R8D        = sectionId     (DWORD)
;   R9         = pDstBuf       (void*)
;   Stack+0    = dstCapacity   (QWORD, 5th arg)
;   Stack+8    = pOutBytes     (QWORD, 6th arg)
; Returns: EAX = 1 on success, 0 on failure
;
; Prologue: 5 register pushes (40 bytes) + sub rsp, 50h (80 bytes)
;           = 120 bytes (78h) total displacement.
; Arg 5 at [entry_rsp + 28h] => [rsp + 78h + 28h] = [rsp + 0A0h]
; Arg 6 at [entry_rsp + 30h] => [rsp + 78h + 30h] = [rsp + 0A8h]
; ============================================================

GP_SAVED_REGS   EQU 5
GP_LOCAL_BYTES  EQU 50h
GP_FRAME_DELTA  EQU GP_SAVED_REGS * 8 + GP_LOCAL_BYTES   ; 40 + 80 = 120 = 78h
GP_ARG5_OFF     EQU GP_FRAME_DELTA + 28h                ; 0A0h
GP_ARG6_OFF     EQU GP_FRAME_DELTA + 30h                ; 0A8h

.ERRNZ GP_FRAME_DELTA - 78h
.ERRNZ GP_ARG5_OFF - 0A0h
.ERRNZ GP_ARG6_OFF - 0A8h
.ERRNZ (GP_FRAME_DELTA AND 0Fh) - 8

gp_extract PROC FRAME
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    push    r14
    .pushreg r14
    sub     rsp, 50h
    .allocstack 50h
    .endprolog

    ; Stack layout (rsp = entry_rsp - 40 - 80 = entry_rsp - 120 = entry_rsp - 78h):
    ; [rsp+00h]-[rsp+1Fh]: shadow space (for calls)
    ; [rsp+20h]: dstCapacity local (QWORD)
    ; [rsp+28h]: pOutBytes local (QWORD)
    ; [rsp+30h]-[rsp+37h]: view.data_ptr (QWORD)
    ; [rsp+38h]-[rsp+3Fh]: view.len (QWORD)
    ; [rsp+40h]-[rsp+4Fh]: spare
    ; [rsp+50h]-[rsp+57h]: r14 (saved)
    ; [rsp+58h]-[rsp+5Fh]: r13 (saved)
    ; [rsp+60h]-[rsp+67h]: r12 (saved)
    ; [rsp+68h]-[rsp+6Fh]: rdi (saved)
    ; [rsp+70h]-[rsp+77h]: rsi (saved)
    ;
    ; Args at entry:
    ;   arg5 (dstCapacity): entry_rsp+28h = rsp+78h+28h = [rsp+0A0h] (= GP_ARG5_OFF)
    ;   arg6 (pOutBytes):   entry_rsp+30h = rsp+78h+30h = [rsp+0A8h] (= GP_ARG6_OFF)

    xor     eax, eax
    test    r9, r9
    jz      ge_done

    mov     r12, r9                         ; r12 = pDstBuf (non-volatile)

    mov     rax, [rsp + GP_ARG5_OFF]                ; arg5 = dstCapacity
    mov     [rsp + 20h], rax                ; save in local slot

    mov     rax, [rsp + GP_ARG6_OFF]                ; arg6 = pOutBytes
    mov     [rsp + 28h], rax                ; save in local slot

    test    qword ptr [rsp + 28h], 0        ; pOutBytes == 0?
    jz      ge_check_dst
    mov     rax, [rsp + 28h]
    mov     qword ptr [rax], 0              ; *pOutBytes = 0

ge_check_dst:
    test    r12, r12
    jz      ge_done

    ; Zero local GP_SECTION_VIEW at [rsp+30h..3Fh]
    mov     qword ptr [rsp + 30h], 0
    mov     qword ptr [rsp + 38h], 0

    lea     r9, [rsp + 30h]
    call    gp_section
    test    eax, eax
    jz      ge_done

    mov     rsi, [rsp + 30h]                ; view.data_ptr
    mov     r8,  [rsp + 38h]                ; view.len
    mov     rax, [rsp + 20h]                ; dstCapacity

    cmp     rax, r8
    jb      ge_done

    test    r8, r8
    jz      ge_ok

    test    rsi, rsi
    jz      ge_done

    mov     rdi, r12
    mov     rcx, r8
    cld
    rep     movsb

ge_ok:
    mov     rax, [rsp + 28h]                ; pOutBytes
    test    rax, rax
    jz      ge_done_ok
    mov     [rax], r8

ge_done_ok:
    mov     eax, 1
    jmp ge_done

ge_done:
    xor     eax, eax

    add     rsp, 50h
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    ret
gp_extract ENDP

END

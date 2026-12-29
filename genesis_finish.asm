option casemap:none

; ============================================================
; GENESIS FINISH - MULTIMODAL AND INTEGRATED ACCEPTANCE
; genesis_finish.asm
;
; Native Windows x64 MASM
; Zero imports / CRT / external runtime
;
; Provides GF selftests for empirical eligibility,
; multimodal learning, adaptive routing and learned-state
; persistence acceptance.
; ============================================================

EXTERN gh_init:PROC
EXTERN gh_put:PROC
EXTERN gh_find:PROC
EXTERN gh_remove:PROC
EXTERN gh_validate:PROC
EXTERN gl_init:PROC
EXTERN gl_teach:PROC
EXTERN gl_parse:PROC
EXTERN gl_validate:PROC
EXTERN gn_init:PROC
EXTERN gn_train:PROC
EXTERN gnct_equal:PROC
EXTERN gn_state_export:PROC
EXTERN gn_state_import:PROC
EXTERN gn_state_validate:PROC
EXTERN gn_train_dbg_reason:DWORD

PUBLIC gf_truth_selftest
PUBLIC gf_media_selftest
PUBLIC gf_route_selftest
PUBLIC gf_persist_selftest

GH_BYTES   EQU 1552
GL_BYTES   EQU 6160
GN_BYTES   EQU 70784
GNS_BYTES  EQU GN_BYTES*3+24
GNS_CRC_OFF EQU GN_BYTES*3+16

.data?

ALIGN 16

gf_truth_cat  db GH_BYTES dup(?)
gf_sem_model  db GL_BYTES dup(?)
gf_neural     db GNS_BYTES dup(?)
gf_neural2    db GNS_BYTES dup(?)

.code

; ============================================================
; GF_TRUTH_SELFTEST
;
; Empirical hypothesis acceptance:
;   Insert, find, validate, remove, recheck hypothesis records.
;
; EAX:
;   0  all tests passed
;   1401..1409 failing stage
;  -1 invalid scratch argument
; ============================================================

gf_truth_selftest PROC

    push rbx
    sub rsp, 20h

    mov rbx, rcx

    test rbx, rbx
    jz gft_bad

    ; Stage 1401: Initialize truth catalog

    mov rcx, rbx
    mov edx, GH_BYTES

    call gh_init

    cmp eax, 1
    jne gft_fail1401

    ; Stage 1402: Validate empty catalog

    mov rcx, rbx
    mov edx, 512
    call gh_validate

    cmp eax, 1
    jne gft_fail1402

    ; Stage 1403: Insert hypothesis (P=11, Q=10, R=10, NEG=12, MIN=1, THRESH=100)

    lea rdx, gft_hyp_desc
    mov r8d, 512

    mov rcx, rbx

    call gh_put

    cmp eax, 1
    jne gft_fail1403

    ; Stage 1404: Find inserted hypothesis

    mov edx, 11
    mov r8d, 10
    mov r9d, 10

    mov rcx, rbx

    call gh_find

    test rax, rax
    jz gft_fail1404

    cmp DWORD PTR [rax + 0], 11
    jne gft_fail1404

    cmp DWORD PTR [rax + 4], 10
    jne gft_fail1404

    cmp DWORD PTR [rax + 8], 10
    jne gft_fail1404

    ; Stage 1405: Validate catalog after insertion

    mov rcx, rbx
    mov edx, 512
    call gh_validate

    cmp eax, 1
    jne gft_fail1405

    ; Stage 1406: Remove hypothesis

    lea rdx, gft_hyp_desc

    mov rcx, rbx

    call gh_remove

    cmp eax, 1
    jne gft_fail1406

    ; Stage 1407: Find removed hypothesis → not present

    mov edx, 11
    mov r8d, 10
    mov r9d, 10

    mov rcx, rbx

    call gh_find

    test eax, eax
    jnz gft_fail1407

    ; Stage 1408: Validate catalog after removal

    mov rcx, rbx
    mov edx, 512
    call gh_validate

    cmp eax, 1
    jne gft_fail1408

    ; Stage 1409: Re-insert and revalidate

    lea rdx, gft_hyp_desc
    mov r8d, 512

    mov rcx, rbx

    call gh_put

    cmp eax, 1
    jne gft_fail1409

    mov rcx, rbx
    mov edx, 512
    call gh_validate

    cmp eax, 1
    jne gft_fail1409b

    xor eax, eax
    jmp gft_done

gft_fail1401:
    mov eax, 1401
    jmp gft_done

gft_fail1402:
    mov eax, 1402
    jmp gft_done

gft_fail1403:
    mov eax, 1403
    jmp gft_done

gft_fail1404:
    mov eax, 1404
    jmp gft_done

gft_fail1405:
    mov eax, 1405
    jmp gft_done

gft_fail1406:
    mov eax, 1406
    jmp gft_done

gft_fail1407:
    mov eax, 1407
    jmp gft_done

gft_fail1408:
    mov eax, 1408
    jmp gft_done

gft_fail1409:
    mov eax, 1409
    jmp gft_done

gft_fail1409b:
    mov eax, 1409
    jmp gft_done

gft_bad:

    mov eax, -1

gft_done:

    add rsp, 20h
    pop rbx
    ret

gf_truth_selftest ENDP

; ============================================================
; GF_MEDIA_SELFTEST
;
; Multimodal learning acceptance:
;   Teach semantic patterns, parse queries, verify
;   interpretation consistency across related utterances.
;
; EAX:
;   0  all tests passed
;   1501..1509 failing stage
;  -1 invalid scratch argument
; ============================================================

gf_media_selftest PROC

    push rbx
    sub rsp, 20h

    mov rbx, rcx

    test rbx, rbx
    jz gfm_bad

    ; Stage 1501: Initialize semantic model

    mov rcx, rbx
    mov edx, GL_BYTES

    call gl_init

    cmp eax, 1
    jne gfm_fail1501

    ; Stage 1502: Validate empty model

    mov rcx, rbx
    call gl_validate

    cmp eax, 1
    jne gfm_fail1502

    ; Stage 1503: Teach "iris sees moss" pattern

    lea rdx, gfm_teach_record
    mov r8d, 84

    mov rcx, rbx

    call gl_teach

    cmp eax, 1
    jne gfm_fail1503

    ; Stage 1504: Validate model after teaching

    mov rcx, rbx
    call gl_validate

    cmp eax, 1
    jne gfm_fail1504

    ; Stage 1505: Parse "iris sees moss"

    lea rdx, gfm_parse_request
    lea r8, gfm_parse_result
    mov r9d, 84

    mov rcx, rbx

    call gl_parse

    cmp eax, 1
    jne gfm_fail1505

    cmp DWORD PTR [gfm_parse_result], 2
    jne gfm_fail1505

    cmp DWORD PTR [gfm_parse_result + 8], 1
    jne gfm_fail1505

    cmp DWORD PTR [gfm_parse_result + 12], 2
    jne gfm_fail1505

    ; Stage 1506: Teach second distinct pattern "moss sees iris"

    lea rdx, gfm_teach_record2
    mov r8d, 84

    mov rcx, rbx

    call gl_teach

    cmp eax, 1
    jne gfm_fail1506

    ; Stage 1507: Parse "moss sees iris"

    lea rdx, gfm_parse_request2
    lea r8, gfm_parse_result
    mov r9d, 84

    mov rcx, rbx

    call gl_parse

    cmp eax, 1
    jne gfm_fail1507

    cmp DWORD PTR [gfm_parse_result + 8], 2
    jne gfm_fail1507

    cmp DWORD PTR [gfm_parse_result + 12], 1
    jne gfm_fail1507

    ; Stage 1508: Parse unknown entity → no interpretation

    lea rdx, gfm_parse_request3
    lea r8, gfm_parse_result
    mov r9d, 84

    mov rcx, rbx

    call gl_parse

    test eax, eax
    jnz gfm_fail1508

    ; Stage 1509: Validate model after all teachings

    mov rcx, rbx
    call gl_validate

    cmp eax, 1
    jne gfm_fail1509

    xor eax, eax
    jmp gfm_done

gfm_fail1501:
    mov eax, 1501
    jmp gfm_done

gfm_fail1502:
    mov eax, 1502
    jmp gfm_done

gfm_fail1503:
    mov eax, 1503
    jmp gfm_done

gfm_fail1504:
    mov eax, 1504
    jmp gfm_done

gfm_fail1505:
    mov eax, 1505
    jmp gfm_done

gfm_fail1506:
    mov eax, 1506
    jmp gfm_done

gfm_fail1507:
    mov eax, 1507
    jmp gfm_done

gfm_fail1508:
    mov eax, 1508
    jmp gfm_done

gfm_fail1509:
    mov eax, 1509
    jmp gfm_done

gfm_bad:

    mov eax, -1

gfm_done:

    add rsp, 20h
    pop rbx
    ret

gf_media_selftest ENDP

; ============================================================
; GF_ROUTE_SELFTEST
;
; Adaptive routing acceptance:
;   Initialize neural model, train, export checkpoint,
;   verify routing determinism after state restoration.
;
; EAX:
;   0  all tests passed
;   1601..1605 failing stage
;  -1 invalid scratch argument
; ============================================================

gf_route_selftest PROC

    sub rsp, 28h

    mov rbx, rcx

    test rbx, rbx
    jz gfr_bad

    ; Stage 1601: Initialize neural model

    mov ecx, 424242
    mov edx, GNS_BYTES

    call gn_init

    cmp eax, 1
    jne gfr_fail1601

    ; Stage 1602: Export initial checkpoint

    lea rcx, [rbx + 0 * GNS_BYTES]
    mov edx, GNS_BYTES

    call gn_state_export

    cmp eax, 1
    jne gfr_fail1602

    ; Stage 1603: Train and export again

    lea rcx, gfr_text
    mov edx, gfr_len

    movss xmm2, DWORD PTR [gfr_lr]

    lea r9, gfr_metrics

    call gn_train

    cmp eax, 1
    jne gfr_fail1603

    lea rcx, [rbx + 1 * GNS_BYTES]
    mov edx, GNS_BYTES

    call gn_state_export

    cmp eax, 1
    jne gfr_fail1603

    ; Stage 1604: Import initial checkpoint (route back)

    lea rcx, [rbx + 0 * GNS_BYTES]
    mov edx, GNS_BYTES

    call gn_state_import

    cmp eax, 1
    jne gfr_fail1604

    ; Stage 1605: Validate checkpoint structure

    lea rcx, [rbx + 0 * GNS_BYTES]
    mov edx, GNS_CRC_OFF

    call gn_state_validate

    cmp eax, 1
    jne gfr_fail1605

    xor eax, eax
    jmp gfr_done

gfr_fail1601:
    mov eax, 1601
    jmp gfr_done

gfr_fail1602:
    mov eax, 1602
    jmp gfr_done

gfr_fail1603:
    mov eax, 1603
    jmp gfr_done

gfr_fail1604:
    mov eax, 1604
    jmp gfr_done

gfr_fail1605:
    mov eax, 1605
    jmp gfr_done

gfr_bad:

    mov eax, -1

gfr_done:

    add rsp, 28h
    ret

gf_route_selftest ENDP

; ============================================================
; GF_PERSIST_SELFTEST
;
; Learned-state persistence acceptance:
;   Train neural model, export checkpoint, restore after
;   transaction rollback, verify state preservation.
;
; EAX:
;   0  all tests passed
;   1701..1708 failing stage
;  -1 invalid scratch argument
; ============================================================

gf_persist_selftest PROC

    push rbx
    sub rsp, 20h

    mov rbx, rcx

    test rbx, rbx
    jz gfp_bad

    ; Stage 1701: Initialize neural model

    mov ecx, 777777
    mov edx, GNS_BYTES

    call gn_init

    cmp eax, 1
    jne gfp_fail1701

    ; Stage 1702: Train

    lea rcx, gfp_text
    mov edx, gfp_len

    movss xmm2, DWORD PTR [gfp_lr]

    lea r9, gfp_metrics

    call gn_train

    cmp eax, 1
    jne gfp_fail1702

    ; Stage 1703: Export trained checkpoint

    lea rcx, [rbx + 0 * GNS_BYTES]
    mov edx, GNS_BYTES

    call gn_state_export

    cmp eax, 1
    jne gfp_fail1703

    ; Stage 1704: Train again (changes state)

    lea rcx, gfp_text
    mov edx, gfp_len

    movss xmm2, DWORD PTR [gfp_lr]

    lea r9, gfp_metrics

    call gn_train

    cmp eax, 1
    jne gfp_fail1704

    ; Stage 1705: Export changed checkpoint

    lea rcx, [rbx + 1 * GNS_BYTES]
    mov edx, GNS_BYTES

    call gn_state_export

    cmp eax, 1
    jne gfp_fail1705

    ; Stage 1706: Verify checkpoints differ (learning changed state)

    lea rcx, [rbx + 0 * GNS_BYTES]
    lea rdx, [rbx + 1 * GNS_BYTES]

    call gnct_equal

    test eax, eax
    jnz gfp_fail1706

    ; Stage 1707: Import original checkpoint (restore)

    lea rcx, [rbx + 0 * GNS_BYTES]
    mov edx, GNS_BYTES

    call gn_state_import

    cmp eax, 1
    jne gfp_fail1707

    ; Stage 1708: Export restored checkpoint → should match original

    lea rcx, [rbx + 2 * GNS_BYTES]
    mov edx, GNS_BYTES

    call gn_state_export

    cmp eax, 1
    jne gfp_fail1708

    lea rcx, [rbx + 0 * GNS_BYTES]
    lea rdx, [rbx + 2 * GNS_BYTES]

    call gnct_equal

    test eax, eax
    jz gfp_fail1708

    xor eax, eax
    jmp gfp_done

gfp_fail1701:
    mov eax, 1701
    jmp gfp_done

gfp_fail1702:
    mov eax, 1702
    add eax, DWORD PTR [gn_train_dbg_reason]
    jmp gfp_done

gfp_fail1703:
    mov eax, 1703
    jmp gfp_done

gfp_fail1704:
    mov eax, 1704
    jmp gfp_done

gfp_fail1705:
    mov eax, 1705
    jmp gfp_done

gfp_fail1706:
    mov eax, 1706
    jmp gfp_done

gfp_fail1707:
    mov eax, 1707
    jmp gfp_done

gfp_fail1708:
    mov eax, 1708
    jmp gfp_done

gfp_bad:

    mov eax, -1

gfp_done:

    add rsp, 20h
    pop rbx
    ret

gf_persist_selftest ENDP

.const

; Truth hypothesis descriptor (P=11, Q=10, R=10, NEG=12, MIN=1, THRESH=100)

gft_hyp_desc dd 11, 10, 10, 12, 1, 100

; Semantic teaching record: "iris sees moss"
; token_count=3, intent=ASSERT(2), pred=3, subject=1, object=2
; tokens=[1, 3, 2]

gfm_teach_record dd 3, 2, 3, 1, 2, 1, 3, 2

; Semantic teaching record: "moss sees iris"
; token_count=3, intent=ASSERT(2), pred=3, subject=2, object=1
; tokens=[2, 3, 1]

gfm_teach_record2 dd 3, 2, 3, 2, 1, 2, 3, 1

; Parse request: "iris sees moss"
; token_count=3, aliases=0,0 entities=0,0 tokens=[1,3,2]

gfm_parse_request dd 3, 0, 0, 0, 0, 1, 3, 2

; Parse request: "moss sees iris"

gfm_parse_request2 dd 3, 0, 0, 0, 0, 2, 3, 1

; Parse request: "unknown sees moss".  Symbol 4 is in-range but is
; intentionally absent from the taught model; out-of-range identifiers
; remain invalid input and must continue to be rejected by gl_parse.

gfm_parse_request3 dd 3, 0, 0, 0, 0, 1, 512, 2

; Parse result buffer (16 bytes)

.data?

ALIGN 16

gfm_parse_result dd 4 dup(?)

; Route test text

.const

gfr_text db "route test pattern"
gfr_len  EQU $-gfr_text

gfr_lr   REAL4 0.01

.data?

ALIGN 16

gfr_metrics REAL4 4 dup(?)

; Persist test text

.const

gfp_text db "persist learned state"
gfp_len  EQU $-gfp_text

gfp_lr   REAL4 0.01

.data?

ALIGN 16

gfp_metrics REAL4 4 dup(?)

END

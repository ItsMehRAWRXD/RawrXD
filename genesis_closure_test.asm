option casemap:none

EXTERN ga_selftest:PROC
EXTERN genesis_intelligence_selftest:PROC
EXTERN gn_state_selftest:PROC
EXTERN gn_crc64_selftest:PROC
EXTERN gl_selftest:PROC
EXTERN gp_selftest:PROC
EXTERN gq_selftest:PROC
EXTERN gh_selftest:PROC
EXTERN gn_ckpt:DWORD
EXTERN genesis_solve:PROC
EXTERN gf_truth_selftest:PROC
EXTERN gf_media_selftest:PROC
EXTERN gf_route_selftest:PROC
EXTERN gf_persist_selftest:PROC
EXTERN ExitProcess:PROC

PUBLIC start

.const

; Closure acceptance bit indices (0-12, 13 groups total)
; These are bit indices for BTS/BT instructions, not mask values.
CLOSURE_GA        EQU 0           ; Group 1: Abstract reasoning
CLOSURE_GN        EQU 1           ; Group 2: Program synthesis / neural
CLOSURE_GL        EQU 2           ; Group 3: Conversational semantics
CLOSURE_GH        EQU 3           ; Group 4: Truth maintenance
CLOSURE_GP        EQU 4           ; Group 5: Unified checkpoint
CLOSURE_GQ        EQU 5           ; Group 6: Active inquiry
CLOSURE_GD        EQU 6           ; Group 7: Cognitive dispatch
CLOSURE_GF_TRUTH  EQU 7           ; Group 8: GF truth
CLOSURE_GF_MEDIA  EQU 8           ; Group 9: GF media
CLOSURE_GF_ROUTE  EQU 9           ; Group 10: GF route
CLOSURE_GF_PERS   EQU 10          ; Group 11: GF persist
CLOSURE_CRC64     EQU 11          ; Group 12: CRC64 checksum
CLOSURE_GN_STATE  EQU 12          ; Group 13: Continual learning / neural state

; Closure acceptance bitmasks (derived from indices via 1 shl index)
CLOSURE_MASK_GA        EQU (1 shl CLOSURE_GA)
CLOSURE_MASK_GN        EQU (1 shl CLOSURE_GN)
CLOSURE_MASK_GL        EQU (1 shl CLOSURE_GL)
CLOSURE_MASK_GH        EQU (1 shl CLOSURE_GH)
CLOSURE_MASK_GP        EQU (1 shl CLOSURE_GP)
CLOSURE_MASK_GQ        EQU (1 shl CLOSURE_GQ)
CLOSURE_MASK_GD        EQU (1 shl CLOSURE_GD)
CLOSURE_MASK_GF_TRUTH  EQU (1 shl CLOSURE_GF_TRUTH)
CLOSURE_MASK_GF_MEDIA  EQU (1 shl CLOSURE_GF_MEDIA)
CLOSURE_MASK_GF_ROUTE  EQU (1 shl CLOSURE_GF_ROUTE)
CLOSURE_MASK_GF_PERS   EQU (1 shl CLOSURE_GF_PERS)
CLOSURE_MASK_CRC64     EQU (1 shl CLOSURE_CRC64)
CLOSURE_MASK_GN_STATE  EQU (1 shl CLOSURE_GN_STATE)

CLOSURE_REQUIRED EQU 01FFFh       ; Bits 0-12 all set = 13 groups
EXPECTED_GROUPS  EQU 13

; Closure tracking macros (atomic test-and-set per group)
; Each group calls CLOSURE_ACCEPT exactly once after its selftest passes.
CLOSURE_ACCEPT MACRO group_id

    IF group_id LT 0
        .ERR
    ENDIF

    IF group_id GE EXPECTED_GROUPS
        .ERR
    ENDIF

    cmp DWORD PTR [closure_active], 0
    jne closure_failed

    mov eax, group_id
    bts DWORD PTR [closure_entered], eax
    jc closure_failed

    bts DWORD PTR [closure_mask], eax
    jc closure_failed

    inc DWORD PTR [closure_passed]

ENDM

CLOSURE_VERIFY MACRO

    cmp DWORD PTR [closure_entered], CLOSURE_REQUIRED
    jne closure_failed

    cmp DWORD PTR [closure_mask], CLOSURE_REQUIRED
    jne closure_failed

    cmp DWORD PTR [closure_passed], EXPECTED_GROUPS
    jne closure_failed

    cmp DWORD PTR [closure_active], 0
    jne closure_failed

ENDM

.data

ALIGN 16

closure_mask   dd 0
closure_passed dd 0
closure_entered dd 0
closure_active dd 0

gp_ckpt    dd 0

; Neural state sizes (must match genesis_adaptive.asm and genesis_inquiry.asm)
GN_BYTES    EQU 70784
GNS_BYTES   EQU GN_BYTES*3+24     ; 212376
GQ_BYTES    EQU 4696

test_request LABEL BYTE

    dd 1            ; operation = arithmetic evaluation (GD_ARITH_EVAL)
    dd 80           ; input bytes = 80 (GD_GS_DESC)
    dd 8            ; output bytes = 8 (GD_GS_PROGRAM)
    dd 0            ; reserved

    dq OFFSET test_program   ; input pointer
    dq OFFSET test_result    ; output pointer

test_program LABEL BYTE

    dd 3,0          ; instruction_count=3, reserved=0
    dd 0,0          ; push x
    dd 1,0          ; push y
    dd 3,0          ; add

    ; Pad to 64 bytes so x lands at offset 64
    dd 0,0,0,0,0,0,0,0   ; 32 bytes padding (offset 32-63)
    dq 20           ; x at offset 64-71
    dq 22           ; y at offset 72-79
test_result dq 0   ; offset 80-87

gl_model    db 6160 dup(0)        ; GL_BYTES

gh_cat      db 1552 dup(0)         ; GH_BYTES
gh_work     db 98304 dup(0)        ; GH_BITMAP*3
gh_report   db 32 dup(0)           ; GX_REPORT_BYTES
ALIGN 16
gh_closure_cat db 1552 dup(0)
gh_closure_work db 98304 dup(0)
gh_closure_report db 32 dup(0)

gp_scratch  db GNS_BYTES*3 dup(?)    ; 3 * GNS_BYTES (3 * 212376)

gq_state    db GQ_BYTES dup(0)         ; GQ_BYTES
gq_report   db 32 dup(0)           ; report buffer

.code

start PROC FRAME

    sub     rsp,28h
    .allocstack 28h
    .endprolog

    xor     eax, eax
    mov     dword ptr [closure_mask], 0
    mov     dword ptr [closure_passed], 0
    mov     dword ptr [closure_entered], 0
    mov     dword ptr [closure_active], 0

    ; ========================================================
    ; GROUP 1: ABSTRACT REASONING AND SKILL COMPOSITION
    ; ========================================================

test_group1:

    mov byte ptr [gp_ckpt], 1
    call ga_selftest

    test eax,eax
    jz ga_ok

    add eax,100
    jmp test_exit

ga_ok:

    CLOSURE_ACCEPT CLOSURE_GA

    ; ========================================================
    ; GROUP 2: PROGRAM SYNTHESIS, WORLD MODELS, COUNTERFACTUALS
    ; ========================================================

test_intelligence:

    mov byte ptr [gp_ckpt], 2
    call genesis_intelligence_selftest

    test eax,eax
    jz gn_ok

    add eax,200
    jmp test_exit

gn_ok:

    CLOSURE_ACCEPT CLOSURE_GN

    ; ========================================================
    ; GROUP 13: CONTINUAL LEARNING AND NEURAL STATE
    ; ========================================================

test_unified:

    mov byte ptr [gp_ckpt], 3
    call gn_state_selftest

    test eax,eax
    jz gn_state_ok

    add eax,300
    jmp test_exit

gn_state_ok:

    CLOSURE_ACCEPT CLOSURE_GN_STATE

    ; ========================================================
    ; GROUP 12: CRC64 CHECKSUM
    ; ========================================================

test_crc64:

    mov byte ptr [gp_ckpt], 4
    call gn_crc64_selftest

    test eax,eax
    jz crc64_ok

    add eax,951
    jmp test_exit

crc64_ok:

    CLOSURE_ACCEPT CLOSURE_CRC64

    ; ========================================================
    ; GROUP 3: CONVERSATIONAL SEMANTICS (GL)
    ; Failure range: 1001-1007
    ; ========================================================

test_semantics:

    mov byte ptr [gp_ckpt], 5
    lea rcx,gl_model

    call gl_selftest

    test eax,eax
    jz gl_ok

    add eax,1000
    jmp test_exit

gl_ok:

    CLOSURE_ACCEPT CLOSURE_GL

    ; ========================================================
    ; GROUP 5: UNIFIED CHECKPOINT (GP)
    ; Failure range: 1201-1210
    ; ========================================================

test_truth:

    mov byte ptr [gp_ckpt], 6
    lea rcx,gp_scratch

    call gp_selftest

    test eax,eax
    jz gp_ok

    jmp test_exit   ; gp_selftest returns 2000+diagnostic code directly

gp_ok:

    CLOSURE_ACCEPT CLOSURE_GP

    ; ========================================================
    ; GROUP 6: ACTIVE INQUIRY (GQ)
    ; Failure range: 1301-1312
    ; ========================================================

test_inquiry:

    mov byte ptr [gp_ckpt], 7
    lea rcx,gq_state
    lea rdx,gq_report

    call gq_selftest

    test eax,eax
    jz gq_ok

    add eax,1300
    jmp test_exit

gq_ok:

    CLOSURE_ACCEPT CLOSURE_GQ

    ; ========================================================
    ; GROUP 4: TRUTH MAINTENANCE (GH)
    ; Failure range: 1101-1112
    ; ========================================================

test_truth_maint:

    mov byte ptr [gp_ckpt], 8
    lea rcx,gh_closure_cat
    lea rdx,gh_closure_work
    lea r8,gh_closure_report

    call gh_selftest

    test eax,eax
    jz gh_ok

    add eax,1100
    jmp test_exit

gh_ok:

    CLOSURE_ACCEPT CLOSURE_GH

    ; ========================================================
    ; GROUP 7: ACTUAL UNIFIED COMPUTATIONAL DISPATCH
    ; ========================================================

test_dispatch:

    mov byte ptr [gp_ckpt], 9
    lea rcx,test_request

    call genesis_solve

    cmp eax,1
    jne test_fail401

    cmp qword ptr [test_result],42
    jne test_fail402

    ; Reject incorrect output capacity.

    mov dword ptr [test_request+8],4
    mov qword ptr [test_result],12345

    lea rcx,test_request
    call genesis_solve

    cmp eax,-1
    jne test_fail403

    ; Invalid request must not mutate output.

    cmp qword ptr [test_result],12345
    jne test_fail404

    ; Reject unsupported operation.

    mov dword ptr [test_request],255
    mov dword ptr [test_request+8],8

    lea rcx,test_request
    call genesis_solve

    cmp eax,-1
    jne test_fail405

    ; Invalid request must not mutate output.

    cmp qword ptr [test_result],12345
    jne test_fail406

    CLOSURE_ACCEPT CLOSURE_GD

    ; ========================================================
    ; GROUP 8: EMPIRICAL ELIGIBILITY (GF truth)
    ; Failure range: 1401-1409
    ; ========================================================

test_truth_gf:

    lea rcx,gh_cat

    call gf_truth_selftest

    test eax,eax
    jz gf_truth_ok

    add eax,1400
    jmp test_exit

gf_truth_ok:

    CLOSURE_ACCEPT CLOSURE_GF_TRUTH

    ; ========================================================
    ; GROUP 9: MULTIMODAL LEARNING (GF media)
    ; Failure range: 1501-1509
    ; ========================================================

test_media:

    lea rcx,gl_model

    call gf_media_selftest

    test eax,eax
    jz gf_media_ok

    add eax,1500
    jmp test_exit

gf_media_ok:

    CLOSURE_ACCEPT CLOSURE_GF_MEDIA

    ; ========================================================
    ; GROUP 10: ADAPTIVE ROUTING (GF route)
    ; Failure range: 1601-1605
    ; ========================================================

test_route:

    lea rcx,gp_scratch

    call gf_route_selftest

    test eax,eax
    jz test_route_ok

    add eax,1600
    jmp test_exit

test_route_ok:

    CLOSURE_ACCEPT CLOSURE_GF_ROUTE

    ; ========================================================
    ; GROUP 11: LEARNED-STATE RESTORATION (GF persist)
    ; Failure range: 1701-1708
    ; ========================================================

test_persist:

    lea rcx,gp_scratch

    call gf_persist_selftest

    test eax,eax
    jz gf_persist_ok

    add eax,1700
    jmp test_exit

gf_persist_ok:

    CLOSURE_ACCEPT CLOSURE_GF_PERS

test_all_pass:

    CLOSURE_VERIFY

    xor eax,eax
    jmp test_exit

closure_failed:
    mov eax, 999
    jmp test_exit

test_fail_duplicate_ga:
    mov eax,903
    jmp test_exit

test_fail_duplicate_gn:
    mov eax,904
    jmp test_exit

test_fail_duplicate_gn_state:
    mov eax,905
    jmp test_exit

test_fail_duplicate_gl:
    mov eax,906
    jmp test_exit

test_fail_duplicate_gp:
    mov eax,907
    jmp test_exit

test_fail_duplicate_gq:
    mov eax,908
    jmp test_exit

test_fail_duplicate_gh:
    mov eax,909
    jmp test_exit

test_fail_duplicate_gd:
    mov eax,910
    jmp test_exit

test_fail_duplicate_gf_truth:
    mov eax,911
    jmp test_exit

test_fail_duplicate_gf_media:
    mov eax,912
    jmp test_exit

test_fail_duplicate_gf_route:
    mov eax,913
    jmp test_exit

test_fail_duplicate_gf_persist:
    mov eax,914
    jmp test_exit

test_fail_coverage:
    mov eax,901
    jmp test_exit

test_fail_count:
    mov eax,902
    jmp test_exit

test_fail_active:
    mov eax,909
    jmp test_exit

test_fail401:
    mov eax,401
    jmp test_exit

test_fail402:
    mov eax,402
    jmp test_exit

test_fail403:
    mov eax,403
    jmp test_exit

test_fail404:
    mov eax,404
    jmp test_exit

test_fail405:
    mov eax,405
    jmp test_exit

test_fail406:
    mov eax,406
    jmp test_exit

test_exit:

    mov ecx,eax
    call ExitProcess

    int     3

start ENDP

END

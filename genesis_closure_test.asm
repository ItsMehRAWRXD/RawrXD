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

; Closure acceptance bitmask - each bit represents one acceptance group
CLOSURE_GA      EQU 00000001h   ; Group 1: Abstract reasoning
CLOSURE_GN      EQU 00000002h   ; Group 2: Program synthesis / neural
CLOSURE_GL      EQU 00000004h   ; Group 6: Conversational semantics
CLOSURE_GH      EQU 00000008h   ; Group 7: Truth maintenance
CLOSURE_GP      EQU 00000010h   ; Group 8: Unified checkpoint
CLOSURE_GQ      EQU 00000020h   ; Group 9: Active inquiry
CLOSURE_GF1     EQU 00000040h   ; Group 10: GF truth
CLOSURE_GF2     EQU 00000080h   ; Group 11: GF media

CLOSURE_REQUIRED EQU CLOSURE_GA OR CLOSURE_GN OR CLOSURE_GL OR \
                     CLOSURE_GH OR CLOSURE_GP OR CLOSURE_GQ OR \
                     CLOSURE_GF1 OR CLOSURE_GF2
EXPECTED_GROUPS  EQU 8

.data

ALIGN 16

closure_mask   dd 0
closure_passed dd 0

gp_ckpt    dd 0

test_request LABEL BYTE

    dd 1            ; operation = arithmetic evaluation (GD_ARITH_EVAL)
    dd 80           ; input bytes = 80 (GD_GS_DESC)
    dd 8            ; output bytes = 8 (GD_GS_PROGRAM)
    dd 0            ; reserved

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

gp_scratch  db 637128 dup(0)       ; 3 * GNS_BYTES (3 * 212376)

gq_state    db 4696 dup(0)         ; GQ_BYTES
gq_report   db 32 dup(0)           ; report buffer

.code

start PROC FRAME

    sub rsp,28h
    .allocstack 28h
    .endprolog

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

    test dword ptr [closure_mask], CLOSURE_GA
    jnz test_fail_duplicate_ga

    or      dword ptr [closure_mask], CLOSURE_GA
    inc     dword ptr [closure_passed]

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

    test dword ptr [closure_mask], CLOSURE_GN
    jnz test_fail_duplicate_gn

    or      dword ptr [closure_mask], CLOSURE_GN
    inc     dword ptr [closure_passed]

    ; ========================================================
    ; GROUP 3: CONTINUAL LEARNING AND NEURAL STATE
    ; ========================================================

test_unified:

    mov byte ptr [gp_ckpt], 3
    call gn_state_selftest

    test eax,eax
    jz gn_state_ok

    add eax,300
    jmp test_exit

gn_state_ok:

    test dword ptr [closure_mask], CLOSURE_GN
    jnz test_fail_duplicate_gn_state

    or      dword ptr [closure_mask], CLOSURE_GN
    inc     dword ptr [closure_passed]

    ; ========================================================
    ; GROUP 5: INDEPENDENT CHECKSUM (CRC64 known-answer test)
    ; ========================================================

test_crc64:

    mov byte ptr [gp_ckpt], 4
    call gn_crc64_selftest

    test eax,eax
    jz test_semantics

    mov eax,951
    jmp test_exit

    ; ========================================================
    ; GROUP 6: CONVERSATIONAL SEMANTICS (GL)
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

    test dword ptr [closure_mask], CLOSURE_GL
    jnz test_fail_duplicate_gl

    or      dword ptr [closure_mask], CLOSURE_GL
    inc     dword ptr [closure_passed]

    ; ========================================================
    ; GROUP 8: UNIFIED CHECKPOINT (GP)
    ; Failure range: 1201-1210
    ; ========================================================

test_truth:

    mov byte ptr [gp_ckpt], 6
    lea rcx,gp_scratch

    call gp_selftest

    test eax,eax
    jz gp_ok

    add eax,1200
    jmp test_exit

gp_ok:

    test dword ptr [closure_mask], CLOSURE_GP
    jnz test_fail_duplicate_gp

    or      dword ptr [closure_mask], CLOSURE_GP
    inc     dword ptr [closure_passed]

    ; ========================================================
    ; GROUP 9: ACTIVE INQUIRY (GQ)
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

    test dword ptr [closure_mask], CLOSURE_GQ
    jnz test_fail_duplicate_gq

    or      dword ptr [closure_mask], CLOSURE_GQ
    inc     dword ptr [closure_passed]

    ; ========================================================
    ; GROUP 7: TRUTH MAINTENANCE (GH)
    ; Failure range: 1101-1112
    ; ========================================================

test_truth_maint:

    mov byte ptr [gp_ckpt], 8
    lea rcx,gh_cat
    lea rdx,gh_work
    lea r8,gh_report

    call gh_selftest

    test eax,eax
    jz gh_ok

    add eax,1100
    jmp test_exit

gh_ok:

    test dword ptr [closure_mask], CLOSURE_GH
    jnz test_fail_duplicate_gh

    or      dword ptr [closure_mask], CLOSURE_GH
    inc     dword ptr [closure_passed]

    ; ========================================================
    ; GROUP 4: ACTUAL UNIFIED COMPUTATIONAL DISPATCH
    ; ========================================================

test_dispatch:

    mov byte ptr [gp_ckpt], 9
    lea rcx,test_request

    call genesis_solve

    cmp eax,1
    jne test_fail401

    cmp test_result,42
    jne test_fail402

    ; Reject incorrect output capacity.

    mov dword ptr [test_request+8],4
    mov test_result,12345

    lea rcx,test_request
    call genesis_solve

    cmp eax,-1
    jne test_fail403

    ; Invalid request must not mutate output.

    cmp test_result,12345
    jne test_fail404

    ; Reject unsupported operation.

    mov dword ptr [test_request],255
    mov dword ptr [test_request+8],8

    lea rcx,test_request
    call genesis_solve

    cmp eax,-1
    jne test_fail405

    ; ========================================================
    ; GROUP 10: EMPIRICAL ELIGIBILITY (GF truth)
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

    test dword ptr [closure_mask], CLOSURE_GF1
    jnz test_fail_duplicate_gf1

    or      dword ptr [closure_mask], CLOSURE_GF1
    inc     dword ptr [closure_passed]

    ; ========================================================
    ; GROUP 11: MULTIMODAL LEARNING (GF media)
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

    test dword ptr [closure_mask], CLOSURE_GF2
    jnz test_fail_duplicate_gf2

    or      dword ptr [closure_mask], CLOSURE_GF2
    inc     dword ptr [closure_passed]

    ; ========================================================
    ; GROUP 12: ADAPTIVE ROUTING (GF route)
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

    test dword ptr [closure_mask], CLOSURE_GF2
    jnz test_fail_duplicate_gf2

    or      dword ptr [closure_mask], CLOSURE_GF2
    inc     dword ptr [closure_passed]

    ; ========================================================
    ; GROUP 13: LEARNED-STATE RESTORATION (GF persist)
    ; Failure range: 1701-1708
    ; ========================================================

test_persist:

    lea rcx,gp_scratch

    call gf_persist_selftest

    test eax,eax
    jz test_all_pass

    add eax,1700
    jmp test_exit

test_all_pass:

    ; Verify all required groups executed exactly once
    mov     eax, dword ptr [closure_mask]
    cmp     eax, CLOSURE_REQUIRED
    jne     test_fail_coverage

    cmp     dword ptr [closure_passed], EXPECTED_GROUPS
    jne     test_fail_count

    xor eax,eax

test_exit:

    movzx ecx, byte ptr [gn_ckpt]
    mov eax, ecx
    call ExitProcess

    int     3

    ; ========================================================
    ; Failure handlers
    ; ========================================================

test_fail_duplicate_ga:
    mov eax, 801
    jmp test_exit

test_fail_duplicate_gn:
    mov eax, 802
    jmp test_exit

test_fail_duplicate_gn_state:
    mov eax, 803
    jmp test_exit

test_fail_duplicate_gl:
    mov eax, 804
    jmp test_exit

test_fail_duplicate_gp:
    mov eax, 805
    jmp test_exit

test_fail_duplicate_gq:
    mov eax, 806
    jmp test_exit

test_fail_duplicate_gh:
    mov eax, 807
    jmp test_exit

test_fail_duplicate_gf1:
    mov eax, 808
    jmp test_exit

test_fail_duplicate_gf2:
    mov eax, 809
    jmp test_exit

test_fail_coverage:
    mov eax, 901
    jmp test_exit

test_fail_count:
    mov eax, 902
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

start ENDP

END

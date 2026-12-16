option casemap:none

EXTERN ga_selftest:PROC
EXTERN genesis_intelligence_selftest:PROC
EXTERN gn_state_selftest:PROC
EXTERN genesis_solve:PROC
EXTERN ExitProcess:PROC

; ============================================================
; Group 5-13: Extended acceptance selftests
; ============================================================

EXTERN gn_crc64_selftest:PROC
EXTERN gl_selftest:PROC
EXTERN gh_selftest:PROC
EXTERN gp_selftest:PROC
EXTERN gq_selftest:PROC
EXTERN gf_truth_selftest:PROC
EXTERN gf_media_selftest:PROC
EXTERN gf_route_selftest:PROC
EXTERN gf_persist_selftest:PROC

PUBLIC start

.data

; ============================================================
; Arithmetic skill test: x + y
; ============================================================

ALIGN 8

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

test_request LABEL BYTE

    dd 1            ; operation = arithmetic evaluation (GD_ARITH_EVAL)
    dd 80           ; input bytes = 80 (GD_GS_DESC)
    dd 8            ; output bytes = 8 (GD_GS_PROGRAM)
    dd 0            ; reserved

    dq OFFSET test_program   ; input pointer
    dq OFFSET test_result    ; output pointer

; ============================================================
; Scratch buffers for extended acceptance selftests
; ============================================================

ALIGN 16

gl_model    db 6160 dup(0)        ; GL_BYTES

gh_cat      db 1552 dup(?)         ; GH_BYTES
gh_work     db 98304 dup(?)        ; GH_BITMAP*3
gh_report   db 32 dup(?)           ; GX_REPORT_BYTES

gp_scratch  db 637104 dup(?)       ; 3 * GNS_BYTES (3 * 212368)

gq_state    db 4696 dup(?)         ; GQ_BYTES
gq_report   db 32 dup(?)           ; report buffer

.code

start PROC

    sub rsp,28h

    ; ========================================================
    ; GROUP 1: ABSTRACT REASONING AND SKILL COMPOSITION
    ; ========================================================

    call ga_selftest

    test eax,eax
    jz test_intelligence

    add eax,100
    jmp test_exit

    ; ========================================================
    ; GROUP 2: PROGRAM SYNTHESIS, WORLD MODELS, COUNTERFACTUALS
    ; ========================================================

test_intelligence:

    call genesis_intelligence_selftest

    test eax,eax
    jz test_unified

    add eax,200
    jmp test_exit

    ; ========================================================
    ; GROUP 3: CONTINUAL LEARNING AND NEURAL STATE
    ; ========================================================

test_unified:

    call gn_state_selftest

    test eax,eax
    jz test_crc64

    add eax,300
    jmp test_exit

    ; ========================================================
    ; GROUP 5: INDEPENDENT CHECKSUM (CRC64 known-answer test)
    ; ========================================================

test_crc64:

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

    lea rcx,gl_model

    call gl_selftest

    test eax,eax
    jz test_truth

    add eax,1000
    jmp test_exit

    ; ========================================================
    ; GROUP 8: UNIFIED CHECKPOINT (GP)
    ; Failure range: 1201-1210
    ; ========================================================

test_truth:

    lea rcx,gp_scratch

    call gp_selftest

    test eax,eax
    jz test_inquiry

    add eax,1200
    jmp test_exit

    ; ========================================================
    ; GROUP 9: ACTIVE INQUIRY (GQ)
    ; Failure range: 1301-1312
    ; ========================================================

test_inquiry:

    lea rcx,gq_state
    lea rdx,gq_report

    call gq_selftest

    test eax,eax
    jz test_truth_maint

    add eax,1300
    jmp test_exit

    ; ========================================================
    ; GROUP 7: TRUTH MAINTENANCE (GH)
    ; Failure range: 1101-1112
    ; ========================================================

test_truth_maint:

    lea rcx,gh_cat
    lea rdx,gh_work
    lea r8,gh_report

    call gh_selftest

    test eax,eax
    jz test_dispatch

    add eax,1100
    jmp test_exit

    ; ========================================================
    ; GROUP 4: ACTUAL UNIFIED COMPUTATIONAL DISPATCH
    ; ========================================================

test_dispatch:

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

    lea rcx,gh_cat

    call gf_truth_selftest

    test eax,eax
    jz test_media

    jmp test_exit

    ; ========================================================
    ; GROUP 11: MULTIMODAL LEARNING (GF media)
    ; Failure range: 1501-1509
    ; ========================================================

test_media:

    lea rcx,gl_model

    call gf_media_selftest

    test eax,eax
    jz test_route

    jmp test_exit

    ; ========================================================
    ; GROUP 12: ADAPTIVE ROUTING (GF route)
    ; Failure range: 1601-1605
    ; ========================================================

test_route:

    lea rcx,gp_scratch

    call gf_route_selftest

    test eax,eax
    jz test_persist

    jmp test_exit

    ; ========================================================
    ; GROUP 13: LEARNED-STATE RESTORATION (GF persist)
    ; Failure range: 1701-1708
    ; ========================================================

test_persist:

    lea rcx,gp_scratch

    call gf_persist_selftest

    test eax,eax
    jz test_all_pass

    jmp test_exit

test_all_pass:

    xor eax,eax

test_exit:

    mov ecx,eax
    call ExitProcess

    ; ========================================================
    ; Failure handlers (groups 4)
    ; ========================================================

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

start ENDP

END
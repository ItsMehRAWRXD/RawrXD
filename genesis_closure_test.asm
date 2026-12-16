option casemap:none

EXTERN ga_selftest:PROC
EXTERN genesis_intelligence_selftest:PROC
EXTERN gn_state_selftest:PROC
EXTERN gn_crc64_selftest:PROC
EXTERN gl_selftest:PROC
EXTERN gp_selftest:PROC
EXTERN gq_selftest:PROC
EXTERN gh_selftest:PROC
EXTERN genesis_solve:PROC
EXTERN gf_truth_selftest:PROC
EXTERN gf_media_selftest:PROC
EXTERN gf_route_selftest:PROC
EXTERN gf_persist_selftest:PROC
EXTERN ExitProcess:PROC

PUBLIC start

.data

ALIGN 16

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

    mov byte ptr [gp_ckpt], 1
    call ga_selftest

    test eax,eax
    jz test_intelligence

    add eax,100
    jmp test_exit

    ; ========================================================
    ; GROUP 2: PROGRAM SYNTHESIS, WORLD MODELS, COUNTERFACTUALS
    ; ========================================================

test_intelligence:

    mov byte ptr [gp_ckpt], 2
    call genesis_intelligence_selftest

    test eax,eax
    jz test_unified

    add eax,200
    jmp test_exit

    ; ========================================================
    ; GROUP 3: CONTINUAL LEARNING AND NEURAL STATE
    ; ========================================================

test_unified:

    mov byte ptr [gp_ckpt], 3
    call gn_state_selftest

    test eax,eax
    jz test_crc64

    add eax,300
    jmp test_exit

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
    jz test_truth

    add eax,1000
    jmp test_exit

    ; ========================================================
    ; GROUP 8: UNIFIED CHECKPOINT (GP)
    ; Failure range: 1201-1210
    ; ========================================================

test_truth:

    mov byte ptr [gp_ckpt], 6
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

    mov byte ptr [gp_ckpt], 7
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

    mov byte ptr [gp_ckpt], 8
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

    mov byte ptr [gp_ckpt], 10
    lea rcx,gh_cat

    call gf_truth_selftest

    test eax,eax
    jz test_media

    add eax,1400
    jmp test_exit

    ; ========================================================
    ; GROUP 11: MULTIMODAL LEARNING (GF media)
    ; Failure range: 1501-1509
    ; ========================================================

test_media:

    mov byte ptr [gp_ckpt], 11
    lea rcx,gl_model

    call gf_media_selftest

    test eax,eax
    jz test_route

    add eax,1500
    jmp test_exit

    ; ========================================================
    ; GROUP 12: ADAPTIVE ROUTING (GF route)
    ; Failure range: 1601-1605
    ; ========================================================

test_route:

    mov byte ptr [gp_ckpt], 12
    lea rcx,gp_scratch

    call gf_route_selftest

    test eax,eax
    jz test_persist

    add eax,1600
    jmp test_exit

    ; ========================================================
    ; GROUP 13: LEARNED-STATE RESTORATION (GF persist)
    ; Failure range: 1701-1708
    ; ========================================================

test_persist:

    mov byte ptr [gp_ckpt], 13
    lea rcx,gp_scratch

    call gf_persist_selftest

    test eax,eax
    jz test_all_pass

    add eax,1700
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
    jmp test_exit

start ENDP

END

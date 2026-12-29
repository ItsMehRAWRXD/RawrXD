option casemap:none

EXTERN ExitProcess:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ga_selftest:PROC
EXTERN genesis_intelligence_selftest:PROC
EXTERN gn_state_selftest:PROC
EXTERN gn_crc64_selftest:PROC
EXTERN gl_selftest:PROC
EXTERN gh_selftest:PROC
EXTERN gp_selftest:PROC
EXTERN gq_selftest:PROC
EXTERN gf_truth_selftest:PROC
EXTERN gf_media_selftest:PROC
EXTERN gf_route_selftest:PROC
EXTERN gf_persist_selftest:PROC
EXTERN genesis_solve:PROC

PUBLIC start

GN_BYTES    EQU 70784
GNS_BYTES   EQU 212368
GL_BYTES    EQU 6160
GH_BYTES    EQU 1552
GH_WORK     EQU 98304
GQ_BYTES    EQU 4696

.data
msg_ga    db "GA selftest...",13,10,0
msg_gs    db "GS selftest...",13,10,0
msg_gn    db "GN selftest...",13,10,0
msg_crc   db "CRC64 selftest...",13,10,0
msg_gl    db "GL selftest...",13,10,0
msg_gh    db "GH selftest...",13,10,0
msg_gp    db "GP selftest...",13,10,0
msg_gq    db "GQ selftest...",13,10,0
msg_gf_t  db "GF truth...",13,10,0
msg_gf_m  db "GF media...",13,10,0
msg_gf_r  db "GF route...",13,10,0
msg_gf_p  db "GF persist...",13,10,0
msg_done  db "ALL SELFTESTS PASSED",13,10,0
msg_fail  db "FAILED: group ",0

.data?

hStdOut dq 0 dup(1)
gl_model    db GL_BYTES dup(?)
gh_cat      db GH_BYTES dup(?)
gh_work     db GH_WORK dup(?)
gh_report   db 32 dup(?)
gp_scratch  db 3 * GNS_BYTES dup(?)
gq_state    db GQ_BYTES dup(?)
gq_report   db 32 dup(?)
gf_scratch  db GNS_BYTES dup(?)

.code

print_str PROC FRAME
    push rbx
    .PUSHREG rbx
    sub rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    mov rbx, rcx
    xor ecx, ecx
@@count:
    cmp BYTE PTR [rbx+rcx], 0
    je @@done_count
    inc ecx
    jmp @@count
@@done_count:

    mov rdx, rbx
    mov r8, rcx
    lea r9, [rsp+20h]
    mov QWORD PTR [rsp+20h], 0
    mov QWORD PTR [rsp+28h], 0
    mov ecx, -11
    call GetStdHandle
    mov rcx, rax
    mov hStdOut, rax
    call WriteFile

    add rsp, 20h
    pop rbx
    ret
print_str ENDP

start PROC FRAME
    push rbx
    .PUSHREG rbx
    push r12
    .PUSHREG r12
    sub rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    ; Test each module
    call ga_selftest
    test eax, eax
    jnz fail_ga

    call genesis_intelligence_selftest
    test eax, eax
    jnz fail_gs

    lea rcx, gp_scratch
    call gn_state_selftest
    test eax, eax
    jnz fail_gn

    call gn_crc64_selftest
    test eax, eax
    jnz fail_crc

    lea rcx, msg_gl
    call print_str
    lea rcx, gl_model
    call gl_selftest
    test eax, eax
    jnz fail_gl

    lea rcx, msg_gh
    call print_str
    lea rcx, gh_cat
    lea rdx, gh_work
    lea r8, gh_report
    call gh_selftest
    test eax, eax
    jnz fail_gh

    lea rcx, msg_gp
    call print_str
    lea rcx, gp_scratch
    call gp_selftest
    test eax, eax
    jnz fail_gp

    lea rcx, msg_gq
    call print_str
    lea rcx, gq_state
    lea rdx, gq_report
    call gq_selftest
    test eax, eax
    jnz fail_gq

    lea rcx, msg_gf_t
    call print_str
    lea rcx, gf_scratch
    call gf_truth_selftest
    test eax, eax
    jnz fail_gf_t

    lea rcx, msg_gf_m
    call print_str
    lea rcx, gf_scratch
    call gf_media_selftest
    test eax, eax
    jnz fail_gf_m

    lea rcx, msg_gf_r
    call print_str
    lea rcx, gf_scratch
    call gf_route_selftest
    test eax, eax
    jnz fail_gf_r

    lea rcx, msg_gf_p
    call print_str
    lea rcx, gf_scratch
    call gf_persist_selftest
    test eax, eax
    jnz fail_gf_p

    lea rcx, msg_done
    call print_str
    xor eax, eax
    jmp exit_now

fail_ga:
    lea rcx, msg_fail
    call print_str
    mov eax, 1
    jmp exit_now

fail_gs:
    lea rcx, msg_fail
    call print_str
    mov eax, 2
    jmp exit_now

fail_gn:
    lea rcx, msg_fail
    call print_str
    mov eax, 3
    jmp exit_now

fail_crc:
    lea rcx, msg_fail
    call print_str
    mov eax, 4
    jmp exit_now

fail_gl:
    lea rcx, msg_fail
    call print_str
    mov eax, 5
    jmp exit_now

fail_gh:
    lea rcx, msg_fail
    call print_str
    mov eax, 6
    jmp exit_now

fail_gp:
    lea rcx, msg_fail
    call print_str
    mov eax, 7
    jmp exit_now

fail_gq:
    lea rcx, msg_fail
    call print_str
    mov eax, 8
    jmp exit_now

fail_gf_t:
    lea rcx, msg_fail
    call print_str
    mov eax, 9
    jmp exit_now

fail_gf_m:
    lea rcx, msg_fail
    call print_str
    mov eax, 10
    jmp exit_now

fail_gf_r:
    lea rcx, msg_fail
    call print_str
    mov eax, 11
    jmp exit_now

fail_gf_p:
    lea rcx, msg_fail
    call print_str
    mov eax, 12
    jmp exit_now

exit_now:
    mov ecx, eax
    call ExitProcess

start ENDP
END

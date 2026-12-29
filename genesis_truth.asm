option casemap:none

; ============================================================
; GENESIS TRUTH MAINTENANCE ENGINE
; genesis_truth.asm
;
; Native Windows x64 MASM
; Zero imports / CRT / external runtime
;
; Persistent empirical hypothesis catalog with evidence-based
; belief suspension and reactivation.
;
; Caller owns all memory. Caller serializes access.
; ============================================================

PUBLIC gh_init
PUBLIC gh_bytes
PUBLIC gh_validate
PUBLIC gh_find
PUBLIC gh_put
PUBLIC gh_remove
PUBLIC gh_recheck
PUBLIC gh_selftest

GH_MAGIC       EQU 31485447h
GH_VERSION     EQU 1

GH_MAXSYM      EQU 512
GH_MAXFACT     EQU 256
GH_MAXHYP      EQU 64

GH_HEADER      EQU 16
GH_ROW         EQU 24

GH_BYTES       EQU GH_HEADER + GH_MAXHYP * GH_ROW

GH_HMAGIC      EQU 0
GH_HVERSION    EQU 4
GH_HCOUNT      EQU 8
GH_HRESERVED   EQU 12

GH_P           EQU 0
GH_Q           EQU 4
GH_R           EQU 8
GH_NEG         EQU 12
GH_MIN         EQU 16
GH_THRESHOLD   EQU 20

GH_ATOM        EQU 12
GH_AP          EQU 0
GH_A           EQU 4
GH_B           EQU 8

GH_BITMAP      EQU 32768

GH_POS         EQU 0
GH_NEGMAP      EQU GH_BITMAP
GH_PREDICT     EQU GH_BITMAP * 2

GH_WORK        EQU GH_BITMAP * 3

GH_E_PRED      EQU 0
GH_E_SUPPORT   EQU 4
GH_E_REFUTE    EQU 8
GH_E_CONFLICT  EQU 12
GH_E_UNKNOWN   EQU 16
GH_E_SCORE     EQU 20
GH_E_ACTIVE    EQU 24
GH_E_REASON    EQU 28

GH_REASON_SUPPORT  EQU 1
GH_REASON_REFUTE   EQU 2
GH_REASON_CONFLICT EQU 4
GH_REASON_SCORE    EQU 8

.const

ghs_hyp_desc dd 11, 10, 10, 12, 1, 1
ALIGN 4
ghs_support_facts dd 10, 1, 2, 10, 2, 3, 11, 1, 3
GHS_SUPPORT_COUNT EQU 3

.data
ghs_stage dd 0

.code

; ============================================================
; CATALOG CAPACITY
; ============================================================

gh_bytes PROC
    mov eax, GH_BYTES
    ret
gh_bytes ENDP

; ============================================================
; INITIALIZE AN EMPTY CATALOG
;
; RCX = caller-owned catalog buffer
; EDX = exact capacity
;
; EAX = 1 success, 0 invalid
; ============================================================

gh_init PROC

    test rcx, rcx
    jz ghi_bad

    cmp edx, GH_BYTES
    jne ghi_bad

    push rdi

    mov r8, rcx
    mov rdi, rcx

    xor eax, eax
    mov ecx, GH_BYTES / 8

    cld
    rep stosq

    mov DWORD PTR [r8 + GH_HMAGIC], GH_MAGIC
    mov DWORD PTR [r8 + GH_HVERSION], GH_VERSION

    pop rdi

    mov eax, 1
    ret

ghi_bad:

    xor eax, eax
    ret

gh_init ENDP

; ============================================================
; VALIDATE A HYPOTHESIS DESCRIPTOR
;
; RCX = hypothesis descriptor, 24 bytes
; EDX = current symbol count
;
; EAX = 1 valid, 0 invalid
; ============================================================

gh_ruleok PROC

    test rcx, rcx
    jz ghro_bad

    cmp edx, 1
    jb ghro_bad

    cmp edx, GH_MAXSYM
    ja ghro_bad

    mov eax, DWORD PTR [rcx + GH_P]

    test eax, eax
    jz ghro_bad

    cmp eax, edx
    ja ghro_bad

    mov r8d, DWORD PTR [rcx + GH_Q]

    test r8d, r8d
    jz ghro_bad

    cmp r8d, edx
    ja ghro_bad

    mov r8d, DWORD PTR [rcx + GH_R]

    test r8d, r8d
    jz ghro_bad

    cmp r8d, edx
    ja ghro_bad

    mov r8d, DWORD PTR [rcx + GH_NEG]

    cmp r8d, edx
    ja ghro_bad

    cmp r8d, eax
    je ghro_bad

    mov eax, DWORD PTR [rcx + GH_MIN]

    cmp eax, 1
    jb ghro_bad

    cmp eax, GH_MAXFACT
    ja ghro_bad

    mov eax, DWORD PTR [rcx + GH_THRESHOLD]

    cmp eax, 1
    jb ghro_bad

    cmp eax, 1000
    ja ghro_bad

    mov eax, 1
    ret

ghro_bad:

    xor eax, eax
    ret

gh_ruleok ENDP

; ============================================================
; FIND BY IMMUTABLE LOGICAL RULE IDENTITY
;
; RCX = validated catalog
; EDX = target predicate
; R8D = first premise predicate
; R9D = second premise predicate
;
; RAX = descriptor pointer, or zero
; ============================================================

gh_find PROC

    test rcx, rcx
    jz ghf_bad

    cmp DWORD PTR [rcx + GH_HMAGIC], GH_MAGIC
    jne ghf_bad

    cmp DWORD PTR [rcx + GH_HVERSION], GH_VERSION
    jne ghf_bad

    mov r10d, DWORD PTR [rcx + GH_HCOUNT]

    cmp r10d, GH_MAXHYP
    ja ghf_bad

    lea rax, [rcx + GH_HEADER]

ghf_scan:

    test r10d, r10d
    jz ghf_bad

    cmp DWORD PTR [rax + GH_P], edx
    jne ghf_next
    cmp DWORD PTR [rax + GH_Q], r8d
    jne ghf_next
    cmp DWORD PTR [rax + GH_R], r9d
    jne ghf_next
    ret

ghf_next:

    add rax, GH_ROW
    dec r10d
    jmp ghf_scan

ghf_bad:

    xor eax, eax
    ret

gh_find ENDP

; ============================================================
; VALIDATE PERSISTENT CATALOG
;
; RCX = catalog
; EDX = actual Genesis vocabulary size
;
; EAX = 1 valid, 0 invalid
; ============================================================

gh_validate PROC

    push rbx
    push rsi
    push rdi
    push r12
    push r13

    sub rsp, 20h

    test rcx, rcx
    jz ghv_bad

    cmp edx, GH_MAXSYM
    ja ghv_bad

    mov rbx, rcx
    mov r12d, edx

    cmp DWORD PTR [rbx + GH_HMAGIC], GH_MAGIC
    jne ghv_bad

    cmp DWORD PTR [rbx + GH_HVERSION], GH_VERSION
    jne ghv_bad

    cmp DWORD PTR [rbx + GH_HRESERVED], 0
    jne ghv_bad

    mov r13d, DWORD PTR [rbx + GH_HCOUNT]

    cmp r13d, GH_MAXHYP
    ja ghv_bad

    lea rsi, [rbx + GH_HEADER]

    xor edi, edi

ghv_row:

    cmp edi, r13d
    jae ghv_padding

    mov rcx, rsi
    mov edx, r12d

    call gh_ruleok

    test eax, eax
    jz ghv_bad

    mov rcx, rbx

    mov edx, DWORD PTR [rsi + GH_P]
    mov r8d, DWORD PTR [rsi + GH_Q]
    mov r9d, DWORD PTR [rsi + GH_R]

    call gh_find

    cmp rax, rsi
    jne ghv_bad

    add rsi, GH_ROW

    inc edi
    jmp ghv_row

ghv_padding:

    mov eax, GH_MAXHYP
    sub eax, r13d

    imul ecx, eax, GH_ROW / 4

ghv_unused:

    test ecx, ecx
    jz ghv_good

    cmp DWORD PTR [rsi], 0
    jne ghv_bad

    add rsi, 4

    dec ecx
    jmp ghv_unused

ghv_good:

    mov eax, 1
    jmp ghv_done

ghv_bad:

    xor eax, eax

ghv_done:

    add rsp, 20h

    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

gh_validate ENDP

; ============================================================
; REGISTER EMPIRICAL PROVENANCE
;
; RCX = catalog
; RDX = hypothesis descriptor, 24 bytes
; R8D = actual symbol count
;
; EAX = 1 new record inserted
; EAX = 2 identical record already exists
; EAX = -1 invalid catalog or descriptor
; EAX = -2 conflicting metadata for same logical identity
; EAX = -3 catalog full
;
; No mutation on rejection.
; ============================================================

gh_put PROC

    push rbx
    push rsi
    push rdi
    push r12
    push r13

    sub rsp, 20h

    test rdx, rdx
    jz ghpu_bad

    mov rbx, rcx
    mov rsi, rdx
    mov r12d, r8d

    mov rcx, rsi
    mov edx, r12d

    call gh_ruleok

    test eax, eax
    jz ghpu_bad

    mov rcx, rsi
    mov edx, r12d

    call gh_ruleok

    test eax, eax
    jz ghpu_bad

    mov rcx, rbx

    mov edx, DWORD PTR [rsi + GH_P]
    mov r8d, DWORD PTR [rsi + GH_Q]
    mov r9d, DWORD PTR [rsi + GH_R]

    call gh_find

    test rax, rax
    jz ghpu_append

    mov rdx, QWORD PTR [rsi]

    cmp QWORD PTR [rax], rdx
    jne ghpu_conflict

    mov rdx, QWORD PTR [rsi + 8]

    cmp QWORD PTR [rax + 8], rdx
    jne ghpu_conflict

    mov rdx, QWORD PTR [rsi + 16]

    cmp QWORD PTR [rax + 16], rdx
    jne ghpu_conflict

    mov eax, 2
    jmp ghpu_done

ghpu_append:

    mov r13d, DWORD PTR [rbx + GH_HCOUNT]

    cmp r13d, GH_MAXHYP
    jae ghpu_full

    imul eax, r13d, GH_ROW

    lea rdi, [rbx + rax + GH_HEADER]

    mov ecx, GH_ROW / 8

    cld
    rep movsq

    inc DWORD PTR [rbx + GH_HCOUNT]

    mov eax, 1
    jmp ghpu_done

ghpu_bad:

    mov eax, -1
    jmp ghpu_done

ghpu_conflict:

    mov eax, -2
    jmp ghpu_done

ghpu_full:

    mov eax, -3

ghpu_done:

    add rsp, 20h

    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

gh_put ENDP

; ============================================================
; REMOVE EMPIRICAL PROVENANCE
;
; RCX = previously validated catalog
; RDX = descriptor containing P, Q, R identity
;
; EAX = 1 removed
; EAX = 0 not present
; ============================================================

gh_remove PROC

    push rbx
    sub rsp, 20h

    test rcx, rcx
    jz ghr_bad

    test rdx, rdx
    jz ghr_bad

    mov rbx, rcx

    mov r8d, DWORD PTR [rdx + GH_Q]
    mov r9d, DWORD PTR [rdx + GH_R]
    mov edx, DWORD PTR [rdx + GH_P]

    call gh_find

    test rax, rax
    jz ghr_bad

    mov ecx, DWORD PTR [rbx + GH_HCOUNT]
    dec ecx

    imul edx, ecx, GH_ROW

    lea rdx, [rbx + rdx + GH_HEADER]

    mov r8, QWORD PTR [rdx]
    mov r9, QWORD PTR [rdx + 8]
    mov r10, QWORD PTR [rdx + 16]

    mov QWORD PTR [rax], r8
    mov QWORD PTR [rax + 8], r9
    mov QWORD PTR [rax + 16], r10

    mov QWORD PTR [rdx], 0
    mov QWORD PTR [rdx + 8], 0
    mov QWORD PTR [rdx + 16], 0

    mov DWORD PTR [rbx + GH_HCOUNT], ecx

    mov eax, 1
    jmp ghr_done

ghr_bad:

    xor eax, eax

ghr_done:

    add rsp, 20h

    pop rbx

    ret

gh_remove ENDP

; ============================================================
; EMPIRICAL HYPOTHESIS REVALIDATION
;
; RCX = hypothesis descriptor, 24 bytes
; RDX = explicit GX fact array
; R8D = explicit fact count
; R9  = evidence report, 32 bytes
; Fifth argument = caller-owned workspace, 98304 bytes
;
; Returns:
;   1 active empirical hypothesis
;   0 suspended empirical hypothesis
; -1 invalid input
;
; Invalid inputs do not modify the evidence report.
;
; All buffers must be stable and nonoverlapping.
; ============================================================

gh_recheck PROC

    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15

    sub rsp, 40h

    mov r14, QWORD PTR [rsp + 0A0h]

    test r14, r14
    jz ghrc_bad

    test r9, r9
    jz ghrc_bad

    cmp r8d, GH_MAXFACT
    ja ghrc_bad

    test r8d, r8d
    jz ghrc_save

    test rdx, rdx
    jz ghrc_bad

ghrc_save:

    mov rbx, rcx
    mov rsi, rdx
    mov r12d, r8d
    mov r13, r9

    mov edx, GH_MAXSYM

    call gh_ruleok

    test eax, eax
    jz ghrc_bad

    mov rdi, rsi
    mov ecx, r12d

ghrc_factcheck:

    test ecx, ecx
    jz ghrc_clear

    mov eax, DWORD PTR [rdi + GH_AP]

    cmp eax, 1
    jb ghrc_bad

    cmp eax, GH_MAXSYM
    ja ghrc_bad

    mov eax, DWORD PTR [rdi + GH_A]

    cmp eax, 1
    jb ghrc_bad

    cmp eax, GH_MAXSYM
    ja ghrc_bad

    mov eax, DWORD PTR [rdi + GH_B]

    cmp eax, 1
    jb ghrc_bad

    cmp eax, GH_MAXSYM
    ja ghrc_bad

    add rdi, GH_ATOM

    dec ecx
    jmp ghrc_factcheck

ghrc_clear:

    mov rdi, r14
    mov ecx, GH_WORK / 8

    xor eax, eax

    cld
    rep stosq

    mov QWORD PTR [rsp + 20h], 0
    mov QWORD PTR [rsp + 28h], 0
    mov QWORD PTR [rsp + 30h], 0
    mov QWORD PTR [rsp + 38h], 0

    mov rdi, rsi
    mov r15d, r12d

ghrc_observation:

    test r15d, r15d
    jz ghrc_predict_start

    mov edx, DWORD PTR [rdi + GH_AP]

    cmp edx, DWORD PTR [rbx + GH_P]
    je ghrc_positive

    cmp edx, DWORD PTR [rbx + GH_NEG]
    je ghrc_negative

    jmp ghrc_nextobs

ghrc_positive:

    mov eax, DWORD PTR [rdi + GH_A]
    dec eax
    shl eax, 9

    mov edx, DWORD PTR [rdi + GH_B]
    dec edx

    or eax, edx

    bts DWORD PTR [r14 + GH_POS], eax

    jmp ghrc_nextobs

ghrc_negative:

    mov eax, DWORD PTR [rdi + GH_A]
    dec eax
    shl eax, 9

    mov edx, DWORD PTR [rdi + GH_B]
    dec edx

    or eax, edx

    bts DWORD PTR [r14 + GH_NEGMAP], eax

ghrc_nextobs:

    add rdi, GH_ATOM

    dec r15d
    jmp ghrc_observation

ghrc_predict_start:

    mov rdi, rsi
    mov r15d, r12d

ghrc_outer:

    test r15d, r15d
    jz ghrc_score

    mov eax, DWORD PTR [rdi + GH_AP]

    cmp eax, DWORD PTR [rbx + GH_Q]
    jne ghrc_outer_next

    mov r8d, DWORD PTR [rdi + GH_A]

    dec r8d
    shl r8d, 9

    mov r9d, DWORD PTR [rdi + GH_B]

    mov r10, rsi
    mov r11d, r12d

ghrc_inner:

    test r11d, r11d
    jz ghrc_outer_next

    mov eax, DWORD PTR [r10 + GH_AP]

    cmp eax, DWORD PTR [rbx + GH_R]
    jne ghrc_inner_next

    cmp DWORD PTR [r10 + GH_A], r9d
    jne ghrc_inner_next

    mov eax, DWORD PTR [r10 + GH_B]
    dec eax

    or eax, r8d

    bts DWORD PTR [r14 + GH_PREDICT], eax

    jc ghrc_inner_next

    inc DWORD PTR [rsp + 20h + GH_E_PRED]

    bt DWORD PTR [r14 + GH_POS], eax

    jc ghrc_has_positive

    bt DWORD PTR [r14 + GH_NEGMAP], eax

    jc ghrc_only_negative

    inc DWORD PTR [rsp + 20h + GH_E_UNKNOWN]

    jmp ghrc_inner_next

ghrc_has_positive:

    bt DWORD PTR [r14 + GH_NEGMAP], eax

    jc ghrc_both

    inc DWORD PTR [rsp + 20h + GH_E_SUPPORT]

    jmp ghrc_inner_next

ghrc_only_negative:

    inc DWORD PTR [rsp + 20h + GH_E_REFUTE]

    jmp ghrc_inner_next

ghrc_both:

    inc DWORD PTR [rsp + 20h + GH_E_CONFLICT]

ghrc_inner_next:

    add r10, GH_ATOM

    dec r11d
    jmp ghrc_inner

ghrc_outer_next:

    add rdi, GH_ATOM

    dec r15d
    jmp ghrc_outer

ghrc_score:

    mov eax, DWORD PTR [rsp + 20h + GH_E_SUPPORT]

    inc eax
    imul eax, 1000

    mov ecx, DWORD PTR [rsp + 20h + GH_E_PRED]
    add ecx, 2

    xor edx, edx
    div ecx

    mov DWORD PTR [rsp + 20h + GH_E_SCORE], eax

    xor r15d, r15d

    mov eax, DWORD PTR [rsp + 20h + GH_E_SUPPORT]

    cmp eax, DWORD PTR [rbx + GH_MIN]
    jae ghrc_refute

    or r15d, GH_REASON_SUPPORT

ghrc_refute:

    cmp DWORD PTR [rsp + 20h + GH_E_REFUTE], 0
    je ghrc_conflict

    or r15d, GH_REASON_REFUTE

ghrc_conflict:

    cmp DWORD PTR [rsp + 20h + GH_E_CONFLICT], 0
    je ghrc_threshold

    or r15d, GH_REASON_CONFLICT

ghrc_threshold:

    mov eax, DWORD PTR [rsp + 20h + GH_E_SCORE]

    cmp eax, DWORD PTR [rbx + GH_THRESHOLD]
    jae ghrc_status

    or r15d, GH_REASON_SCORE

ghrc_status:

    mov DWORD PTR [rsp + 20h + GH_E_REASON], r15d

    xor eax, eax

    test r15d, r15d
    setz al

    mov DWORD PTR [rsp + 20h + GH_E_ACTIVE], eax

    mov r15d, eax

    lea rsi, [rsp + 20h]
    mov rdi, r13

    mov ecx, 4

    cld
    rep movsq

    mov eax, r15d
    jmp ghrc_done

ghrc_bad:

    mov eax, -1

ghrc_done:

    add rsp, 40h

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

gh_recheck ENDP

; ============================================================
; GH_SELFTEST
;
; RCX = writable GX_BYTES catalog buffer
; RDX = writable GH_WORK workspace
; R8  = writable GX_REPORT_BYTES evidence report buffer
;
; Returns EAX:
;   0  all tests passed
;   >0 failing stage number
;   -1 invalid arguments
;
; All buffers must be stable and nonoverlapping.
; ============================================================

gh_selftest PROC

    push rbx
    push rsi
    push rdi
    sub rsp, 30h

    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8

    test rbx, rbx
    jz ghs_bad

    test rsi, rsi
    jz ghs_bad

    test rdi, rdi
    jz ghs_bad

    mov rcx, rbx
    mov edx, GH_BYTES
    mov ghs_stage, 1
    call gh_init

    cmp eax, 1
    jne ghs_fail

    lea rcx, ghs_hyp_desc
    mov edx, 12

    mov ghs_stage, 2
    call gh_ruleok

    cmp eax, 1
    jne ghs_fail

    mov rcx, rbx
    mov edx, 12

    mov ghs_stage, 3
    call gh_validate

    cmp eax, 1
    jne ghs_fail

    mov rcx, rbx
    lea rdx, ghs_hyp_desc
    mov r8d, GH_MAXSYM

    mov ghs_stage, 4
    call gh_put

    cmp eax, 1
    jne ghs_fail

    cmp DWORD PTR [rbx + GH_HCOUNT], 1
    jne ghs_fail_count
    cmp DWORD PTR [rbx + GH_HEADER + GH_P], 11
    jne ghs_fail_row
    cmp DWORD PTR [rbx + GH_HEADER + GH_Q], 10
    jne ghs_fail_row
    cmp DWORD PTR [rbx + GH_HEADER + GH_R], 10
    jne ghs_fail_row

    mov rcx, rbx
    mov edx, 11
    mov r8d, 10
    mov r9d, 10

    mov ghs_stage, 5
    call gh_find

    test eax, eax
    jz ghs_fail

    lea r10, [rbx + GH_HEADER]
    cmp rax, r10
    jne ghs_fail
    cmp DWORD PTR [rax + GH_P], 11
    jne ghs_fail
    cmp DWORD PTR [rax + GH_Q], 10
    jne ghs_fail
    cmp DWORD PTR [rax + GH_R], 10
    jne ghs_fail
    cmp DWORD PTR [rax + GH_NEG], 12
    jne ghs_fail
    cmp DWORD PTR [rax + GH_MIN], 1
    jne ghs_fail
    cmp DWORD PTR [rax + GH_THRESHOLD], 1
    jne ghs_fail

    mov QWORD PTR [rsp + 28h], rax
    mov rcx, QWORD PTR [rsp + 28h]
    lea rdx, ghs_support_facts
    mov r8d, GHS_SUPPORT_COUNT
    mov r9, rdi
    mov QWORD PTR [rsp + 20h], rsi

    mov ghs_stage, 6
    call gh_recheck

    cmp eax, 1
    jne ghs_fail

    mov rcx, rbx
    lea rdx, ghs_hyp_desc

    mov ghs_stage, 7
    call gh_remove

    cmp eax, 1
    jne ghs_fail

    mov rcx, rbx
    lea rdx, ghs_hyp_desc
    mov edx, 11
    mov r8d, 10
    mov r9d, 10

    mov ghs_stage, 8
    call gh_find

    test eax, eax
    jz ghs_pass

    mov eax, 1
    jmp ghs_fail

ghs_pass:

    xor eax, eax
    jmp ghs_done

ghs_fail:

    mov eax, ghs_stage
    jmp ghs_done

ghs_fail_count:
    mov eax, 50
    jmp ghs_done
ghs_fail_row:
    mov eax, 51
    jmp ghs_done

ghs_bad:

    mov eax, -1

ghs_done:

    add rsp, 30h
    pop rdi
    pop rsi
    pop rbx

    ret

gh_selftest ENDP

END

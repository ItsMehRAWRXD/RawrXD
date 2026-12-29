; ============================================================================
; nu_induction_test.asm — Zero-CRT acceptance harness for NU-UN induction
; Tests discovery, held-out rejection, ambiguity rejection, composition
; Windows x64 MASM, links against kernel32 only
; ============================================================================
OPTION CASEMAP:NONE

EXTERN ni_discover:PROC
EXTERN ni_eval:PROC
EXTERN nc_execute:PROC

EXTERN gr_adaptive_chunk:PROC
EXTERN gr_stream_cost:PROC

EXTERN ExitProcess:PROC

PUBLIC mainCRTStartup

.data

ALIGN 8

; Unsigned minimum: min(5,2)=2, min(2,7)=2, min(9,9)=9, min(0,8)=0, min(15,6)=6
training QWORD 5, 2, 2
         QWORD 2, 7, 2
         QWORD 9, 9, 9
         QWORD 0, 8, 0
         QWORD 15, 6, 6

; Held-out for min: min(100,17)=17, min(19,200)=19, min(UINT64_MAX,1)=1
heldout QWORD 100, 17, 17
        QWORD 19, 200, 19
        QWORD 0FFFFFFFFFFFFFFFFh, 1, 1

; Contradictory held-out: min(100,17)=100 (wrong)
wrong QWORD 100, 17, 100

; Ambiguous: min(0,0)=0 matches every op that returns 0 for equal inputs
ambiguous QWORD 0, 0, 0

; Workspace for LCM(12,18): GCD(12,18)=6, 12/6=2, 2*18=36
workspace QWORD 12, 18, 0, 0, 0

program QWORD 16, 0, 1, 2      ; GCD(slot0,slot1)->slot2
        QWORD 14, 0, 2, 3      ; DIV(slot0,slot2)->slot3
        QWORD 3,  3, 1, 4      ; MUL(slot3,slot1)->slot4

.code

mainCRTStartup PROC

    sub     rsp, 28h

    ; Test 1: Discover unsigned minimum (op 4).

    lea     rcx, training
    mov     edx, 5

    lea     r8, heldout
    mov     r9d, 3

    call    ni_discover

    cmp     eax, 4
    jne     fail_1

    ; Test 2: Reject contradictory held-out evidence.

    lea     rcx, training
    mov     edx, 5

    lea     r8, wrong
    mov     r9d, 1

    call    ni_discover

    test    eax, eax
    jnz     fail_2

    ; Test 3: Reject ambiguous evidence.

    lea     rcx, ambiguous
    mov     edx, 1

    lea     r8, heldout
    mov     r9d, 3

    call    ni_discover

    test    eax, eax
    jnz     fail_3

    ; Test 4: GCD(48,18)=6.

    mov     ecx, 16
    mov     edx, 48
    mov     r8d, 18

    call    ni_eval

    cmp     edx, 1
    jne     fail_4

    cmp     rax, 6
    jne     fail_4

    ; Test 5: Division by zero rejected.

    mov     ecx, 14
    mov     edx, 10
    xor     r8d, r8d

    call    ni_eval

    test    edx, edx
    jnz     fail_5

    ; Test 6: Compose LCM(12,18) = 36.

    lea     rcx, program
    mov     edx, 3

    lea     r8, workspace
    mov     r9d, 5

    call    nc_execute

    cmp     eax, 1
    jne     fail_6

    cmp     QWORD PTR [workspace+32], 36
    jne     fail_6

    ; Test 7: Adaptive double-buffer budget: 1MB avail, 256KB reserve, 256KB overhead, 4K granularity
    ; (1048576 - 262144 - 262144) / 2 = 262144, aligned to 4096 = 262144

    mov     ecx, 1048576
    mov     edx, 262144
    mov     r8d, 262144
    mov     r9d, 4096

    call    gr_adaptive_chunk

    cmp     rax, 262144
    jne     fail_7

    ; Test 8: Insufficient memory.

    mov     ecx, 100
    mov     edx, 200
    xor     r8d, r8d
    mov     r9d, 1

    call    gr_adaptive_chunk

    test    rax, rax
    jnz     fail_8

    ; Test 9: Streaming estimate: 1MB at 1MB/sec = 1 second = 1000000 microseconds

    mov     ecx, 1000000
    mov     edx, 1000000

    call    gr_stream_cost

    cmp     rax, 1000000
    jne     fail_9

    xor     ecx, ecx
    jmp     finish

fail_1:

    mov     ecx, 1
    jmp     finish

fail_2:

    mov     ecx, 2
    jmp     finish

fail_3:

    mov     ecx, 3
    jmp     finish

fail_4:

    mov     ecx, 4
    jmp     finish

fail_5:

    mov     ecx, 5
    jmp     finish

fail_6:

    mov     ecx, 6
    jmp     finish

fail_7:

    mov     ecx, 7
    jmp     finish

fail_8:

    mov     ecx, 8
    jmp     finish

fail_9:

    mov     ecx, 9

finish:

    call    ExitProcess

mainCRTStartup ENDP

END

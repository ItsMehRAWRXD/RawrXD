option casemap:none
EXTERN hx_route:PROC
EXTERN ExitProcess:PROC

.data
scores REAL4 1.0, 4.0, 2.0, -1.0
bad_scores DWORD 03f800000h, 07f800001h, 040000000h, 00000000h
tie_scores REAL4 1.0, 1.0, 1.0, 1.0
zero REAL4 0.0
lower REAL4 0.999
upper REAL4 1.001
align 8
picks BYTE 16 DUP(0)

.code
main PROC
    sub rsp, 28h
    lea rcx, scores
    mov edx, 4
    mov r8d, 2
    lea r9, picks
    call hx_route
    test eax, eax
    jz fail
    cmp DWORD PTR [picks], 1
    jne fail
    cmp DWORD PTR [picks+8], 2
    jne fail
    movss xmm0, DWORD PTR [picks+4]
    movss xmm1, DWORD PTR [picks+12]
    movaps xmm2, xmm0
    addss xmm2, xmm1
    comiss xmm0, DWORD PTR [zero]
    jbe fail
    comiss xmm1, DWORD PTR [zero]
    jbe fail
    comiss xmm2, DWORD PTR [lower]
    jb fail
    comiss xmm2, DWORD PTR [upper]
    ja fail
    ; Null input must fail closed.
    xor ecx, ecx
    mov edx, 4
    mov r8d, 2
    lea r9, picks
    call hx_route
    test eax, eax
    jnz fail
    ; k > n must fail closed.
    lea rcx, scores
    mov edx, 2
    mov r8d, 3
    call hx_route
    test eax, eax
    jnz fail
    ; NaN score must fail closed.
    lea rcx, bad_scores
    mov edx, 4
    mov r8d, 2
    call hx_route
    test eax, eax
    jnz fail
    ; Equal scores must resolve deterministically to lowest IDs.
    lea rcx, tie_scores
    mov edx, 4
    mov r8d, 2
    lea r9, picks
    call hx_route
    test eax, eax
    jz fail
    cmp DWORD PTR [picks], 0
    jne fail
    cmp DWORD PTR [picks+8], 1
    jne fail
    ; Endurance: repeated valid routing after rejected inputs.
    mov r12d, 10000
route_endurance:
    lea rcx, scores
    mov edx, 4
    mov r8d, 2
    lea r9, picks
    call hx_route
    test eax, eax
    jz fail
    dec r12d
    jnz route_endurance
    mov ecx, 0
    call ExitProcess
fail:
    mov ecx, 1
    call ExitProcess
main ENDP
END

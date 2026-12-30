option casemap:none
; Counterexample correction: a program fitted on incomplete data is wrong for
; x > y, and one counterexample makes gv3_revise replace it with min(x, y).
EXTERN gs_fit:PROC
EXTERN gs_eval:PROC
EXTERN gv3_revise:PROC
EXTERN ExitProcess:PROC
PUBLIC mainCRTStartup

.data
ALIGN 8
desc LABEL BYTE
    dd 2, 1
    dq 3, 5, 3
    dq 2, 9, 2
    dq 18 dup(0)
    dq 21, 55, 21
    dq 21 dup(0)
cases LABEL QWORD
    dq 0, 0
    dq 100, 20
    dq 20, 100
    dq 42, 42
    dq 0FFFFFFFFFFFFFFFFh, 0
    dq 0FFFFFFFFFFFFFFFFh, 0FFFFFFFFFFFFFFFFh
    dq 8000000000000000h, 7FFFFFFFFFFFFFFFh
CASES EQU ($-cases)/16
counter dq 100, 20, 20
agree dq 4, 8, 4
clash dq 3, 5, 99
prog db 64 dup(0)
before db 64 dup(0)
result dq 0

.code
mainCRTStartup PROC
    push rbx
    push rsi
    push rdi
    sub rsp, 20h
    lea rcx, desc
    mov edx, 392
    lea r8, prog
    call gs_fit
    mov ebx, 40
    cmp eax, 1
    jne done
    ; The incomplete fit must disagree with the counterexample.
    lea rcx, prog
    mov edx, 100
    mov r8d, 20
    lea r9, result
    call gs_eval
    mov ebx, 41
    cmp qword ptr [result], 20
    je done
    ; A consistent example leaves the program alone.
    lea rcx, desc
    lea rdx, prog
    lea r8, agree
    call gv3_revise
    mov ebx, 42
    cmp eax, 1
    jne done
    lea rcx, desc
    lea rdx, prog
    lea r8, counter
    call gv3_revise
    mov ebx, 43
    cmp eax, 2
    jne done
    xor esi, esi
check:
    lea rdi, cases
    mov rcx, rsi
    shl rcx, 4
    add rdi, rcx
    lea rcx, prog
    mov rdx, [rdi]
    mov r8, [rdi+8]
    lea r9, result
    call gs_eval
    mov ebx, 44
    cmp eax, 1
    jne done
    mov rax, [rdi]
    cmp rax, [rdi+8]
    cmova rax, [rdi+8]
    cmp rax, [result]
    jne done
    inc esi
    cmp esi, CASES
    jb check
    ; A contradictory example is rejected without changing the program.
    lea rsi, prog
    lea rdi, before
    mov ecx, 8
    rep movsq
    lea rcx, desc
    lea rdx, prog
    lea r8, clash
    call gv3_revise
    mov ebx, 45
    test eax, eax
    jnz done
    lea rsi, prog
    lea rdi, before
    mov ecx, 8
    repe cmpsq
    jne done
    xor ebx, ebx
done:
    mov ecx, ebx
    call ExitProcess
    int 3
mainCRTStartup ENDP
END

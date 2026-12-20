OPTION CASEMAP:NONE
EXTERN X1111_Q4K_Split:PROC
EXTERN X1111_Q6K_Split:PROC
EXTERN X1111_F32_Split:PROC
EXTERN X1111_F32_Join:PROC
EXTERN X1111_Q4K_Transpose:PROC
EXTERN ExitProcess:PROC
PUBLIC mainCRTStartup

.data
q4in BYTE 144 DUP(0A5h)
q4out BYTE 144 DUP(0CCh)
q6in BYTE 210 DUP(05Ah)
q6out BYTE 210 DUP(0CCh)
transin BYTE 8,7,6,5,4,3,2,1, 18,17,16,15,14,13,12,11
transout BYTE 16 DUP(0CCh)
sign DWORD ?
expo DWORD ?
frac DWORD ?

.code
mainCRTStartup PROC
    sub rsp,28h

    lea rcx,q4in
    lea rdx,q4out
    mov r8d,144
    call X1111_Q4K_Split
    test eax,eax
    jnz fail
    lea rcx,q4in
    lea rdx,q4out
    mov r8d,144
    call compare_bytes
    test eax,eax
    jz fail

    lea rcx,q6in
    lea rdx,q6out
    mov r8d,210
    call X1111_Q6K_Split
    test eax,eax
    jnz fail
    lea rcx,q6in
    lea rdx,q6out
    mov r8d,210
    call compare_bytes
    test eax,eax
    jz fail

    mov ecx,0FF800001h
    lea rdx,sign
    lea r8,expo
    lea r9,frac
    call X1111_F32_Split
    test eax,eax
    jnz fail
    cmp sign,1
    jne fail
    cmp expo,0FFh
    jne fail
    cmp frac,1
    jne fail
    mov ecx,sign
    mov edx,expo
    mov r8d,frac
    call X1111_F32_Join
    cmp eax,0FF800001h
    jne fail

    lea rcx,transin
    lea rdx,transout
    mov r8d,2
    mov r9d,8
    call X1111_Q4K_Transpose
    test eax,eax
    jnz fail
    mov ecx,0
    mov edx,0
    ; deterministic transposition output starts with the first byte of each block
    cmp byte ptr [transout],8
    jne fail
    cmp byte ptr [transout+1],18
    jne fail
    mov ecx,0
    mov edx,0
    xor ecx,ecx
    mov eax,0
    add rsp,28h
    mov ecx,0
    jmp ExitProcess
fail:
    add rsp,28h
    mov ecx,1
    jmp ExitProcess
mainCRTStartup ENDP

; RCX=left, RDX=right, R8D=count. EAX=1 equal, 0 mismatch.
compare_bytes PROC
    test rcx,rcx
    jz short cmp_bad
    test rdx,rdx
    jz short cmp_bad
    xor r9d,r9d
cmp_loop:
    mov al,byte ptr [rcx+r9]
    cmp al,byte ptr [rdx+r9]
    jne short cmp_bad
    inc r9
    cmp r9,r8
    jb short cmp_loop
    mov eax,1
    ret
cmp_bad:
    xor eax,eax
    ret
compare_bytes ENDP
END

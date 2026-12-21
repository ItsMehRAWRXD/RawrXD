OPTION CASEMAP:NONE
IFNDEF Q6_START
Q6_START EQU 0
ENDIF
IFNDEF Q6_END
Q6_END EQU 256
ENDIF
EXTERN X1111_Q4K_Split:PROC
EXTERN X1111_Q4K_Join:PROC
EXTERN X1111_Q6K_Split:PROC
EXTERN X1111_Q6K_Join:PROC
EXTERN X1111_F32_Split:PROC
EXTERN X1111_F32_Join:PROC
EXTERN X1111_F32_StreamSplit:PROC
EXTERN X1111_F32_StreamJoin:PROC
EXTERN X1111_Q4K_NibbleSplit:PROC
EXTERN X1111_Q4K_NibbleJoin:PROC
EXTERN X1111_Q6K_PlaneSplit:PROC
EXTERN X1111_Q6K_PlaneJoin:PROC
EXTERN X1111_Q4K_Transpose:PROC
EXTERN ExitProcess:PROC
PUBLIC mainCRTStartup

.data
q4in BYTE 16 DUP(0A5h),0A3h,0B7h,126 DUP(0A5h)
q4out BYTE 144 DUP(0CCh)
q4round BYTE 144 DUP(0CCh)
q6in BYTE 210 DUP(05Ah)
q6out BYTE 210 DUP(0CCh)
q6round BYTE 210 DUP(0CCh)
transin BYTE 8,7,6,5,4,3,2,1, 18,17,16,15,14,13,12,11
transout BYTE 16 DUP(0CCh)
sign DWORD ?
expo DWORD ?
frac DWORD ?
f32src DWORD 00000000h,080000000h,03F800000h,0BF800000h,00000001h,07F800000h,07FC12345h,0FFFFFFFFh
f32sign BYTE 8 DUP(0)
f32exp BYTE 8 DUP(0)
f32frac DWORD 8 DUP(0)
f32recon DWORD 8 DUP(0)
q4plane BYTE 144 DUP(0CCh)
q4recon BYTE 144 DUP(0CCh)
q4case DWORD 0
q4canary BYTE 16 DUP(0A5h)
q6canon BYTE 210 DUP(0)
q6planes BYTE 210 DUP(0CCh)
q6recon BYTE 210 DUP(0CCh)
q6oracle BYTE 210 DUP(0CCh)
q6case DWORD 0

.code
mainCRTStartup PROC
    sub rsp,28h

    lea rcx,q4in
    lea rdx,q4out
    mov r8d,144
    call X1111_Q4K_Split
    test eax,eax
    jnz fail11
    cmp byte ptr [q4out+16],73h
    jne fail13
    cmp byte ptr [q4out+80],0BAh
    jne fail13
    lea rcx,q4out
    lea rdx,q4round
    mov r8d,144
    call X1111_Q4K_Join
    test eax,eax
    jnz fail12
    lea rcx,q4in
    lea rdx,q4round
    mov r8d,144
    call compare_bytes
    test eax,eax
    jz fail12

    lea rcx,q6in
    lea rdx,q6out
    mov r8d,210
    call X1111_Q6K_Split
    test eax,eax
    jnz fail21
    cmp byte ptr [q6out+16],5Ah
    jne fail23
    cmp byte ptr [q6out+18],5Ah
    jne fail23
    lea rcx,q6out
    lea rdx,q6round
    mov r8d,210
    call X1111_Q6K_Join
    test eax,eax
    jnz fail22
    lea rcx,q6in
    lea rdx,q6round
    mov r8d,210
    call compare_bytes
    test eax,eax
    jz fail22

IFNDEF Q6_ONLY
IFNDEF FAST_REGRESSION
    ; High-volume bounded synthetic campaign. Real tensor counters remain separate.
    mov r12d,1000000
mass_q4:
    lea rcx,q4in
    lea rdx,q4out
    mov r8d,144
    call X1111_Q4K_Split
    test eax,eax
    jnz fail51
    dec r12d
    jnz mass_q4
    mov r12d,1000000
mass_q6:
    lea rcx,q6in
    lea rdx,q6out
    mov r8d,210
    call X1111_Q6K_Split
    test eax,eax
    jnz fail52
    dec r12d
    jnz mass_q6
ENDIF
ENDIF

    mov ecx,0FF800001h
    lea rdx,sign
    lea r8,expo
    lea r9,frac
    call X1111_F32_Split
    test eax,eax
    jnz fail31
    cmp sign,1
    jne fail32
    cmp expo,0FFh
    jne fail33
    cmp frac,1
    jne fail34
    mov ecx,sign
    mov edx,expo
    mov r8d,frac
    call X1111_F32_Join
    cmp eax,0FF800001h
    jne fail35

    lea rcx,f32src
    mov edx,8
    lea r8,f32sign
    lea r9,f32exp
    lea rax,f32frac
    mov qword ptr [rsp+20h],rax
    call X1111_F32_StreamSplit
    test eax,eax
    jnz fail61
    cmp byte ptr [f32sign],0
    jne fail62
    cmp byte ptr [f32sign+1],1
    jne fail62
    cmp byte ptr [f32exp+2],127
    jne fail63
    cmp dword ptr [f32frac+6*4],412345h
    jne fail64
    lea rcx,f32sign
    lea rdx,f32exp
    lea r8,f32frac
    mov r9d,8
    lea rax,f32recon
    mov qword ptr [rsp+20h],rax
    call X1111_F32_StreamJoin
    test eax,eax
    jnz fail65
    lea rcx,f32src
    lea rdx,f32recon
    mov r8d,32
    call compare_bytes
    test eax,eax
    jz fail66

IFNDEF Q6_ONLY
    ; Exhaustive two-byte nibble oracle: all 65,536 ordered byte pairs.
    mov dword ptr [q4case],0
q4_pairs:
    mov eax,dword ptr [q4case]
    mov byte ptr [q4in+10h],al
    shr eax,8
    mov byte ptr [q4in+11h],al
    lea rcx,q4in
    lea rdx,q4plane
    mov r8d,144
    call X1111_Q4K_NibbleSplit
    test eax,eax
    jnz fail71
    movzx eax,byte ptr [q4in+10h]
    movzx ecx,byte ptr [q4in+11h]
    mov edx,eax
    and eax,0fh
    and ecx,0fh
    shl ecx,4
    or eax,ecx
    cmp byte ptr [q4plane+10h],al
    jne fail75
    mov ecx,edx
    shr ecx,4
    movzx eax,byte ptr [q4in+11h]
    shr eax,4
    shl eax,4
    or ecx,eax
    cmp byte ptr [q4plane+50h],cl
    jne fail75
    lea rcx,q4in
    lea rdx,q4plane
    mov r8d,16
    call compare_bytes
    test eax,eax
    jz fail76
    mov byte ptr [q6canon+109],0Dh
    mov byte ptr [q6canon+173],08h
    lea rcx,q6canon
    lea rdx,q6planes
    mov r8d,210
    call X1111_Q6K_PlaneSplit
    test eax,eax
    jnz fail81
    cmp byte ptr [q6planes+21],20h
    jne fail821
    cmp byte ptr [q6planes+53],0
    jne fail822
    cmp byte ptr [q6planes+85],20h
    jne fail823
    cmp byte ptr [q6planes+117],20h
    jne fail824
    cmp byte ptr [q6planes+149],0
    jne fail825
    cmp byte ptr [q6planes+181],20h
    jne fail826
    lea rcx,q6planes
    lea rdx,q6recon
    mov r8d,210
    call X1111_Q6K_PlaneJoin
    test eax,eax
    jnz fail83
    lea rcx,q6canon
    lea rdx,q6recon
    mov r8d,210
    call compare_bytes
    test eax,eax
    jz fail84

    ; Exhaustive logical position/code campaign: 256 positions x 64 codes.
    mov dword ptr [q6case],Q6_START*64
q6_cases:
    lea r10,q6canon
    lea r15,q6canon
    xor eax,eax
    mov r11d,24
q6_clear:
    mov qword ptr [r10],rax
    add r10,8
    dec r11d
    jnz q6_clear
    mov eax,dword ptr [q6case]
    mov r10d,eax
    shr r10d,6
    and eax,3fh
    mov r11d,eax
    mov eax,r10d
    shr eax,7
    mov ecx,r10d
    shr ecx,5
    and ecx,3
    mov r14d,ecx
    mov edx,ecx
    and edx,1
    imul edx,32
    mov esi,eax
    imul esi,64
    add edx,esi
    mov esi,r10d
    and esi,31
    add edx,esi
    mov esi,r14d
    shr esi,1
    imul esi,4
    mov edi,r11d
    and edi,0fh
    mov ecx,esi
    shl edi,cl
    or byte ptr [r15+rdx],dil
    mov ecx,r11d
    shr ecx,4
    mov edx,ecx
    mov eax,r14d
    imul eax,2
    mov ecx,eax
    shl edx,cl
    mov ecx,edx
    mov eax,r10d
    shr eax,7
    imul eax,32
    add eax,128
    mov edx,r10d
    and edx,31
    add eax,edx
    or byte ptr [r15+rax],cl
    lea rcx,q6canon
    lea rdx,q6planes
    mov r8d,210
    call X1111_Q6K_PlaneSplit
    test eax,eax
    jnz fail91
    lea r10,q6oracle
    xor eax,eax
    mov r11d,24
q6o_zero:
    mov qword ptr [r10],rax
    add r10,8
    dec r11d
    jnz q6o_zero
    lea r15,q6canon
    lea r14,q6oracle
    mov rax,qword ptr [r15+192]
    mov qword ptr [r14+192],rax
    mov rax,qword ptr [r15+200]
    mov qword ptr [r14+200],rax
    movzx eax,word ptr [r15+208]
    mov word ptr [r14+208],ax
    mov eax,dword ptr [q6case]
    mov r10d,eax
    shr r10d,6
    and eax,3fh
    mov r11d,eax
    mov r9d,0
q6o_plane:
    mov eax,r9d
    imul eax,32
    mov ecx,r10d
    shr ecx,3
    add eax,ecx
    movzx edx,byte ptr [r14+rax]
    mov ecx,r9d
    mov eax,r11d
    shr eax,cl
    and eax,1
    mov ecx,r10d
    and ecx,7
    shl eax,cl
    or edx,eax
    ; recompute destination offset because EAX now contains the bit value
    mov eax,r9d
    imul eax,32
    mov ecx,r10d
    shr ecx,3
    add eax,ecx
    mov byte ptr [r14+rax],dl
    inc r9d
    cmp r9d,6
    jb q6o_plane
    lea rcx,q6planes
    lea rdx,q6oracle
    mov r8d,210
    call compare_bytes
    test eax,eax
    jz fail94
    lea rcx,q6planes
    lea rdx,q6recon
    mov r8d,210
    call X1111_Q6K_PlaneJoin
    test eax,eax
    jnz fail92
    lea rcx,q6canon
    lea rdx,q6recon
    mov r8d,210
    call compare_bytes
    test eax,eax
    jz fail93
    mov eax,dword ptr [q6case]
    inc eax
    mov dword ptr [q6case],eax
    cmp eax,Q6_END*64
    jb q6_cases
    lea rcx,q4plane
    lea rdx,q4recon
    mov r8d,144
    call X1111_Q4K_NibbleJoin
    test eax,eax
    jnz fail72
    lea rcx,q4in
    lea rdx,q4recon
    mov r8d,144
    call compare_bytes
    test eax,eax
    jz fail73
    mov eax,dword ptr [q4case]
    inc eax
    mov dword ptr [q4case],eax
    cmp eax,10000h
    jb q4_pairs
    mov eax,dword ptr [q4canary]
    cmp eax,0A5A5A5A5h
    jne fail74
ENDIF

IFNDEF Q6_ONLY
    lea rcx,transin
    lea rdx,transout
    mov r8d,2
    mov r9d,8
    call X1111_Q4K_Transpose
    test eax,eax
    jnz fail41
    mov ecx,0
    mov edx,0
    ; deterministic transposition output starts with the first byte of each block
    cmp byte ptr [transout],8
    jne fail42
    cmp byte ptr [transout+1],18
    jne fail43
ENDIF
    mov ecx,0
    mov edx,0
    xor ecx,ecx
    mov eax,0
    add rsp,28h
    mov ecx,0
    jmp ExitProcess
fail:
    add rsp,28h
    jmp ExitProcess
fail11: mov ecx,11
    jmp fail
fail12: mov ecx,12
    jmp fail
fail13: mov ecx,13
    jmp fail
fail21: mov ecx,21
    jmp fail
fail22: mov ecx,22
    jmp fail
fail23: mov ecx,23
    jmp fail
fail31: mov ecx,31
    jmp fail
fail32: mov ecx,32
    jmp fail
fail33: mov ecx,33
    jmp fail
fail34: mov ecx,34
    jmp fail
fail35: mov ecx,35
    jmp fail
fail41: mov ecx,41
    jmp fail
fail42: movzx ecx,byte ptr [transout]
    add ecx,4200
    jmp fail
fail43: mov ecx,43
    jmp fail
fail51: mov ecx,51
    jmp fail
fail52: mov ecx,52
    jmp fail
fail61: mov ecx,61
    jmp fail
fail62: mov ecx,62
    jmp fail
fail63: mov ecx,63
    jmp fail
fail64: mov ecx,64
    jmp fail
fail65: mov ecx,65
    jmp fail
fail66: mov ecx,66
    jmp fail
fail71: mov ecx,71
    jmp fail
fail72: mov ecx,72
    jmp fail
fail73: mov ecx,73
    jmp fail
fail74: mov ecx,74
    jmp fail
fail75: mov ecx,75
    jmp fail
fail76: mov ecx,76
    jmp fail
fail81: mov ecx,81
    jmp fail
fail82: mov ecx,82
    jmp fail
fail821: mov ecx,821
    jmp fail
fail822: mov ecx,822
    jmp fail
fail823: mov ecx,823
    jmp fail
fail824: mov ecx,824
    jmp fail
fail825: mov ecx,825
    jmp fail
fail826: mov ecx,826
    jmp fail
fail83: mov ecx,83
    jmp fail
fail84: mov ecx,84
    jmp fail
fail91: mov ecx,91
    jmp fail
fail92: mov ecx,92
    jmp fail
fail93: mov ecx,93
    jmp fail
fail94: mov ecx,94
    jmp fail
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

; X1111 reversible weight transforms. x64 MASM, no CRT.
; Block kernels: RCX=source, RDX=destination, R8=capacity. Buffers must not overlap.
OPTION CASEMAP:NONE
INCLUDE x1111_re02.inc

ENTERF MACRO
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    push r12
    .PUSHREG r12
    push r13
    .PUSHREG r13
    push r14
    .PUSHREG r14
    push r15
    .PUSHREG r15
    sub rsp,20h
    .ALLOCSTACK 20h
    .ENDPROLOG
ENDM

LEAVEF MACRO
    add rsp,20h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
ENDM

; Validates the block arguments and moves them to RSI=source, RDI=destination.
CHECKBLOCK MACRO bytes
    LOCAL ok,bad
    mov eax,X1111_E_NULL
    test rcx,rcx
    jz bad
    test rdx,rdx
    jz bad
    mov eax,X1111_E_CAPACITY
    cmp r8,bytes
    jb bad
    mov rsi,rcx
    mov rdi,rdx
    jmp ok
bad:
    LEAVEF
ok:
ENDM

COPYQ MACRO dst,src,count
    LOCAL again
    mov ecx,count
    lea r10,src
    lea r11,dst
again:
    mov rax,qword ptr [r10]
    mov qword ptr [r11],rax
    add r10,8
    add r11,8
    dec ecx
    jnz again
ENDM

.code

; Q4_K: [0..15] metadata, [16..79] low nibbles, [80..143] high nibbles.
X1111_Q4K_Split PROC FRAME
    ENTERF
    CHECKBLOCK X1111_Q4K_BYTES
    COPYQ <[rdi]>,<[rsi]>,2
    xor ecx,ecx
q4s_loop:
    movzx eax,byte ptr [rsi+rcx*2+16]
    movzx edx,byte ptr [rsi+rcx*2+17]
    mov r8d,eax
    and r8d,0Fh
    mov r9d,edx
    shl r9d,4
    or r8d,r9d
    mov byte ptr [rdi+rcx+16],r8b
    shr eax,4
    and edx,0F0h
    or eax,edx
    mov byte ptr [rdi+rcx+80],al
    inc ecx
    cmp ecx,64
    jb q4s_loop
    xor eax,eax
    LEAVEF
X1111_Q4K_Split ENDP

X1111_Q4K_Join PROC FRAME
    ENTERF
    CHECKBLOCK X1111_Q4K_BYTES
    COPYQ <[rdi]>,<[rsi]>,2
    xor ecx,ecx
q4j_loop:
    movzx eax,byte ptr [rsi+rcx+16]
    movzx edx,byte ptr [rsi+rcx+80]
    mov r8d,eax
    and r8d,0Fh
    mov r9d,edx
    shl r9d,4
    or r8d,r9d
    mov byte ptr [rdi+rcx*2+16],r8b
    shr eax,4
    and edx,0F0h
    or eax,edx
    mov byte ptr [rdi+rcx*2+17],al
    inc ecx
    cmp ecx,64
    jb q4j_loop
    xor eax,eax
    LEAVEF
X1111_Q4K_Join ENDP

; Same layout as X1111_Q4K_Split/Join; kept for existing callers.
X1111_Q4K_NibbleSplit PROC
    jmp X1111_Q4K_Split
X1111_Q4K_NibbleSplit ENDP

X1111_Q4K_NibbleJoin PROC
    jmp X1111_Q4K_Join
X1111_Q4K_NibbleJoin ENDP

; Q6_K: [0..17] metadata (source [192..209]), [18..209] weights (source [0..191]).
X1111_Q6K_Split PROC FRAME
    ENTERF
    CHECKBLOCK X1111_Q6K_BYTES
    COPYQ <[rdi]>,<[rsi+192]>,2
    movzx eax,word ptr [rsi+208]
    mov word ptr [rdi+16],ax
    COPYQ <[rdi+18]>,<[rsi]>,24
    xor eax,eax
    LEAVEF
X1111_Q6K_Split ENDP

X1111_Q6K_Join PROC FRAME
    ENTERF
    CHECKBLOCK X1111_Q6K_BYTES
    COPYQ <[rdi+192]>,<[rsi]>,2
    movzx eax,word ptr [rsi+16]
    mov word ptr [rdi+208],ax
    COPYQ <[rdi]>,<[rsi+18]>,24
    xor eax,eax
    LEAVEF
X1111_Q6K_Join ENDP

; RCX=bits, RDX=sign*, R8=exponent*, R9=fraction*.
X1111_F32_Split PROC
    mov eax,X1111_E_NULL
    test rdx,rdx
    jz f32s_out
    test r8,r8
    jz f32s_out
    test r9,r9
    jz f32s_out
    mov r10d,ecx
    shr r10d,31
    mov dword ptr [rdx],r10d
    mov r10d,ecx
    shr r10d,23
    and r10d,0FFh
    mov dword ptr [r8],r10d
    and ecx,7FFFFFh
    mov dword ptr [r9],ecx
    xor eax,eax
f32s_out:
    ret
X1111_F32_Split ENDP

; RCX=sign, RDX=exponent, R8=fraction. Returns original bits in EAX.
X1111_F32_Join PROC
    and ecx,1
    shl ecx,31
    and edx,0FFh
    shl edx,23
    and r8d,7FFFFFh
    mov eax,ecx
    or eax,edx
    or eax,r8d
    ret
X1111_F32_Join ENDP

; RCX=source uint32[count], RDX=count, R8=sign bytes, R9=exponent bytes,
; [RSP+28h]=fraction uint32[count].
X1111_F32_StreamSplit PROC FRAME
    ENTERF
    mov r10,qword ptr [rsp+80h]
    mov eax,X1111_E_NULL
    test rcx,rcx
    jz fss_out
    test r8,r8
    jz fss_out
    test r9,r9
    jz fss_out
    test r10,r10
    jz fss_out
    mov eax,X1111_E_CAPACITY
    mov r11,100000000000h
    cmp rdx,r11
    ja fss_out
    xor r11d,r11d
    test rdx,rdx
    jz fss_done
fss_loop:
    mov eax,dword ptr [rcx+r11*4]
    mov ebx,eax
    shr ebx,31
    mov byte ptr [r8+r11],bl
    mov ebx,eax
    shr ebx,23
    mov byte ptr [r9+r11],bl
    and eax,7FFFFFh
    mov dword ptr [r10+r11*4],eax
    inc r11
    cmp r11,rdx
    jb fss_loop
fss_done:
    xor eax,eax
fss_out:
    LEAVEF
X1111_F32_StreamSplit ENDP

; RCX=sign bytes, RDX=exponent bytes, R8=fraction uint32[count], R9=count,
; [RSP+28h]=destination uint32[count].
X1111_F32_StreamJoin PROC FRAME
    ENTERF
    mov r10,qword ptr [rsp+80h]
    mov eax,X1111_E_NULL
    test rcx,rcx
    jz fsj_out
    test rdx,rdx
    jz fsj_out
    test r8,r8
    jz fsj_out
    test r10,r10
    jz fsj_out
    mov eax,X1111_E_CAPACITY
    mov r11,100000000000h
    cmp r9,r11
    ja fsj_out
    xor r11d,r11d
    test r9,r9
    jz fsj_done
fsj_loop:
    movzx eax,byte ptr [rcx+r11]
    and eax,1
    shl eax,31
    movzx ebx,byte ptr [rdx+r11]
    shl ebx,23
    or eax,ebx
    mov ebx,dword ptr [r8+r11*4]
    and ebx,7FFFFFh
    or eax,ebx
    mov dword ptr [r10+r11*4],eax
    inc r11
    cmp r11,r9
    jb fsj_loop
fsj_done:
    xor eax,eax
fsj_out:
    LEAVEF
X1111_F32_StreamJoin ENDP

; Same-size F32 layout for n values, four planes of n bytes each:
; exponent, mantissa[7:0], mantissa[15:8], sign<<7 | mantissa[22:16].
; RCX=source, RDX=destination, R8=count, R9=capacity in bytes.
CHECKF32 MACRO
    LOCAL ok,bad
    mov eax,X1111_E_NULL
    test rcx,rcx
    jz bad
    test rdx,rdx
    jz bad
    mov eax,X1111_E_CAPACITY
    mov r11,100000000000h
    cmp r8,r11
    ja bad
    lea r11,[r8*4]
    cmp r9,r11
    jb bad
    mov rsi,rcx
    mov rdi,rdx
    lea r12,[r8+r8*2]
    xor r11d,r11d
    jmp ok
bad:
    LEAVEF
ok:
ENDM

X1111_F32_PlaneSplit PROC FRAME
    ENTERF
    CHECKF32
    test r8,r8
    jz fps_done
fps_loop:
    mov eax,dword ptr [rsi+r11*4]
    mov ebx,eax
    shr ebx,23
    mov byte ptr [rdi+r11],bl
    lea rcx,[rdi+r11]
    mov byte ptr [rcx+r8],al
    mov ebx,eax
    shr ebx,8
    mov byte ptr [rcx+r8*2],bl
    mov ebx,eax
    shr ebx,16
    and ebx,7Fh
    shr eax,24
    and eax,80h
    or eax,ebx
    mov byte ptr [rcx+r12],al
    inc r11
    cmp r11,r8
    jb fps_loop
fps_done:
    xor eax,eax
    LEAVEF
X1111_F32_PlaneSplit ENDP

X1111_F32_PlaneJoin PROC FRAME
    ENTERF
    CHECKF32
    test r8,r8
    jz fpj_done
fpj_loop:
    lea rcx,[rsi+r11]
    movzx eax,byte ptr [rcx]
    shl eax,23
    movzx ebx,byte ptr [rcx+r8]
    or eax,ebx
    movzx ebx,byte ptr [rcx+r8*2]
    shl ebx,8
    or eax,ebx
    movzx ebx,byte ptr [rcx+r12]
    mov edx,ebx
    and edx,80h
    shl edx,24
    or eax,edx
    and ebx,7Fh
    shl ebx,16
    or eax,ebx
    mov dword ptr [rdi+r11*4],eax
    inc r11
    cmp r11,r8
    jb fpj_loop
fpj_done:
    xor eax,eax
    LEAVEF
X1111_F32_PlaneJoin ENDP

; Q6_K six bit planes: plane p occupies [32p..32p+31], bit i of the plane is
; bit p of weight i. Metadata stays at [192..209]. Scalar reference kernels.
X1111_Q6K_PlaneSplit PROC FRAME
    ENTERF
    CHECKBLOCK X1111_Q6K_BYTES
    mov r12,rcx
    mov r13,rdx
    xor eax,eax
    mov r9d,24
q6ps_zero:
    mov qword ptr [r13+rax],0
    add rax,8
    dec r9d
    jnz q6ps_zero
    mov rax,qword ptr [r12+192]
    mov qword ptr [r13+192],rax
    mov rax,qword ptr [r12+200]
    mov qword ptr [r13+200],rax
    movzx eax,word ptr [r12+208]
    mov word ptr [r13+208],ax
    xor r10d,r10d
q6ps_i:
    mov r15d,r10d
    shr r15d,7
    mov r14d,r10d
    shr r14d,5
    and r14d,3
    mov eax,r14d
    and eax,1
    imul eax,32
    mov ecx,r15d
    imul ecx,64
    add eax,ecx
    mov ecx,r10d
    and ecx,31
    add eax,ecx
    movzx edx,byte ptr [r12+rax]
    mov eax,r14d
    shr eax,1
    imul eax,4
    mov ecx,eax
    mov eax,edx
    shr eax,cl
    and eax,0fh
    mov r11d,eax
    mov eax,r15d
    imul eax,32
    add eax,128
    mov ecx,r10d
    and ecx,31
    add eax,ecx
    movzx edx,byte ptr [r12+rax]
    mov eax,r14d
    imul eax,2
    mov ecx,eax
    mov eax,edx
    shr eax,cl
    and eax,3
    shl eax,4
    or r11d,eax
    mov r14d,r10d
    and r14d,7
    xor r9d,r9d
q6ps_p:
    mov eax,r9d
    imul eax,32
    mov ecx,r10d
    shr ecx,3
    add eax,ecx
    movzx edx,byte ptr [r13+rax]
    mov ecx,r9d
    mov eax,r11d
    shr eax,cl
    and eax,1
    mov ecx,r14d
    shl eax,cl
    or edx,eax
    mov eax,r9d
    imul eax,32
    mov ecx,r10d
    shr ecx,3
    add eax,ecx
    or byte ptr [r13+rax],dl
    inc r9d
    cmp r9d,6
    jb q6ps_p
    inc r10d
    cmp r10d,256
    jb q6ps_i
    xor eax,eax
    LEAVEF
q6ps_bad: mov eax,1
    jmp q6ps_out
q6ps_cap: mov eax,2
q6ps_out:
    LEAVEF
X1111_Q6K_PlaneSplit ENDP

X1111_Q6K_PlaneJoin PROC FRAME
    ENTERF
    CHECKBLOCK X1111_Q6K_BYTES
    mov r12,rcx
    mov r13,rdx
    xor eax,eax
    mov r9d,24
q6pj_zero:
    mov qword ptr [r13+rax],0
    add rax,8
    dec r9d
    jnz q6pj_zero
    mov rax,qword ptr [r12+192]
    mov qword ptr [r13+192],rax
    mov rax,qword ptr [r12+200]
    mov qword ptr [r13+200],rax
    movzx eax,word ptr [r12+208]
    mov word ptr [r13+208],ax
    xor r10d,r10d
q6pj_i:
    xor r11d,r11d
    xor r9d,r9d
q6pj_p:
    mov eax,r9d
    imul eax,32
    mov ecx,r10d
    shr ecx,3
    add eax,ecx
    movzx edx,byte ptr [r12+rax]
    mov ecx,r10d
    and ecx,7
    shr edx,cl
    and edx,1
    mov ecx,r9d
    shl edx,cl
    or r11d,edx
    inc r9d
    cmp r9d,6
    jb q6pj_p
    mov r15d,r10d
    shr r15d,7
    mov r14d,r10d
    shr r14d,5
    and r14d,3
    mov eax,r14d
    and eax,1
    imul eax,32
    mov ecx,r15d
    imul ecx,64
    add eax,ecx
    mov ecx,r10d
    and ecx,31
    add eax,ecx
    mov ecx,r14d
    shr ecx,1
    imul ecx,4
    mov edx,r11d
    and edx,0fh
    shl edx,cl
    or byte ptr [r13+rax],dl
    mov eax,r15d
    imul eax,32
    add eax,128
    mov ecx,r10d
    and ecx,31
    add eax,ecx
    mov ecx,r14d
    imul ecx,2
    mov edx,r11d
    shr edx,4
    shl edx,cl
    or byte ptr [r13+rax],dl
    inc r10d
    cmp r10d,256
    jb q6pj_i
    xor eax,eax
    LEAVEF
q6pj_bad: mov eax,1
    jmp q6pj_out
q6pj_cap: mov eax,2
q6pj_out:
    LEAVEF
X1111_Q6K_PlaneJoin ENDP

; Word-parallel Q6_K plane kernels. Eight weights are handled per 64-bit word.
; R12=0x0101..01, R13=gather multiplier, R14=0x0F0F..0F, R15=0x0303..03.
LOADMASKS MACRO
    mov r12,0101010101010101h
    mov r13,0102040810204080h
    mov r14,0F0F0F0F0F0F0F0Fh
    mov r15,0303030303030303h
    COPYQ <[rdi+192]>,<[rsi+192]>,2
    movzx eax,word ptr [rsi+208]
    mov word ptr [rdi+208],ax
    xor r11d,r11d
ENDM

; R11 = output byte index 0..31. Sets R8=ql offset, R9=qh offset,
; EBX=ql shift, EDX=qh shift.
LOCATEQ6 MACRO
    mov eax,r11d
    and eax,0Fh
    lea r8,[rax*8]
    mov r9,r8
    and r8d,3Fh
    and r9d,1Fh
    add r9d,128
    mov ebx,eax
    shr ebx,3
    shl ebx,2
    mov edx,eax
    shr edx,2
    shl edx,1
    test r11d,10h
    jz @F
    add r8d,64
    add r9d,32
@@:
ENDM

GATHER MACRO bitno
    mov rax,r10
    shr rax,bitno
    and rax,r12
    imul rax,r13
    shr rax,56
    mov byte ptr [rdi+r11+bitno*32],al
ENDM

X1111_Q6K_PlaneSplitFast PROC FRAME
    ENTERF
    CHECKBLOCK X1111_Q6K_BYTES
    LOADMASKS
qfs_loop:
    LOCATEQ6
    mov r10,qword ptr [rsi+r8]
    mov ecx,ebx
    shr r10,cl
    and r10,r14
    mov rax,qword ptr [rsi+r9]
    mov ecx,edx
    shr rax,cl
    and rax,r15
    shl rax,4
    or r10,rax
    GATHER 0
    GATHER 1
    GATHER 2
    GATHER 3
    GATHER 4
    GATHER 5
    inc r11d
    cmp r11d,32
    jb qfs_loop
    xor eax,eax
    LEAVEF
X1111_Q6K_PlaneSplitFast ENDP

SPREAD MACRO bitno
    movzx eax,byte ptr [rsi+r11+bitno*32]
    imul rax,r12
    and rax,r13
    add rax,qword ptr [rsp+60h]
    shr rax,7
    and rax,r12
    shl rax,bitno
    or r10,rax
ENDM

X1111_Q6K_PlaneJoinFast PROC FRAME
    ENTERF
    CHECKBLOCK X1111_Q6K_BYTES
    LOADMASKS
    mov r13,8040201008040201h
    mov rax,7F7F7F7F7F7F7F7Fh
    mov qword ptr [rsp+60h],rax     ; caller shadow space
    xor r11d,r11d
qfj_loop:
    LOCATEQ6
    xor r10d,r10d
    mov qword ptr [rsp+68h],r8
    SPREAD 0
    SPREAD 1
    SPREAD 2
    SPREAD 3
    SPREAD 4
    SPREAD 5
    mov r8,qword ptr [rsp+68h]
    mov rax,r10
    and rax,r14
    test ebx,ebx
    jnz qfj_high
    mov qword ptr [rdi+r8],rax
    jmp qfj_qh
qfj_high:
    shl rax,4
    or qword ptr [rdi+r8],rax
qfj_qh:
    shr r10,4
    and r10,r15
    test edx,edx
    jnz qfj_qhor
    mov qword ptr [rdi+r9],r10
    jmp qfj_next
qfj_qhor:
    mov ecx,edx
    shl r10,cl
    or qword ptr [rdi+r9],r10
qfj_next:
    inc r11d
    cmp r11d,32
    jb qfj_loop
    xor eax,eax
    LEAVEF
X1111_Q6K_PlaneJoinFast ENDP

; Applies one block kernel to consecutive blocks.
; RCX=kernel, RDX=source, R8=destination, R9=blocks,
; [RSP+28h]=block bytes, [RSP+30h]=capacity.
X1111_BatchApply PROC FRAME
    ENTERF
    mov r12,rcx
    mov rsi,rdx
    mov rdi,r8
    mov r13,r9
    mov r14,qword ptr [rsp+80h]
    mov r15,qword ptr [rsp+88h]
    mov eax,X1111_E_NULL
    test r12,r12
    jz ba_out
    test rsi,rsi
    jz ba_out
    test rdi,rdi
    jz ba_out
    mov eax,X1111_E_CAPACITY
    test r14,r14
    jz ba_out
    mov rax,r13
    mul r14
    jc ba_cap
    mov rcx,X1111_MAX_EXTENT
    cmp rax,rcx
    ja ba_cap
    cmp r15,rax
    jb ba_cap
    test r13,r13
    jz ba_done
ba_loop:
    mov rcx,rsi
    mov rdx,rdi
    mov r8,r14
    call r12
    test eax,eax
    jnz ba_out
    add rsi,r14
    add rdi,r14
    dec r13
    jnz ba_loop
ba_done:
    xor eax,eax
    jmp ba_out
ba_cap:
    mov eax,X1111_E_CAPACITY
ba_out:
    LEAVEF
X1111_BatchApply ENDP

; Matrix transpose. RCX=source (R8 rows of R9 bytes), RDX=destination
; (R9 rows of R8 bytes).
X1111_Q4K_Transpose PROC FRAME
    ENTERF
    mov eax,X1111_E_NULL
    test rcx,rcx
    jz tr_out
    test rdx,rdx
    jz tr_out
    test r8,r8
    jz tr_done
    test r9,r9
    jz tr_done
    mov rdi,rdx
    mov rax,r8
    mul r9
    jc tr_cap
    mov r10,X1111_MAX_EXTENT
    cmp rax,r10
    ja tr_cap
    mov rsi,rcx
    mov rbx,r8
tr_row:
    mov rdx,rdi
    xor r10d,r10d
tr_col:
    movzx eax,byte ptr [rsi+r10]
    mov byte ptr [rdx],al
    add rdx,r8
    inc r10
    cmp r10,r9
    jb tr_col
    add rsi,r9
    inc rdi
    dec rbx
    jnz tr_row
tr_done:
    xor eax,eax
    jmp tr_out
tr_cap:
    mov eax,X1111_E_CAPACITY
tr_out:
    LEAVEF
X1111_Q4K_Transpose ENDP

X1111_Q6K_Transpose PROC
    jmp X1111_Q4K_Transpose
X1111_Q6K_Transpose ENDP

X1111_Turbo_Transpose PROC
    jmp X1111_Q4K_Transpose
X1111_Turbo_Transpose ENDP

x1111_transpose_blocks PROC
    jmp X1111_Q4K_Transpose
x1111_transpose_blocks ENDP

; Inverse: same (blocks, bytes per block) arguments as the forward call.
X1111_Turbo_Untranspose PROC
    xchg r8,r9
    jmp X1111_Q4K_Transpose
X1111_Turbo_Untranspose ENDP

X1111_Q4K_Untranspose PROC
    xchg r8,r9
    jmp X1111_Q4K_Transpose
X1111_Q4K_Untranspose ENDP

X1111_Q6K_Untranspose PROC
    xchg r8,r9
    jmp X1111_Q4K_Transpose
X1111_Q6K_Untranspose ENDP

; Highest SIMD level the CPU and OS support: 1 SSE2, 2 AVX2, 3 AVX-512F.
; Informational; every kernel in this module is scalar.
X1111_Turbo_GetMode PROC FRAME
    ENTERF
    mov esi,1
    xor eax,eax
    xor ecx,ecx
    cpuid
    cmp eax,7
    jb gm_out
    mov eax,1
    xor ecx,ecx
    cpuid
    and ecx,18000000h           ; OSXSAVE and AVX
    cmp ecx,18000000h
    jne gm_out
    xor ecx,ecx
    xgetbv
    mov edi,eax
    and eax,6
    cmp eax,6
    jne gm_out
    mov eax,7
    xor ecx,ecx
    cpuid
    test ebx,20h                ; AVX2
    jz gm_out
    mov esi,2
    test ebx,10000h             ; AVX-512F
    jz gm_out
    and edi,0E6h
    cmp edi,0E6h
    jne gm_out
    mov esi,3
gm_out:
    mov eax,esi
    LEAVEF
X1111_Turbo_GetMode ENDP

; RCX=source, RDX=destination, R8=count.
X1111_Turbo_Copy PROC FRAME
    ENTERF
    mov eax,X1111_E_NULL
    test rcx,rcx
    jz tc_out
    test rdx,rdx
    jz tc_out
    mov eax,X1111_E_CAPACITY
    mov r10,X1111_MAX_EXTENT
    cmp r8,r10
    ja tc_out
    mov rsi,rcx
    mov rdi,rdx
    mov rcx,r8
    rep movsb
    xor eax,eax
tc_out:
    LEAVEF
X1111_Turbo_Copy ENDP
END

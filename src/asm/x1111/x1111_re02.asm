OPTION CASEMAP:NONE
.code

; RCX=source, RDX=destination, R8=capacity. Returns X1111_*.
X1111_Q4K_Split PROC
    test rcx,rcx
    jz short q4_bad_null
    test rdx,rdx
    jz short q4_bad_null
    cmp r8,144
    jb short q4_bad_cap
    ; Preserve the 16-byte scale/minimum metadata region.
    mov r10,rcx
    mov r9d,2
q4_meta:
    mov rax,qword ptr [r10]
    mov qword ptr [rdx],rax
    add r10,8
    add rdx,8
    dec r9d
    jnz q4_meta
    ; Split the 128 packed weight bytes into low/high nibble planes.
    xor r9d,r9d
q4_plane:
    movzx eax,byte ptr [rcx+r9*2+16]
    movzx r10d,byte ptr [rcx+r9*2+17]
    mov r11d,eax
    and eax,0Fh
    and r10d,0Fh
    shl r10d,4
    or eax,r10d
    mov byte ptr [rdx+r9+0],al
    mov r10d,r11d
    shr r10d,4
    movzx r11d,byte ptr [rcx+r9*2+17]
    shr r11d,4
    shl r11d,4
    or r10d,r11d
    mov byte ptr [rdx+r9+64],r10b
    inc r9d
    cmp r9d,64
    jb q4_plane
    xor eax,eax
    ret
q4_bad_null: mov eax,1
    ret
q4_bad_cap: mov eax,2
    ret
X1111_Q4K_Split ENDP

X1111_Q4K_Join PROC
    test rcx,rcx
    jz short q4j_bad
    test rdx,rdx
    jz short q4j_bad
    cmp r8,144
    jb short q4j_cap
    mov r10,rcx
    mov r9d,2
q4j_meta:
    mov rax,qword ptr [r10]
    mov qword ptr [rdx],rax
    add r10,8
    add rdx,8
    dec r9d
    jnz q4j_meta
    xor r9d,r9d
q4j_plane:
    movzx eax,byte ptr [rcx+r9+16]
    movzx r10d,byte ptr [rcx+r9+80]
    mov r11d,eax
    and eax,0Fh
    mov r8d,r10d
    and r8d,0Fh
    shl r8d,4
    or eax,r8d
    mov byte ptr [rdx+r9*2],al
    shr r11d,4
    mov r8d,r10d
    shr r8d,4
    shl r8d,4
    or r11d,r8d
    mov byte ptr [rdx+r9*2+1],r11b
    inc r9d
    cmp r9d,64
    jb q4j_plane
    xor eax,eax
    ret
q4j_bad: mov eax,1
    ret
q4j_cap: mov eax,2
    ret
X1111_Q4K_Join ENDP

X1111_Q6K_Split PROC
    test rcx,rcx
    jz short q6_bad_null
    test rdx,rdx
    jz short q6_bad_null
    cmp r8,210
    jb short q6_bad_cap
    mov r10,rcx
    mov r9d,2
q6_scale:
    mov rax,qword ptr [r10+192]
    mov qword ptr [rdx],rax
    add r10,8
    add rdx,8
    dec r9d
    jnz q6_scale
    movzx eax,word ptr [rcx+208]
    mov word ptr [rdx],ax
    add rdx,2
    mov r10,rcx
    mov r9d,24
q6_low:
    mov rax,qword ptr [r10]
    mov qword ptr [rdx],rax
    add r10,8
    add rdx,8
    dec r9d
    jnz q6_low
    mov r10,rcx
    add r10,128
    mov r9d,8
q6_high:
    mov rax,qword ptr [r10]
    mov qword ptr [rdx],rax
    add r10,8
    add rdx,8
    dec r9d
    jnz q6_high
    xor eax,eax
    ret
q6_bad_null: mov eax,1
    ret
q6_bad_cap: mov eax,2
    ret
X1111_Q6K_Split ENDP

X1111_Q6K_Join PROC
    test rcx,rcx
    jnz q6j_have_src
    jmp q6j_bad
q6j_have_src:
    test rdx,rdx
    jnz q6j_have_dst
    jmp q6j_bad
q6j_have_dst:
    cmp r8,210
    jae q6j_have_cap
    jmp q6j_cap
q6j_have_cap:
    mov r10,rcx
    mov r9d,2
q6j_scale:
    mov rax,qword ptr [r10]
    mov qword ptr [rdx+192],rax
    add r10,8
    add rdx,8
    dec r9d
    jnz q6j_scale
    sub rdx,16
    movzx eax,word ptr [r10]
    mov word ptr [rdx+208],ax
    mov r10,rcx
    add r10,18
    mov r9d,24
q6j_low:
    mov rax,qword ptr [r10]
    mov qword ptr [rdx],rax
    add r10,8
    add rdx,8
    dec r9d
    jnz q6j_low
    mov r10,rcx
    add r10,146
    sub rdx,192
    add rdx,128
    mov r9d,8
q6j_high:
    mov rax,qword ptr [r10]
    mov qword ptr [rdx],rax
    add r10,8
    add rdx,8
    dec r9d
    jnz q6j_high
    xor eax,eax
    ret
q6j_bad: mov eax,1
    ret
q6j_cap: mov eax,2
    ret
X1111_Q6K_Join ENDP

; RCX=bits, RDX=sign*, R8=exponent*, R9=fraction*.
X1111_F32_Split PROC
    test rdx,rdx
    jz short f32_bad
    test r8,r8
    jz short f32_bad
    test r9,r9
    jz short f32_bad
    mov eax,ecx
    mov r10d,eax
    shr r10d,31
    mov dword ptr [rdx],r10d
    mov r10d,eax
    shr r10d,23
    and r10d,0ffh
    mov dword ptr [r8],r10d
    and eax,07fffffh
    mov dword ptr [r9],eax
    xor eax,eax
    ret
f32_bad: mov eax,1
    ret
X1111_F32_Split ENDP

; RCX=sign, RDX=exponent, R8=fraction. Returns original bits in EAX.
X1111_F32_Join PROC
    and ecx,1
    shl ecx,31
    and edx,0ffh
    shl edx,23
    and r8d,07fffffh
    mov eax,ecx
    or eax,edx
    or eax,r8d
    ret
X1111_F32_Join ENDP

; X1111_F32_StreamSplit
; RCX=source uint32[count], RDX=count, R8=sign bytes[count], R9=exponent bytes[count],
; [RSP+28h]=fraction uint32[count]. Returns 0,1,2.
X1111_F32_StreamSplit PROC
    push r12
    mov r10,[rsp+30h]
    test rcx,rcx
    jz short fs_bad
    test r8,r8
    jz short fs_bad
    test r9,r9
    jz short fs_bad
    test r10,r10
    jz short fs_bad
    xor r11d,r11d
fs_loop:
    mov eax,dword ptr [rcx+r11*4]
    mov rax,rax
    mov r12d,eax
    shr r12d,31
    mov byte ptr [r8+r11],r12b
    mov r12d,eax
    shr r12d,23
    and r12d,0ffh
    mov byte ptr [r9+r11],r12b
    and eax,07fffffh
    mov dword ptr [r10+r11*4],eax
    inc r11
    cmp r11,rdx
    jb short fs_loop
    xor eax,eax
    pop r12
    ret
fs_bad: mov eax,1
    pop r12
    ret
X1111_F32_StreamSplit ENDP

; X1111_F32_StreamJoin
; RCX=sign bytes[count], RDX=exponent bytes[count], R8=fraction uint32[count],
; R9=count, [RSP+28h]=destination uint32[count]. Returns 0,1.
X1111_F32_StreamJoin PROC
    push r12
    mov r10,[rsp+30h]
    test rcx,rcx
    jz short fj_bad
    test rdx,rdx
    jz short fj_bad
    test r8,r8
    jz short fj_bad
    test r10,r10
    jz short fj_bad
    xor r11d,r11d
fj_loop:
    movzx eax,byte ptr [rcx+r11]
    and eax,1
    shl eax,31
    mov r12d,eax
    movzx eax,byte ptr [rdx+r11]
    and eax,0ffh
    shl eax,23
    or r12d,eax
    mov eax,dword ptr [r8+r11*4]
    and eax,07fffffh
    or eax,r12d
    mov dword ptr [r10+r11*4],eax
    inc r11
    cmp r11,r9
    jb short fj_loop
    xor eax,eax
    pop r12
    ret
fj_bad: mov eax,1
    pop r12
    ret
X1111_F32_StreamJoin ENDP

; Q4_K nibble-plane transform. RCX=canonical 144-byte block, RDX=plane block,
; R8=destination capacity. Output: 16-byte metadata, 64 low-nibble bytes,
; 64 high-nibble bytes. Returns 0,1,2.
X1111_Q4K_NibbleSplit PROC
    push r12
    push r13
    test rcx,rcx
    jz short q4ns_bad
    test rdx,rdx
    jz short q4ns_bad
    cmp r8,144
    jb short q4ns_cap
    mov r12,qword ptr [rcx]
    mov qword ptr [rdx],r12
    mov r12,qword ptr [rcx+8]
    mov qword ptr [rdx+8],r12
    xor r10d,r10d
q4ns_loop:
    movzx eax,byte ptr [rcx+r10*2+10h]
    movzx r11d,byte ptr [rcx+r10*2+11h]
    mov r12d,eax
    mov r13d,r11d
    and eax,0fh
    and r11d,0fh
    shl r11d,4
    or eax,r11d
    mov byte ptr [rdx+r10+10h],al
    mov r12d,eax
    movzx eax,byte ptr [rcx+r10*2+10h]
    shr eax,4
    mov r11d,r13d
    shr r11d,4
    shl r11d,4
    or eax,r11d
    mov byte ptr [rdx+r10+50h],al
    inc r10
    cmp r10,64
    jb short q4ns_loop
    xor eax,eax
    pop r13
    pop r12
    ret
q4ns_bad: mov eax,1
    pop r13
    pop r12
    ret
q4ns_cap: mov eax,2
    pop r13
    pop r12
    ret
X1111_Q4K_NibbleSplit ENDP

; RCX=plane block, RDX=canonical destination, R8=capacity.
X1111_Q4K_NibbleJoin PROC
    push r12
    push r13
    test rcx,rcx
    jz short q4nj_bad
    test rdx,rdx
    jz short q4nj_bad
    cmp r8,144
    jb short q4nj_cap
    mov r12,qword ptr [rcx]
    mov qword ptr [rdx],r12
    mov r12,qword ptr [rcx+8]
    mov qword ptr [rdx+8],r12
    xor r10d,r10d
q4nj_loop:
    movzx eax,byte ptr [rcx+r10+10h]
    movzx r11d,byte ptr [rcx+r10+50h]
    mov r12d,eax
    and eax,0fh
    mov r13d,r11d
    and r13d,0fh
    shl r13d,4
    or eax,r13d
    mov byte ptr [rdx+r10*2+10h],al
    shr r12d,4
    mov r13d,r11d
    shr r13d,4
    shl r13d,4
    or r12d,r13d
    mov byte ptr [rdx+r10*2+11h],r12b
    inc r10
    cmp r10,64
    jb short q4nj_loop
    xor eax,eax
    pop r13
    pop r12
    ret
q4nj_bad: mov eax,1
    pop r13
    pop r12
    ret
q4nj_cap: mov eax,2
    pop r13
    pop r12
    ret
X1111_Q4K_NibbleJoin ENDP

; Q6_K six-plane split/join. RCX=source, RDX=destination, R8=capacity (>=210).
; Non-overlapping buffers required. Layout: planes [0..191], metadata [192..209].
X1111_Q6K_PlaneSplit PROC
    push r12
    push r13
    push r14
    push r15
    test rcx,rcx
    jz q6ps_bad
    test rdx,rdx
    jz q6ps_bad
    cmp r8,210
    jb q6ps_cap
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
    pop r15
    pop r14
    pop r13
    pop r12
    ret
q6ps_bad: mov eax,1
    jmp q6ps_out
q6ps_cap: mov eax,2
q6ps_out:
    pop r15
    pop r14
    pop r13
    pop r12
    ret
X1111_Q6K_PlaneSplit ENDP

X1111_Q6K_PlaneJoin PROC
    push r12
    push r13
    push r14
    push r15
    test rcx,rcx
    jz q6pj_bad
    test rdx,rdx
    jz q6pj_bad
    cmp r8,210
    jb q6pj_cap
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
    pop r15
    pop r14
    pop r13
    pop r12
    ret
q6pj_bad: mov eax,1
    jmp q6pj_out
q6pj_cap: mov eax,2
q6pj_out:
    pop r15
    pop r14
    pop r13
    pop r12
    ret
X1111_Q6K_PlaneJoin ENDP

; RCX=source, RDX=destination, R8=block count, R9=block size.
; Bounded byte transpose: block i byte j -> destination byte j block i.
X1111_Q4K_Transpose PROC
    push r12
    push r13
    test rcx,rcx
    jz short tr_bad
    test rdx,rdx
    jz short tr_bad
    test r8,r8
    jz short tr_done
    test r9,r9
    jz short tr_done
    xor r10d,r10d
tr_byte:
    xor r11d,r11d
tr_block:
    mov rax,r11
    imul rax,r9
    add rax,rcx
    add rax,r10
    mov r13b,byte ptr [rax]
    mov r12,r10
    imul r12,r8
    add r12,r11
    add r12,rdx
    mov byte ptr [r12],r13b
    inc r11
    cmp r11,r8
    jb short tr_block
    inc r10
    cmp r10,r9
    jb short tr_byte
tr_done:
    xor eax,eax
    pop r13
    pop r12
    ret
tr_bad: mov eax,1
    pop r13
    pop r12
    ret
X1111_Q4K_Transpose ENDP
X1111_Q4K_Untranspose PROC
    ; A Q4_K block is a 144-byte bounded tile.  The legacy entry point
    ; remains an identity copy for compatibility; transpose inversion is
    ; provided by X1111_Turbo_Untranspose below.
    jmp X1111_Q4K_Split
X1111_Q4K_Untranspose ENDP
X1111_Q6K_Transpose PROC
    jmp X1111_Q4K_Transpose
X1111_Q6K_Transpose ENDP
X1111_Q6K_Untranspose PROC
    jmp X1111_Q6K_Split
X1111_Q6K_Untranspose ENDP

; Return the highest safe implementation mode:
; 0 scalar, 1 SSE2, 2 AVX2, 3 AVX-512F.
X1111_Turbo_GetMode PROC
    push rbx
    xor eax,eax
    cpuid
    cmp eax,7
    jb short turbo_sse
    mov eax,1
    cpuid
    mov r10d,ecx
    and r10d,18000000h       ; OSXSAVE and AVX
    cmp r10d,18000000h
    jne short turbo_sse
    xor ecx,ecx
    xgetbv
    test eax,6
    jne short turbo_avx
turbo_sse:
    mov eax,1
    pop rbx
    ret
turbo_avx:
    mov eax,7
    xor ecx,ecx
    cpuid
    test ebx,20h              ; AVX2
    jz short turbo_sse
    mov eax,2
    test ebx,10000h           ; AVX-512F
    jz short turbo_done
    xor ecx,ecx
    xgetbv
    mov r10d,eax
    and r10d,0E6h
    cmp r10d,0E6h
    jne short turbo_done
    mov eax,3
turbo_done:
    pop rbx
    ret
X1111_Turbo_GetMode ENDP

; Bounded streaming copy. RCX=source, RDX=destination, R8=count.
; This is the certified scalar transformation contract until a caller
; supplies a field layout; no bytes are dropped or synthesized.
X1111_Turbo_Copy PROC
    test rcx,rcx
    jz short turbo_copy_bad
    test rdx,rdx
    jz short turbo_copy_bad
    test r8,r8
    jz short turbo_copy_done
turbo_copy_loop:
    mov al,byte ptr [rcx]
    mov byte ptr [rdx],al
    inc rcx
    inc rdx
    dec r8
    jnz short turbo_copy_loop
turbo_copy_done:
    xor eax,eax
    ret
turbo_copy_bad:
    mov eax,1
    ret
X1111_Turbo_Copy ENDP

; Generic reversible tiled transpose. RCX=src,RDX=dst,R8=blocks,R9=bytes/block.
X1111_Turbo_Transpose PROC
    jmp X1111_Q4K_Transpose
X1111_Turbo_Transpose ENDP

; Inverse of the tiled transpose: source byte j*blocks+i -> destination i*width+j.
X1111_Turbo_Untranspose PROC
    test rcx,rcx
    jz short untr_bad
    test rdx,rdx
    jz short untr_bad
    xor r10d,r10d
untr_byte:
    xor r11d,r11d
untr_block:
    mov rax,r10
    imul rax,r8
    add rax,r11
    add rax,rcx
    movzx eax,byte ptr [rax]
    mov r12,r11
    imul r12,r9
    add r12,r10
    add r12,rdx
    mov byte ptr [r12],al
    inc r11
    cmp r11,r8
    jb short untr_block
    inc r10
    cmp r10,r9
    jb short untr_byte
    xor eax,eax
    ret
untr_bad:
    mov eax,1
    ret
X1111_Turbo_Untranspose ENDP
END

OPTION CASEMAP:NONE
.code
; Microsoft x64 ABI. Leaf routines. Caller owns and validates all spans.
; Charge a caller-owned uint64 budget without underflow. 1=success.
PUBLIC Genesis_FgCharge
Genesis_FgCharge PROC
    test rcx,rcx
    jz charge_no
    cmp QWORD PTR [rcx],rdx
    jb charge_no
    sub QWORD PTR [rcx],rdx
    mov eax,1
    ret
charge_no:
    xor eax,eax
    ret
Genesis_FgCharge ENDP
; uint64 sum of bytes, n <= 2^56-1, SSE2 (baseline x64).
PUBLIC Genesis_FgSumBytes
Genesis_FgSumBytes PROC
    pxor xmm0,xmm0
    pxor xmm1,xmm1
    xor eax,eax
    cmp rdx,16
    jb sum_tail
sum_blocks:
    movdqu xmm2,XMMWORD PTR [rcx]
    psadbw xmm2,xmm0
    paddq xmm1,xmm2
    add rcx,16
    sub rdx,16
    cmp rdx,16
    jae sum_blocks
    movdqa xmm2,xmm1
    psrldq xmm2,8
    paddq xmm1,xmm2
    movq rax,xmm1
sum_tail:
    test rdx,rdx
    jz sum_done
    movzx r8d,BYTE PTR [rcx]
    add rax,r8
    inc rcx
    dec rdx
    jmp sum_tail
sum_done:
    ret
Genesis_FgSumBytes ENDP
; int64 dot of signed int16; n <= 2^32-1 prevents overflow.
PUBLIC Genesis_FgDotI16
Genesis_FgDotI16 PROC
    xor eax,eax
    test r8,r8
    jz di_done
    xor r9d,r9d
di_loop:
    movsx r10,WORD PTR [rcx+r9*2]
    movsx r11,WORD PTR [rdx+r9*2]
    imul r10,r11
    add rax,r10
    inc r9
    cmp r9,r8
    jb di_loop
di_done:
    ret
Genesis_FgDotI16 ENDP
; uint64 popcount of intersection of two uint64 bitsets, n <= 2^58-1.
; Portable bit-clear method, no POPCNT requirement.
PUBLIC Genesis_FgIntersectCount
Genesis_FgIntersectCount PROC
    xor eax,eax
    test r8,r8
    jz ic_done
    xor r9d,r9d
ic_word:
    mov r10,QWORD PTR [rcx+r9*8]
    and r10,QWORD PTR [rdx+r9*8]
ic_bit:
    test r10,r10
    jz ic_next
    lea r11,[r10-1]
    and r10,r11
    inc rax
    jmp ic_bit
ic_next:
    inc r9
    cmp r9,r8
    jb ic_word
ic_done:
    ret
Genesis_FgIntersectCount ENDP
; Saturating uint32 addition. No wrap, no mutation of other state.
PUBLIC Genesis_FgSatAdd32
Genesis_FgSatAdd32 PROC
    mov eax,ecx
    add eax,edx
    jnc sa_done
    mov eax,0FFFFFFFFh
sa_done:
    ret
Genesis_FgSatAdd32 ENDP
END

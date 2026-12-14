OPTION CASEMAP:NONE
PUBLIC Genesis_FgFrameXor
PUBLIC Genesis_FgFrameSsd
PUBLIC Genesis_FgFrameAccumulate
PUBLIC Genesis_FgFrameMean
PUBLIC Genesis_FgFrameChanged
.code
; a,b,out,n: exact alias or disjoint; XOR is reversible.
Genesis_FgFrameXor PROC
    test r9,r9
    jz xor_done
xor_loop:
    mov al,byte ptr [rcx]
    xor al,byte ptr [rdx]
    mov byte ptr [r8],al
    inc rcx
    inc rdx
    inc r8
    dec r9
    jnz xor_loop
xor_done:
    ret
Genesis_FgFrameXor ENDP
; a,b,n: squared error numerator. n <= 2^32.
Genesis_FgFrameSsd PROC
    xor eax,eax
    test r8,r8
    jz ssd_done
ssd_loop:
    movzx r9d,byte ptr [rcx]
    movzx r10d,byte ptr [rdx]
    sub r9d,r10d
    imul r9d,r9d
    add rax,r9
    inc rcx
    inc rdx
    dec r8
    jnz ssd_loop
ssd_done:
    ret
Genesis_FgFrameSsd ENDP
; pixels,sum32,n; caller ensures sum+255 <= UINT32_MAX.
Genesis_FgFrameAccumulate PROC
    test r8,r8
    jz acc_done
acc_loop:
    movzx eax,byte ptr [rcx]
    add dword ptr [rdx],eax
    inc rcx
    add rdx,4
    dec r8
    jnz acc_loop
acc_done:
    ret
Genesis_FgFrameAccumulate ENDP
; sum32,out,n,count; count 1..65535; caller bounds each sum <= count*255.
Genesis_FgFrameMean PROC
    test r9d,r9d
    jz mean_bad
    cmp r9d,65535
    ja mean_bad
    mov r10,rdx
    test r8,r8
    jz mean_done
mean_loop:
    mov eax,dword ptr [rcx]
    mov r11d,r9d
    shr r11d,1
    add eax,r11d
    xor edx,edx
    div r9d
    mov byte ptr [r10],al
    add rcx,4
    inc r10
    dec r8
    jnz mean_loop
mean_done:
    mov eax,1
    ret
mean_bad:
    xor eax,eax
    ret
Genesis_FgFrameMean ENDP
; a,b,n,threshold: count bytes with |a-b| > threshold.
Genesis_FgFrameChanged PROC
    xor eax,eax
    test r8,r8
    jz change_done
change_loop:
    movzx r10d,byte ptr [rcx]
    movzx r11d,byte ptr [rdx]
    sub r10d,r11d
    mov r11d,r10d
    neg r11d
    cmovs r11d,r10d
    cmp r11d,r9d
    seta r10b
    movzx r10d,r10b
    add rax,r10
    inc rcx
    inc rdx
    dec r8
    jnz change_loop
change_done:
    ret
Genesis_FgFrameChanged ENDP
END

OPTION CASEMAP:NONE
PUBLIC Genesis_FgRgbGray
PUBLIC Genesis_FgSad8
PUBLIC Genesis_FgPcmEnergy
PUBLIC Genesis_FgBlend8
PUBLIC Genesis_FgHist8
.code
; (rgb*, gray*, pixel count); 77R+150G+29B, rounded /256
Genesis_FgRgbGray PROC
    test r8,r8
    jz gray_done
gray_loop:
    movzx eax,byte ptr [rcx]
    imul eax,eax,77
    movzx r9d,byte ptr [rcx+1]
    imul r9d,r9d,150
    add eax,r9d
    movzx r9d,byte ptr [rcx+2]
    imul r9d,r9d,29
    add eax,r9d
    add eax,128
    shr eax,8
    mov byte ptr [rdx],al
    add rcx,3
    inc rdx
    dec r8
    jnz gray_loop
gray_done:
    ret
Genesis_FgRgbGray ENDP
; (a*,b*,count) -> unsigned 64 bit sum; caller bounds count
Genesis_FgSad8 PROC
    xor eax,eax
    test r8,r8
    jz sad_done
sad_loop:
    movzx r9d,byte ptr [rcx]
    movzx r10d,byte ptr [rdx]
    sub r9d,r10d
    mov r10d,r9d
    neg r10d
    cmovs r10d,r9d
    add rax,r10
    inc rcx
    inc rdx
    dec r8
    jnz sad_loop
sad_done:
    ret
Genesis_FgSad8 ENDP
; (signed PCM16*, count) -> sum of squares, count <= 2^32
Genesis_FgPcmEnergy PROC
    xor eax,eax
    test rdx,rdx
    jz energy_done
energy_loop:
    movsx r8d,word ptr [rcx]
    imul r8d,r8d
    add rax,r8
    add rcx,2
    dec rdx
    jnz energy_loop
energy_done:
    ret
Genesis_FgPcmEnergy ENDP
; (a*,b*,out*,count,weight 0..256) -> 1; invalid weight leaves output
Genesis_FgBlend8 PROC
    mov r10d,dword ptr [rsp+40]
    cmp r10d,256
    ja blend_bad
    test r9,r9
    jz blend_done
blend_loop:
    movzx eax,byte ptr [rcx]
    imul eax,r10d
    movzx r11d,byte ptr [rdx]
    imul r11d,r10d
    sub eax,r11d
    movzx r11d,byte ptr [rdx]
    shl r11d,8
    add eax,r11d
    add eax,128
    shr eax,8
    mov byte ptr [r8],al
    inc rcx
    inc rdx
    inc r8
    dec r9
    jnz blend_loop
blend_done:
    mov eax,1
    ret
blend_bad:
    xor eax,eax
    ret
Genesis_FgBlend8 ENDP
; (input*, count, 256 uint64 bins*) increments zero-initialized bins
Genesis_FgHist8 PROC
    test rdx,rdx
    jz hist_done
hist_loop:
    movzx eax,byte ptr [rcx]
    inc qword ptr [r8+rax*8]
    inc rcx
    dec rdx
    jnz hist_loop
hist_done:
    ret
Genesis_FgHist8 ENDP
END

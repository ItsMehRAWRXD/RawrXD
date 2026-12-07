; Windows x64 ABI, baseline SSE2, no imports or persistent storage.
; float ReapWeightEight(const uint8_t* packed, const float* activation,
;                       float scale, float minimum, unsigned highNibble,
;                       float initial);
; Eight consecutive bytes from a Q4_K 32-element nibble plane.
OPTION CASEMAP:NONE
.code
PUBLIC ReapWeightEight
ReapWeightEight PROC
    mov r9d, DWORD PTR [rsp+40]
    movss xmm0, DWORD PTR [rsp+48]
    xor r10d, r10d
eight_loop:
    movzx eax, BYTE PTR [rcx+r10]
    test r9d, r9d
    jz low_nibble
    shr eax, 4
low_nibble:
    and eax, 15
    cvtsi2ss xmm1, eax
    mulss xmm1, xmm2
    subss xmm1, xmm3
    mulss xmm1, DWORD PTR [rdx+r10*4]
    addss xmm0, xmm1
    inc r10d
    cmp r10d, 8
    jb eight_loop
    ret
ReapWeightEight ENDP
END

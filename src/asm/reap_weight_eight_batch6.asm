OPTION CASEMAP:NONE
.CODE
; Byte-exact Q4_K reconstruction from retained original metadata and
; 256 unpacked quant codes in canonical logical group order.
; RCX = 16 original header bytes (including raw FP16 bit patterns)
; RDX = 256 quant bytes, each 0..15
; R8 = 144-byte output. Inputs and output must not overlap.
; Returns 1 success, 0 invalid. Validate all codes before writing.
; No FP conversion: original quantization bytes are recovered exactly.
reap_weight_q4k_reverse_exact PROC PUBLIC
    test rcx,rcx
    jz reverse_fail
    test rdx,rdx
    jz reverse_fail
    test r8,r8
    jz reverse_fail
    xor r9d,r9d
reverse_validate:
    cmp BYTE PTR [rdx+r9],15
    ja reverse_fail
    inc r9d
    cmp r9d,256
    jb reverse_validate
    movdqu xmm0,XMMWORD PTR [rcx]
    movdqu XMMWORD PTR [r8],xmm0
    xor r9d,r9d
reverse_pair:
    xor r10d,r10d
reverse_lane:
    movzx eax,BYTE PTR [rdx+r10]
    movzx r11d,BYTE PTR [rdx+r10+32]
    shl r11d,4
    or eax,r11d
    mov BYTE PTR [r8+r10+16],al
    inc r10d
    cmp r10d,32
    jb reverse_lane
    add rdx,64
    add r8,32
    inc r9d
    cmp r9d,4
    jb reverse_pair
    mov eax,1
    ret
reverse_fail:
    xor eax,eax
    ret
reap_weight_q4k_reverse_exact ENDP

; RCX = original 144-byte block, RDX = 256-byte quant output.
; Buffers must not overlap. Metadata remains in original block.
reap_weight_q4k_unpack_exact PROC PUBLIC
    test rcx,rcx
    jz unpack_fail
    test rdx,rdx
    jz unpack_fail
    xor r9d,r9d
unpack_pair:
    xor r10d,r10d
unpack_lane:
    movzx eax,BYTE PTR [rcx+r10+16]
    mov r11d,eax
    and eax,15
    shr r11d,4
    mov BYTE PTR [rdx+r10],al
    mov BYTE PTR [rdx+r10+32],r11b
    inc r10d
    cmp r10d,32
    jb unpack_lane
    add rcx,32
    add rdx,64
    inc r9d
    cmp r9d,4
    jb unpack_pair
    mov eax,1
    ret
unpack_fail:
    xor eax,eax
    ret
reap_weight_q4k_unpack_exact ENDP
END

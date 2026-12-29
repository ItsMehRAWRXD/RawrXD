; Replacement GP01 codec procedures. Windows x64 ABI, zero imports.
; Replace existing gp_measure/gp_pack/gp_validate/gp_section/gp_extract
; definitions, do not link duplicate exports. See README for format contract.
option casemap:none
PUBLIC gp_measure
PUBLIC gp_pack
PUBLIC gp_validate
PUBLIC gp_section
PUBLIC gp_extract

GPF_HEADER EQU 32
GPF_DESC EQU 24
GPF_MAX EQU 12
GPF_MAGIC EQU 31305047h
GPF_POLY EQU 042F0E1EBA9EA3693h
.code

; RCX=input descriptors, EDX=count, R8=out total (qword).
; A null payload is permitted only for length zero. Failure leaves output unchanged.
gp_measure PROC FRAME
    push rbx
    .pushreg rbx
    .endprolog
    test rcx,rcx
    jz gpf_mbad
    test r8,r8
    jz gpf_mbad
    cmp edx,GPF_MAX
    ja gpf_mbad
    mov r10d,edx
    imul rax,r10,GPF_DESC
    add rax,GPF_HEADER
    xor r9d,r9d
gpf_mloop:
    cmp r9d,r10d
    jae gpf_mend
    ; Reject duplicate section IDs (at most 12 descriptors).
    xor r11d,r11d
gpf_mdup:
    cmp r11d,r9d
    jae gpf_mlen
    imul rdx,r11,GPF_DESC
    mov edx,DWORD PTR [rcx+rdx]
    imul rbx,r9,GPF_DESC
    cmp edx,DWORD PTR [rcx+rbx]
    je gpf_mbad
    inc r11d
    jmp gpf_mdup
gpf_mlen:
    imul rdx,r9,GPF_DESC
    mov r11,QWORD PTR [rcx+rdx+16]
    test r11,r11
    jz gpf_malign
    cmp QWORD PTR [rcx+rdx+8],0
    je gpf_mbad
gpf_malign:
    add rax,7
    jc gpf_mbad
    and rax,-8
    add rax,r11
    jc gpf_mbad
    inc r9d
    jmp gpf_mloop
gpf_mend:
    add rax,7
    jc gpf_mbad
    and rax,-8
    add rax,8
    jc gpf_mbad
    mov QWORD PTR [r8],rax
    mov eax,1
    pop rbx
    ret
gpf_mbad:
    xor eax,eax
    pop rbx
    ret
gp_measure ENDP

; Private CRC64 ECMA-182, non-reflected, initial zero, xorout zero.
; RCX=bytes, RDX=count, RAX=CRC.
gpf_crc PROC FRAME
    .endprolog
    xor eax,eax
    mov r9,GPF_POLY
gpf_crc_byte:
    test rdx,rdx
    jz gpf_crc_done
    movzx r8d,BYTE PTR [rcx]
    shl r8,56
    xor rax,r8
    mov r10d,8
gpf_crc_bit:
    shl rax,1
    jnc gpf_crc_next
    xor rax,r9
gpf_crc_next:
    dec r10d
    jnz gpf_crc_bit
    inc rcx
    dec rdx
    jmp gpf_crc_byte
gpf_crc_done:
    ret
gpf_crc ENDP

; RCX=destination, RDX=capacity, R8=descriptors, R9D=count.
; Caller owns accessible, nonoverlapping buffers. Reject invalid descriptors
; or insufficient capacity before writing; deterministic padding and CRC.
gp_pack PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    push r15
    .pushreg r15
    sub rsp,30h
    .allocstack 30h
    .endprolog
    test rcx,rcx
    jz gpf_pbad
    mov r12,rcx
    mov r13,rdx
    mov r14,r8
    mov r15d,r9d
    mov rcx,r14
    mov edx,r15d
    lea r8,[rsp+20h]
    call gp_measure
    test eax,eax
    jz gpf_pbad
    mov rcx,QWORD PTR [rsp+20h]
    cmp r13,rcx
    jb gpf_pbad
    ; Entire serialized image, not only the header, is zeroed.
    mov rdi,r12
    xor eax,eax
    cld
    rep stosb
    mov DWORD PTR [r12],GPF_MAGIC
    mov DWORD PTR [r12+4],1
    mov DWORD PTR [r12+8],r15d
    mov rax,QWORD PTR [rsp+20h]
    mov QWORD PTR [r12+16],rax
    imul rbx,r15,GPF_DESC
    add rbx,GPF_HEADER
    xor r11d,r11d
gpf_ploop:
    cmp r11d,r15d
    jae gpf_pcrc
    add rbx,7
    and rbx,-8
    imul rax,r11,GPF_DESC
    lea r8,[r14+rax]
    lea r9,[r12+rax+GPF_HEADER]
    mov rax,QWORD PTR [r8]
    mov QWORD PTR [r9],rax
    mov QWORD PTR [r9+8],rbx
    mov r10,QWORD PTR [r8+16]
    mov QWORD PTR [r9+16],r10
    test r10,r10
    jz gpf_pnext
    mov rsi,QWORD PTR [r8+8]
    lea rdi,[r12+rbx]
    mov rcx,r10
    cld
    rep movsb
gpf_pnext:
    add rbx,r10
    inc r11d
    jmp gpf_ploop
gpf_pcrc:
    mov rcx,r12
    mov rdx,QWORD PTR [rsp+20h]
    sub rdx,8
    call gpf_crc
    mov rdx,QWORD PTR [rsp+20h]
    mov QWORD PTR [r12+rdx-8],rax
    mov eax,1
    jmp gpf_pdone
gpf_pbad:
    xor eax,eax
gpf_pdone:
    add rsp,30h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gp_pack ENDP

; RCX=image, RDX=exact image bytes. Canonical GP01 layout, CRC included.
; Structural validation only; payload semantic validation is the host's job.
gp_validate PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    sub rsp,20h
    .allocstack 20h
    .endprolog
    test rcx,rcx
    jz gpf_vbad
    cmp rdx,GPF_HEADER+8
    jb gpf_vbad
    mov rsi,rcx
    mov r12,rdx
    cmp DWORD PTR [rsi],GPF_MAGIC
    jne gpf_vbad
    cmp DWORD PTR [rsi+4],1
    jne gpf_vbad
    cmp DWORD PTR [rsi+12],0
    jne gpf_vbad
    cmp QWORD PTR [rsi+24],0
    jne gpf_vbad
    cmp QWORD PTR [rsi+16],r12
    jne gpf_vbad
    mov r14d,DWORD PTR [rsi+8]
    cmp r14d,GPF_MAX
    ja gpf_vbad
    sub r12,8
    imul r13,r14,GPF_DESC
    add r13,GPF_HEADER
    cmp r13,r12
    ja gpf_vbad
    xor ebx,ebx
gpf_vloop:
    cmp ebx,r14d
    jae gpf_vtail
    imul rax,rbx,GPF_DESC
    lea r9,[rsi+rax+GPF_HEADER]
    xor r10d,r10d
gpf_vdup:
    cmp r10d,ebx
    jae gpf_vpos
    imul rax,r10,GPF_DESC
    mov eax,DWORD PTR [rsi+rax+GPF_HEADER]
    cmp eax,DWORD PTR [r9]
    je gpf_vbad
    inc r10d
    jmp gpf_vdup
gpf_vpos:
    ; Verify canonical zero padding before each payload.
    mov rax,r13
    add rax,7
    jc gpf_vbad
    and rax,-8
    cmp rax,r12
    ja gpf_vbad
    cmp QWORD PTR [r9+8],rax
    jne gpf_vbad
gpf_vpad:
    cmp r13,rax
    jae gpf_vlen
    cmp BYTE PTR [rsi+r13],0
    jne gpf_vbad
    inc r13
    jmp gpf_vpad
gpf_vlen:
    add r13,QWORD PTR [r9+16]
    jc gpf_vbad
    cmp r13,r12
    ja gpf_vbad
    inc ebx
    jmp gpf_vloop
gpf_vtail:
    mov rax,r13
    add rax,7
    jc gpf_vbad
    and rax,-8
    cmp rax,r12
    jne gpf_vbad
gpf_vtailpad:
    cmp r13,r12
    jae gpf_vcrc
    cmp BYTE PTR [rsi+r13],0
    jne gpf_vbad
    inc r13
    jmp gpf_vtailpad
gpf_vcrc:
    mov rcx,rsi
    mov rdx,r12
    call gpf_crc
    cmp rax,QWORD PTR [rsi+r12]
    jne gpf_vbad
    mov eax,1
    jmp gpf_vdone
gpf_vbad:
    xor eax,eax
gpf_vdone:
    add rsp,20h
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rbx
    ret
gp_validate ENDP

; RCX=image, RDX=exact size, R8D=id, R9=out view (two qwords).
; Output view must not alias image. Clear view on failure.
gp_section PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    sub rsp,20h
    .allocstack 20h
    .endprolog
    test r9,r9
    jz gpf_sbad
    mov r13,r9
    mov QWORD PTR [r13],0
    mov QWORD PTR [r13+8],0
    mov rsi,rcx
    mov r14d,r8d
    call gp_validate
    test eax,eax
    jz gpf_sbad
    mov r12d,DWORD PTR [rsi+8]
    xor ebx,ebx
gpf_sloop:
    cmp ebx,r12d
    jae gpf_sbad
    imul rax,rbx,GPF_DESC
    lea r9,[rsi+rax+GPF_HEADER]
    cmp DWORD PTR [r9],r14d
    je gpf_sfound
    inc ebx
    jmp gpf_sloop
gpf_sfound:
    mov rax,QWORD PTR [r9+8]
    add rax,rsi
    mov QWORD PTR [r13],rax
    mov rax,QWORD PTR [r9+16]
    mov QWORD PTR [r13+8],rax
    mov eax,1
    jmp gpf_sdone
gpf_sbad:
    xor eax,eax
gpf_sdone:
    add rsp,20h
    pop r14
    pop r13
    pop r12
    pop rsi
    pop rbx
    ret
gp_section ENDP

; RCX=image, RDX=exact size, R8D=id, R9=destination,
; arg5=capacity, arg6=optional qword out length. No overlapping buffers.
gp_extract PROC FRAME
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    sub rsp,50h
    .allocstack 50h
    .endprolog
    mov r12,r9
    mov r13,QWORD PTR [rsp+0A0h]
    mov r14,QWORD PTR [rsp+0A8h]
    test r14,r14
    jz gpf_enodstlen
    mov QWORD PTR [r14],0
gpf_enodstlen:
    test r12,r12
    jz gpf_ebad
    lea r9,[rsp+30h]
    call gp_section
    test eax,eax
    jz gpf_ebad
    mov rcx,QWORD PTR [rsp+38h]
    cmp r13,rcx
    jb gpf_ebad
    mov rsi,QWORD PTR [rsp+30h]
    mov rdi,r12
    cld
    rep movsb
    test r14,r14
    jz gpf_eok
    mov rax,QWORD PTR [rsp+38h]
    mov QWORD PTR [r14],rax
gpf_eok:
    mov eax,1
    jmp gpf_edone
gpf_ebad:
    xor eax,eax
gpf_edone:
    add rsp,50h
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    ret
gp_extract ENDP
END

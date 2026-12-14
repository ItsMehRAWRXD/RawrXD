OPTION CASEMAP:NONE
.CODE
PUBLIC Genesis_RamfValidateDirectoryNative

; RCX=image, RDX=length -> EAX=RamfDirectoryStatus.
Genesis_RamfValidateDirectoryNative PROC FRAME
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    .endprolog
    test rcx,rcx
    jz nv_null
    cmp rdx,64
    jb nv_truncated
    cmp DWORD PTR [rcx],464D4152h
    jne nv_bad_header
    cmp WORD PTR [rcx+4],3
    jne nv_bad_header
    cmp DWORD PTR [rcx+8],40h
    jne nv_bad_header
    cmp DWORD PTR [rcx+0Ch],30h
    jne nv_bad_header
    cmp DWORD PTR [rcx+10h],0Ch
    jne nv_bad_header
    cmp QWORD PTR [rcx+14h],40h
    jne nv_bad_header
    mov r11,rcx
    mov r10,QWORD PTR [r11+1Ch]
    cmp r10,rdx
    jne nv_invalid_directory
    mov rax,QWORD PTR [r11+1Ch]
    cmp rax,r10
    ja nv_invalid_directory
    cmp rax,280h
    jb nv_invalid_directory
    mov rax,QWORD PTR [r11+2Ch]
    cmp rax,280h
    jb nv_invalid_directory
    test rax,3Fh
    jnz nv_invalid_directory
    cmp rax,r10
    ja nv_invalid_directory
    xor r8d,r8d
    xor r12d,r12d
nv_sections:
    cmp r8d,0Ch
    jae nv_section_done
    mov rax,r8
    imul rax,30h
    add rax,40h
    mov ecx,DWORD PTR [r11+rax]
    test ecx,ecx
    jz nv_invalid_identifier
    cmp ecx,0Ch
    ja nv_invalid_identifier
    bts r12d,ecx
    jc nv_duplicate
    mov rcx,QWORD PTR [r11+rax+8]
    mov rdx,QWORD PTR [r11+rax+10h]
    mov r9d,DWORD PTR [r11+rax+18h]
    mov eax,DWORD PTR [r11+rax+1Ch]
    mov r13d,eax
    test rdx,rdx
    jnz nv_nonempty
    test r9d,r9d
    jnz nv_invalid_geometry
    test eax,eax
    jnz nv_invalid_geometry
    inc r8d
    jmp nv_sections
nv_nonempty:
    test r9d,r9d
    jz nv_invalid_geometry
    test eax,eax
    jz nv_invalid_geometry
    imul r9,r13
    cmp r9,rdx
    jne nv_invalid_geometry
    mov rax,r8
    imul rax,30h
    add rax,40h
    mov ecx,DWORD PTR [r11+rax]
    cmp ecx,1
    je nv_width32
    cmp ecx,3
    je nv_width24
    cmp ecx,4
    je nv_width64
    cmp ecx,6
    je nv_width16
    cmp ecx,7
    je nv_width48
    cmp ecx,8
    je nv_width64
    cmp ecx,9
    je nv_width48
    cmp ecx,10
    je nv_width48
    cmp ecx,11
    je nv_width48
    cmp ecx,12
    jne nv_width_done
    cmp r13d,56
    jne nv_invalid_geometry
    jmp nv_width_done
nv_width32: cmp r13d,32
    jne nv_invalid_geometry
    jmp nv_width_done
nv_width24: cmp r13d,24
    jne nv_invalid_geometry
    jmp nv_width_done
nv_width64: cmp r13d,64
    jne nv_invalid_geometry
    jmp nv_width_done
nv_width16: cmp r13d,16
    jne nv_invalid_geometry
    jmp nv_width_done
nv_width48: cmp r13d,48
    jne nv_invalid_geometry
nv_width_done:
    mov rax,r8
    imul rax,30h
    add rax,40h
    mov rcx,QWORD PTR [r11+rax+8]
    mov rdx,QWORD PTR [r11+rax+10h]
    test rcx,3Fh
    jnz nv_invalid_alignment
    cmp rcx,QWORD PTR [r11+2Ch]
    jb nv_out_of_bounds
    mov rax,rcx
    add rax,rdx
    jc nv_out_of_bounds
    cmp rax,r10
    ja nv_out_of_bounds
    inc r8d
    jmp nv_sections
nv_section_done:
    cmp r12d,1FFEh
    jne nv_invalid_identifier
    xor r8d,r8d
nv_outer:
    cmp r8d,0Ch
    jae nv_ok
    xor r9d,r9d
nv_inner:
    cmp r9d,r8d
    jae nv_next_outer
    mov rax,r8
    imul rax,30h
    add rax,40h
    mov rcx,QWORD PTR [r11+rax+8]
    mov rdx,QWORD PTR [r11+rax+10h]
    test rdx,rdx
    jz nv_pair_ok
    add rdx,rcx
    jc nv_out_of_bounds
    mov rax,r9
    imul rax,30h
    add rax,40h
    mov r10,QWORD PTR [r11+rax+8]
    mov rax,QWORD PTR [r11+rax+10h]
    test rax,rax
    jz nv_pair_ok
    add rax,r10
    jc nv_out_of_bounds
    cmp rcx,rax
    jae nv_pair_ok
    cmp r10,rdx
    jb nv_overlap
nv_pair_ok:
    inc r9d
    jmp nv_inner
nv_next_outer:
    inc r8d
    jmp nv_outer
nv_ok:                 mov eax,0
    pop r13
    pop r12
    ret
nv_null:               mov eax,1
    pop r13
    pop r12
    ret
nv_truncated:          mov eax,2
    pop r13
    pop r12
    ret
nv_bad_header:         mov eax,3
    pop r13
    pop r12
    ret
nv_invalid_directory:  mov eax,4
    pop r13
    pop r12
    ret
nv_invalid_identifier: mov eax,5
    pop r13
    pop r12
    ret
nv_duplicate:          mov eax,6
    pop r13
    pop r12
    ret
nv_invalid_geometry:   mov eax,7
    pop r13
    pop r12
    ret
nv_invalid_alignment:  mov eax,8
    pop r13
    pop r12
    ret
nv_out_of_bounds:      mov eax,9
    pop r13
    pop r12
    ret
nv_overlap:            mov eax,10
    pop r13
    pop r12
    ret
Genesis_RamfValidateDirectoryNative ENDP
END

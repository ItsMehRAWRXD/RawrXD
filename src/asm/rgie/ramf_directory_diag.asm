OPTION CASEMAP:NONE
.CODE
PUBLIC Genesis_RamfDirectoryDiag
; RCX=image, RDX=length, R8D=stage. EAX=0 success, nonzero stage error.
Genesis_RamfDirectoryDiag PROC
    push r12
    test rcx,rcx
    jz dg_bad
    cmp rdx,64
    jb dg_bad
    cmp DWORD PTR [rcx],464D4152h
    jne dg_bad
    mov r9,rcx
    cmp r8d,0
    je dg_ok
    cmp r8d,1
    je dg_ok
    cmp r8d,2
    jne dg_stage3
    cmp rdx,640
    jb dg_bad
    jmp dg_ok
dg_stage3:
    cmp r8d,3
    jne dg_stage4
    cmp rdx,688
    jb dg_bad
    jmp dg_ok
dg_stage4:
    cmp r8d,4
    jne dg_stage5
    cmp DWORD PTR [rcx+40h],1
    jne dg_bad
    jmp dg_ok
dg_stage5:
    cmp r8d,5
    je dg_single
    cmp r8d,6
    je dg_walk
    cmp r8d,7
    je dg_inventory
    cmp r8d,8
    je dg_unique_entry
    cmp r8d,9
    je dg_geometry_entry
    cmp r8d,10
    je dg_alignment_stage
    cmp r8d,11
    je dg_overlap_stage
    cmp r8d,12
    je dg_pairs_stage
    jne dg_bad
dg_alignment_stage:
    xor r10d,r10d
dg_alignment_loop:
    cmp r10d,12
    jae dg_ok
    mov rax,r10
    imul rax,48
    add rax,40h
    test QWORD PTR [r9+rax+8],3Fh
    jnz dg_bad
    inc r10d
    jmp dg_alignment_loop
dg_overlap_stage:
    mov rax,QWORD PTR [rcx+48h]
    mov r10,QWORD PTR [rcx+50h]
    add r10,rax
    jc dg_bad
    mov r11,QWORD PTR [rcx+78h]
    mov r12,QWORD PTR [rcx+80h]
    add r12,r11
    jc dg_bad
    ; A valid directory must classify disjoint ranges as acceptable.
    cmp rax,r12
    jae dg_ok
    cmp r11,r10
    jae dg_ok
    jmp dg_bad
dg_pairs_stage:
    ; Use only volatile registers.  The Win64 nonvolatile register set is
    ; intentionally untouched by this diagnostic entry point.
    mov r11,rcx
    xor r8d,r8d
    xor r12d,r12d
dg_pair_outer:
    cmp r8d,12
    jae dg_pair_count
    xor r9d,r9d
dg_pair_inner:
    cmp r9d,r8d
    jae dg_pair_outer_next
    mov rax,r8
    imul rax,48
    add rax,40h
    mov rcx,QWORD PTR [r11+rax+8]
    mov rdx,QWORD PTR [r11+rax+10h]
    add rdx,rcx
    jc dg_bad
    mov rax,r9
    imul rax,48
    add rax,40h
    mov r10,QWORD PTR [r11+rax+8]
    mov rax,QWORD PTR [r11+rax+10h]
    add rax,r10
    jc dg_bad
    ; [first,last) ranges overlap iff first < other_end and
    ; other_start < first_end.  Empty ranges were rejected by D10.
    cmp rcx,rax
    jae dg_pair_next
    cmp r10,rdx
    jb dg_bad
dg_pair_next:
    ; Count every unique pair, including the non-overlap path.
    inc r12d
    inc r9d
    jmp dg_pair_inner
dg_pair_outer_next:
    inc r8d
    jmp dg_pair_outer
dg_pair_count:
    cmp r12d,66
    jne dg_bad
    jmp dg_ok
dg_geometry_entry:
    xor r10d,r10d
dg_geometry:
    cmp r10d,12
    jae dg_ok
    mov rax,r10
    imul rax,48
    add rax,40h
    mov r11d,DWORD PTR [r9+rax+18h]
    mov r12d,DWORD PTR [r9+rax+1Ch]
    test r11d,r11d
    jz dg_bad
    test r12d,r12d
    jz dg_bad
    mov ecx,r11d
    imul ecx,r12d
    jo dg_bad
    cmp QWORD PTR [r9+rax+10h],rcx
    jne dg_bad
    inc r10d
    jmp dg_geometry
dg_unique_entry:
    xor r10d,r10d
    xor r11d,r11d
dg_unique:
    cmp r11d,12
    jae dg_ok
    mov rax,r11
    imul rax,48
    add rax,40h
    mov ecx,DWORD PTR [r9+rax]
    test ecx,ecx
    jz dg_bad
    cmp ecx,12
    ja dg_bad
    bts r10d,ecx
    jc dg_bad
    inc r11d
    jmp dg_unique
dg_inventory:
    xor r10d,r10d
    xor r11d,r11d
dg_inventory_loop:
    cmp r11d,12
    jae dg_inventory_done
    mov rax,r11
    imul rax,48
    add rax,40h
    mov ecx,DWORD PTR [r9+rax]
    test ecx,ecx
    jz dg_bad
    cmp ecx,12
    ja dg_bad
    bts r10d,ecx
    inc r11d
    jmp dg_inventory_loop
dg_inventory_done:
    cmp r10d,1FFEh
    jne dg_bad
    jmp dg_ok
dg_walk:
    xor r10d,r10d
dg_walk_loop:
    cmp r10d,12
    jae dg_ok
    mov rax,r10
    imul rax,48
    add rax,40h
    mov r9d,DWORD PTR [rcx+rax]
    mov eax,r10d
    inc eax
    cmp r9d,eax
    jne dg_bad
    inc r10d
    jmp dg_walk_loop
dg_single:
    mov rax,QWORD PTR [rcx+48h]
    mov r9,QWORD PTR [rcx+50h]
    add r9,rax
    jc dg_bad
    cmp rax,640
    jb dg_bad
    cmp r9,rdx
    ja dg_bad
dg_ok:
    xor eax,eax
    pop r12
    ret
dg_bad:
    mov eax,1
    pop r12
    ret
Genesis_RamfDirectoryDiag ENDP
END

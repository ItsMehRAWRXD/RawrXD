; Replace the existing gp_codec_selftest PROC..ENDP in genesis_state.asm.
; This fragment uses existing fixture globals and GP_INPUT_SECTION fields.
; EAX = 0 success, 1..9 failure. No unconditional zero at epilogue.
gp_codec_selftest PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp,40h
    .allocstack 40h
    .endprolog
    test rcx,rcx
    jz gpf_t1
    lea rbx,gpc_test_sections
    mov DWORD PTR [rbx+GP_INPUT_SECTION.section_id],0
    mov DWORD PTR [rbx+GP_INPUT_SECTION.flags],0
    lea rax,gpc_test_data_a
    mov QWORD PTR [rbx+GP_INPUT_SECTION.data_ptr],rax
    mov QWORD PTR [rbx+GP_INPUT_SECTION.len],3
    add rbx,GP_INPUT_SECTION_SIZE
    mov DWORD PTR [rbx+GP_INPUT_SECTION.section_id],1
    mov DWORD PTR [rbx+GP_INPUT_SECTION.flags],0
    lea rax,gpc_test_data_b
    mov QWORD PTR [rbx+GP_INPUT_SECTION.data_ptr],rax
    mov QWORD PTR [rbx+GP_INPUT_SECTION.len],5
    lea rcx,gpc_test_sections
    mov edx,2
    lea r8,gpc_total_size
    call gp_measure
    test eax,eax
    jz gpf_t1
    cmp QWORD PTR [gpc_total_size],104
    jne gpf_t1

    lea rcx,gpc_buffer
    mov rdx,QWORD PTR [gpc_total_size]
    lea r8,gpc_test_sections
    mov r9d,2
    call gp_pack
    test eax,eax
    jz gpf_t2

    lea rcx,gpc_buffer
    mov rdx,QWORD PTR [gpc_total_size]
    call gp_validate
    test eax,eax
    jz gpf_t3

    lea rcx,gpc_buffer
    mov rdx,QWORD PTR [gpc_total_size]
    xor r8d,r8d
    lea r9,gpc_view
    call gp_section
    test eax,eax
    jz gpf_t4
    cmp QWORD PTR [gpc_view+GP_SECTION_VIEW.len],3
    jne gpf_t5
    mov rsi,QWORD PTR [gpc_view+GP_SECTION_VIEW.data_ptr]
    lea rax,gpc_buffer
    add rax,80
    cmp rsi,rax
    jne gpf_t5
    cmp WORD PTR [rsi],4241h
    jne gpf_t5
    cmp BYTE PTR [rsi+2],43h
    jne gpf_t5

    lea rcx,gpc_buffer
    mov rdx,QWORD PTR [gpc_total_size]
    mov r8d,1
    lea r9,gpc_view2
    call gp_section
    test eax,eax
    jz gpf_t6
    cmp QWORD PTR [gpc_view2+GP_SECTION_VIEW.len],5
    jne gpf_t7
    mov rdi,QWORD PTR [gpc_view2+GP_SECTION_VIEW.data_ptr]
    lea rax,gpc_buffer
    add rax,88
    cmp rdi,rax
    jne gpf_t7
    cmp DWORD PTR [rdi],47464544h
    jne gpf_t7
    cmp BYTE PTR [rdi+4],48h
    jne gpf_t7

    ; Actually exercise gp_extract; original harness did not.
    lea rcx,gpc_buffer
    mov rdx,QWORD PTR [gpc_total_size]
    mov r8d,1
    lea r9,[rsp+38h]
    mov QWORD PTR [rsp+20h],8
    lea rax,[rsp+30h]
    mov QWORD PTR [rsp+28h],rax
    mov QWORD PTR [rsp+38h],0
    call gp_extract
    test eax,eax
    jz gpf_t7
    cmp QWORD PTR [rsp+30h],5
    jne gpf_t7
    cmp DWORD PTR [rsp+38h],47464544h
    jne gpf_t7
    cmp BYTE PTR [rsp+3Ch],48h
    jne gpf_t7

    ; Flip actual payload, not the directory. Restore exactly even on error.
    xor BYTE PTR [rsi],1
    lea rcx,gpc_buffer
    mov rdx,QWORD PTR [gpc_total_size]
    call gp_validate
    xor BYTE PTR [rsi],1
    test eax,eax
    jnz gpf_t8
    lea rcx,gpc_buffer
    mov rdx,QWORD PTR [gpc_total_size]
    call gp_validate
    test eax,eax
    jz gpf_t8

    ; Truncation must reject, never publish success.
    lea rcx,gpc_buffer
    mov rdx,QWORD PTR [gpc_total_size]
    dec rdx
    call gp_validate
    test eax,eax
    jnz gpf_t9
    xor eax,eax
    jmp gpf_tdone
gpf_t1:
    mov eax,1
    jmp gpf_tdone
gpf_t2:
    mov eax,2
    jmp gpf_tdone
gpf_t3:
    mov eax,3
    jmp gpf_tdone
gpf_t4:
    mov eax,4
    jmp gpf_tdone
gpf_t5:
    mov eax,5
    jmp gpf_tdone
gpf_t6:
    mov eax,6
    jmp gpf_tdone
gpf_t7:
    mov eax,7
    jmp gpf_tdone
gpf_t8:
    mov eax,8
    jmp gpf_tdone
gpf_t9:
    mov eax,9
gpf_tdone:
    add rsp,40h
    pop rdi
    pop rsi
    pop rbx
    ret
gp_codec_selftest ENDP

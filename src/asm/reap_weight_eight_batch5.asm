OPTION CASEMAP:NONE
.CODE
; Canonical Q4_K: d/dmin at 0/2, packed metadata at 4, qs at 16.
; RCX block (144 readable bytes), EDX group (0..7), R8D level.
; Level 0 metadata base; 1 packed pair base; 2 logical nibble selector
; is NOT a pointer, so only levels 0 and 1 accepted by this pointer API.
reap_weight_group_compute_address PROC PUBLIC
    xor eax,eax
    test rcx,rcx
    jz addr_done
    cmp edx,7
    ja addr_done
    cmp r8d,0
    je addr_meta
    cmp r8d,1
    jne addr_done
    shr edx,1
    shl edx,5
    lea rax,[rcx+rdx+16]
    ret
addr_meta:
    lea rax,[rcx+4]
addr_done:
    ret
reap_weight_group_compute_address ENDP

; RCX block, EDX group, R8 scale byte*, R9 minimum byte*.
; Outputs must be distinct and not overlap input.
reap_weight_group_get_scale_min PROC PUBLIC
    test rcx,rcx
    jz sm_fail
    cmp edx,7
    ja sm_fail
    test r8,r8
    jz sm_fail
    test r9,r9
    jz sm_fail
    cmp r8,r9
    je sm_fail
    mov edx,edx
    cmp edx,4
    jae sm_upper
    movzx eax,BYTE PTR [rcx+rdx+4]
    and eax,63
    movzx r10d,BYTE PTR [rcx+rdx+8]
    and r10d,63
    jmp sm_store
sm_upper:
    movzx r11d,BYTE PTR [rcx+rdx+8]
    mov eax,r11d
    and eax,15
    movzx r10d,BYTE PTR [rcx+rdx]
    shr r10d,6
    shl r10d,4
    or eax,r10d
    shr r11d,4
    movzx r10d,BYTE PTR [rcx+rdx+4]
    shr r10d,6
    shl r10d,4
    or r10d,r11d
sm_store:
    mov BYTE PTR [r8],al
    mov BYTE PTR [r9],r10b
    mov eax,1
    ret
sm_fail:
    xor eax,eax
    ret
reap_weight_group_get_scale_min ENDP

; RCX block, EDX tree level 0..3, R8 callback, R9 context.
; Visits all 8 leaves in ascending order for every valid level.
; Callback receives block, group index, context. Return zero stops.
; Returns count accepted. No shared recursion state.
reap_weight_group_iterate PROC FRAME PUBLIC
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub rsp,40
    .allocstack 40
    .endprolog
    xor ebx,ebx
    test rcx,rcx
    jz iter_done
    cmp edx,3
    ja iter_done
    test r8,r8
    jz iter_done
    mov rsi,rcx
    mov rdi,r8
    mov r12,r9
iter_loop:
    mov rcx,rsi
    mov edx,ebx
    mov r8,r12
    call rdi
    test eax,eax
    jz iter_done
    inc ebx
    cmp ebx,8
    jb iter_loop
iter_done:
    mov eax,ebx
    add rsp,40
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
reap_weight_group_iterate ENDP
END

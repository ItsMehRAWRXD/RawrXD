; Genesis hashed n-gram generator, native x64 Windows ABI.
; No imports. Caller owns disjoint state and buffers. Single writer.
; Text is case-sensitive ASCII (bytes 1..127); whitespace <=32.
; Punctuation . , ! ? : ; ( ) [ ] { } " is a single token.
; Orders 3,2,1,0 (three preceding tokens, i.e. 4-gram maximum).
; IDs are 1-based; 0 is absent. Context arrays are oldest-to-newest.
; No implicit cross-document transitions. Generation is statistical,
; not a truth-verified response. Use Depth/Language for grounded answers.
OPTION CASEMAP:NONE
NG_MAGIC EQU 31474E47h
NG_VMAX EQU 8192
NG_VSLOTS EQU 16384
NG_CMAX EQU 32768
NG_EMAX EQU 65536
NG_VOFF EQU 64
NG_HOFF EQU NG_VOFF+NG_VMAX*64
NG_COFF EQU NG_HOFF+NG_VSLOTS*4
NG_EOFF EQU NG_COFF+NG_CMAX*32
NG_BYTES EQU NG_EOFF+NG_EMAX*16
NG_DOCMAX EQU 1048576
; header: magic, vocab_count, context_count, edge_count, token_count qword
; vocab: len byte + 63 chars; hash table dword token IDs
; context: order+1, a,b,c, head edge ID, reserved, qword total
; edge: token ID, next edge ID, qword count
.code
PUBLIC gng_size
gng_size PROC FRAME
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
    sub rsp,160
    .allocstack 160
    .endprolog
    mov eax,NG_BYTES
gng_size_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gng_size ENDP

PUBLIC gng_init
gng_init PROC FRAME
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
    sub rsp,160
    .allocstack 160
    .endprolog
    xor eax,eax
    test rcx,rcx
    jz gng_init_done
    cmp rdx,NG_BYTES
    jne gng_init_done
    mov rbx,rcx
    mov rdi,rcx
    mov ecx,NG_BYTES/8
    cld
    rep stosq
    mov DWORD PTR [rbx],NG_MAGIC
    mov eax,1
gng_init_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gng_init ENDP

gng_ok PROC FRAME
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
    sub rsp,160
    .allocstack 160
    .endprolog
    xor eax,eax
    test rcx,rcx
    jz gng_ok_done
    cmp DWORD PTR [rcx],NG_MAGIC
    jne gng_ok_done
    cmp DWORD PTR [rcx+4],NG_VMAX
    ja gng_ok_done
    cmp DWORD PTR [rcx+8],NG_CMAX
    ja gng_ok_done
    cmp DWORD PTR [rcx+12],NG_EMAX
    ja gng_ok_done
    mov eax,1
gng_ok_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gng_ok ENDP

gng_punct PROC FRAME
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
    sub rsp,160
    .allocstack 160
    .endprolog
    xor eax,eax
    cmp cl,46
    je gng_punct_yes
    cmp cl,44
    je gng_punct_yes
    cmp cl,33
    je gng_punct_yes
    cmp cl,63
    je gng_punct_yes
    cmp cl,58
    je gng_punct_yes
    cmp cl,59
    je gng_punct_yes
    cmp cl,40
    je gng_punct_yes
    cmp cl,41
    je gng_punct_yes
    cmp cl,91
    je gng_punct_yes
    cmp cl,93
    je gng_punct_yes
    cmp cl,123
    je gng_punct_yes
    cmp cl,125
    je gng_punct_yes
    cmp cl,34
    je gng_punct_yes
    jmp gng_punct_done
gng_punct_yes:
    mov eax,1
gng_punct_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gng_punct ENDP

gng_intern PROC FRAME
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
    sub rsp,160
    .allocstack 160
    .endprolog
    mov rbx,rcx
    mov rsi,rdx
    mov r12d,r8d
    mov r13d,r9d
    xor eax,eax
    test rsi,rsi
    jz gng_intern_done
    test r12d,r12d
    jz gng_intern_done
    cmp r12d,63
    ja gng_intern_done
    call gng_ok
    test eax,eax
    jz gng_intern_done
    mov eax,811C9DC5h
    xor ecx,ecx
gng_intern_hash:
    movzx edx,BYTE PTR [rsi+rcx]
    xor eax,edx
    imul eax,eax,01000193h
    inc ecx
    cmp ecx,r12d
    jb gng_intern_hash
    and eax,NG_VSLOTS-1
    mov r14d,eax
    mov r15d,NG_VSLOTS
gng_intern_probe:
    mov eax,DWORD PTR [rbx+r14*4+NG_HOFF]
    test eax,eax
    jz gng_intern_empty
    cmp eax,DWORD PTR [rbx+4]
    ja gng_intern_bad
    mov edi,eax
    dec eax
    shl rax,6
    lea rdx,[rbx+rax+NG_VOFF]
    movzx eax,BYTE PTR [rdx]
    cmp eax,r12d
    jne gng_intern_advance
    xor ecx,ecx
gng_intern_cmp:
    mov al,BYTE PTR [rsi+rcx]
    cmp al,BYTE PTR [rdx+rcx+1]
    jne gng_intern_advance
    inc ecx
    cmp ecx,r12d
    jb gng_intern_cmp
    mov eax,edi
    jmp gng_intern_done
gng_intern_advance:
    inc r14d
    and r14d,NG_VSLOTS-1
    dec r15d
    jnz gng_intern_probe
    jmp gng_intern_bad
gng_intern_empty:
    test r13d,r13d
    jz gng_intern_bad
    mov eax,DWORD PTR [rbx+4]
    cmp eax,NG_VMAX
    jae gng_intern_bad
    shl rax,6
    lea rdi,[rbx+rax+NG_VOFF]
    mov BYTE PTR [rdi],r12b
    inc rdi
    mov ecx,r12d
    cld
    rep movsb
    inc DWORD PTR [rbx+4]
    mov eax,DWORD PTR [rbx+4]
    mov DWORD PTR [rbx+r14*4+NG_HOFF],eax
    jmp gng_intern_done
gng_intern_bad:
    xor eax,eax
gng_intern_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gng_intern ENDP

PUBLIC gng_lookup
gng_lookup PROC FRAME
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
    sub rsp,160
    .allocstack 160
    .endprolog
    xor r9d,r9d
    call gng_intern
gng_lookup_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gng_lookup ENDP

PUBLIC gng_token
gng_token PROC FRAME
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
    sub rsp,160
    .allocstack 160
    .endprolog
    mov rbx,rcx
    mov r12d,edx
    mov r13,r8
    call gng_ok
    test eax,eax
    jz gng_token_bad
    test r13,r13
    jz gng_token_bad
    test r12d,r12d
    jz gng_token_bad
    cmp r12d,DWORD PTR [rbx+4]
    ja gng_token_bad
    lea eax,[r12d-1]
    shl rax,6
    lea rax,[rbx+rax+NG_VOFF]
    movzx edx,BYTE PTR [rax]
    test edx,edx
    jz gng_token_bad
    cmp edx,63
    ja gng_token_bad
    mov DWORD PTR [r13],edx
    inc rax
    jmp gng_token_done
gng_token_bad:
    xor eax,eax
gng_token_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gng_token ENDP

gng_key PROC FRAME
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
    sub rsp,160
    .allocstack 160
    .endprolog
    mov DWORD PTR [r9],r8d
    inc DWORD PTR [r9]
    mov DWORD PTR [r9+4],0
    mov QWORD PTR [r9+8],0
    xor eax,eax
gng_key_loop:
    cmp eax,r8d
    jae gng_key_done
    mov r10d,DWORD PTR [rdx+rax*4]
    mov DWORD PTR [r9+rax*4+4],r10d
    inc eax
    jmp gng_key_loop
gng_key_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gng_key ENDP

gng_context PROC FRAME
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
    sub rsp,160
    .allocstack 160
    .endprolog
    mov rbx,rcx
    mov rsi,rdx
    mov r12d,r8d
    mov eax,811C9DC5h
    xor ecx,ecx
gng_context_hash:
    xor eax,DWORD PTR [rsi+rcx*4]
    imul eax,eax,01000193h
    inc ecx
    cmp ecx,4
    jb gng_context_hash
    and eax,NG_CMAX-1
    mov r13d,eax
    mov r14d,NG_CMAX
gng_context_probe:
    mov eax,r13d
    shl rax,5
    lea rdi,[rbx+rax+NG_COFF]
    cmp DWORD PTR [rdi],0
    je gng_context_empty
    mov rax,QWORD PTR [rsi]
    cmp rax,QWORD PTR [rdi]
    jne gng_context_advance
    mov rax,QWORD PTR [rsi+8]
    cmp rax,QWORD PTR [rdi+8]
    jne gng_context_advance
    mov rax,rdi
    jmp gng_context_done
gng_context_advance:
    inc r13d
    and r13d,NG_CMAX-1
    dec r14d
    jnz gng_context_probe
    jmp gng_context_bad
gng_context_empty:
    test r12d,r12d
    jz gng_context_bad
    cmp DWORD PTR [rbx+8],NG_CMAX
    jae gng_context_bad
    mov rax,QWORD PTR [rsi]
    mov QWORD PTR [rdi],rax
    mov rax,QWORD PTR [rsi+8]
    mov QWORD PTR [rdi+8],rax
    inc DWORD PTR [rbx+8]
    mov rax,rdi
    jmp gng_context_done
gng_context_bad:
    xor eax,eax
gng_context_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gng_context ENDP

gng_add PROC FRAME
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
    sub rsp,160
    .allocstack 160
    .endprolog
    mov rbx,rcx
    mov rsi,rdx
    mov r12d,r8d
    xor eax,eax
    cmp QWORD PTR [rsi+24],-1
    je gng_add_done
    mov r13d,DWORD PTR [rsi+16]
    mov r14d,NG_EMAX
gng_add_search:
    test r13d,r13d
    jz gng_add_new
    cmp r13d,DWORD PTR [rbx+12]
    ja gng_add_bad
    lea eax,[r13d-1]
    shl rax,4
    lea rdi,[rbx+rax+NG_EOFF]
    cmp DWORD PTR [rdi],r12d
    je gng_add_existing
    mov r13d,DWORD PTR [rdi+4]
    dec r14d
    jnz gng_add_search
    jmp gng_add_bad
gng_add_existing:
    cmp QWORD PTR [rdi+8],-1
    je gng_add_bad
    inc QWORD PTR [rdi+8]
    jmp gng_add_success
gng_add_new:
    mov eax,DWORD PTR [rbx+12]
    cmp eax,NG_EMAX
    jae gng_add_bad
    shl rax,4
    lea rdi,[rbx+rax+NG_EOFF]
    mov DWORD PTR [rdi],r12d
    mov eax,DWORD PTR [rsi+16]
    mov DWORD PTR [rdi+4],eax
    mov QWORD PTR [rdi+8],1
    inc DWORD PTR [rbx+12]
    mov eax,DWORD PTR [rbx+12]
    mov DWORD PTR [rsi+16],eax
gng_add_success:
    inc QWORD PTR [rsi+24]
    mov eax,1
    jmp gng_add_done
gng_add_bad:
    xor eax,eax
gng_add_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gng_add ENDP

gng_scan PROC FRAME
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
    sub rsp,160
    .allocstack 160
    .endprolog
    mov rsi,rcx
    mov rdi,rdx
    mov rbx,r8
gng_scan_skip:
    cmp rsi,rdi
    jae gng_scan_eof
    cmp BYTE PTR [rsi],32
    ja gng_scan_start
    inc rsi
    jmp gng_scan_skip
gng_scan_start:
    mov QWORD PTR [rbx],rsi
    movzx ecx,BYTE PTR [rsi]
    call gng_punct
    inc rsi
    test eax,eax
    jnz gng_scan_finish
gng_scan_word:
    cmp rsi,rdi
    jae gng_scan_finish
    movzx ecx,BYTE PTR [rsi]
    cmp ecx,32
    jbe gng_scan_finish
    call gng_punct
    test eax,eax
    jnz gng_scan_finish
    inc rsi
    jmp gng_scan_word
gng_scan_finish:
    mov rax,rsi
    sub rax,QWORD PTR [rbx]
    mov DWORD PTR [rbx+8],eax
    mov rax,rsi
    jmp gng_scan_done
gng_scan_eof:
    xor eax,eax
gng_scan_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gng_scan ENDP

gng_learn_inner PROC FRAME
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
    sub rsp,160
    .allocstack 160
    .endprolog
    mov rbx,rcx
    mov rsi,rdx
    lea rdi,[rdx+r8]
    xor r12d,r12d
    mov QWORD PTR [rsp+48],0
    mov DWORD PTR [rsp+56],0
gng_learn_inner_scan:
    mov rcx,rsi
    mov rdx,rdi
    lea r8,[rsp+64]
    call gng_scan
    test rax,rax
    jz gng_learn_inner_success
    mov rsi,rax
    mov rcx,rbx
    mov rdx,QWORD PTR [rsp+64]
    mov r8d,DWORD PTR [rsp+72]
    mov r9d,1
    call gng_intern
    test eax,eax
    jz gng_learn_inner_capacity
    mov r13d,eax
    xor r14d,r14d
gng_learn_inner_orders:
    mov eax,r12d
    sub eax,r14d
    lea rdx,[rsp+rax*4+48]
    mov r8d,r14d
    lea r9,[rsp+80]
    call gng_key
    mov rcx,rbx
    lea rdx,[rsp+80]
    mov r8d,1
    call gng_context
    test rax,rax
    jz gng_learn_inner_capacity
    mov rcx,rbx
    mov rdx,rax
    mov r8d,r13d
    call gng_add
    test eax,eax
    jz gng_learn_inner_capacity
    inc r14d
    cmp r14d,r12d
    jbe gng_learn_inner_orders
    inc QWORD PTR [rbx+16]
    cmp r12d,3
    jb gng_learn_inner_append
    mov eax,DWORD PTR [rsp+52]
    mov DWORD PTR [rsp+48],eax
    mov eax,DWORD PTR [rsp+56]
    mov DWORD PTR [rsp+52],eax
    mov DWORD PTR [rsp+56],r13d
    jmp gng_learn_inner_scan
gng_learn_inner_append:
    mov DWORD PTR [rsp+r12*4+48],r13d
    inc r12d
    jmp gng_learn_inner_scan
gng_learn_inner_success:
    mov eax,1
    jmp gng_learn_inner_done
gng_learn_inner_capacity:
    mov eax,-1
gng_learn_inner_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gng_learn_inner ENDP

PUBLIC gng_learn
gng_learn PROC FRAME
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
    sub rsp,160
    .allocstack 160
    .endprolog
    mov rbx,rcx
    mov r12,rdx
    mov r13,r8
    mov r14,r9
    call gng_ok
    test eax,eax
    jz gng_learn_bad
    test r12,r12
    jz gng_learn_bad
    test r14,r14
    jz gng_learn_bad
    test r13,r13
    jz gng_learn_bad
    cmp r13,NG_DOCMAX
    ja gng_learn_bad
    mov rax,rbx
    add rax,NG_BYTES
    jc gng_learn_bad
    mov rdx,r14
    add rdx,NG_BYTES
    jc gng_learn_bad
    cmp r14,rax
    jae gng_learn_no_overlap
    cmp rbx,rdx
    jb gng_learn_bad
gng_learn_no_overlap:
    mov r15,r12
    add r15,r13
    jc gng_learn_bad
    cmp r12,rax
    jae gng_learn_text_state_ok
    cmp rbx,r15
    jb gng_learn_bad
gng_learn_text_state_ok:
    cmp r12,rdx
    jae gng_learn_text_scratch_ok
    cmp r14,r15
    jb gng_learn_bad
gng_learn_text_scratch_ok:
    mov rax,QWORD PTR [rbx+16]
    add rax,r13
    jc gng_learn_bad
    mov rsi,r12
gng_learn_ascii:
    mov al,BYTE PTR [rsi]
    test al,al
    jz gng_learn_bad
    cmp al,127
    ja gng_learn_bad
    inc rsi
    cmp rsi,r15
    jb gng_learn_ascii
    mov rsi,r12
    xor edi,edi
gng_learn_preflight:
    mov rcx,rsi
    mov rdx,r15
    lea r8,[rsp+64]
    call gng_scan
    test rax,rax
    jz gng_learn_copy
    cmp DWORD PTR [rsp+72],63
    ja gng_learn_bad
    mov rsi,rax
    inc edi
    jmp gng_learn_preflight
gng_learn_copy:
    test edi,edi
    jz gng_learn_bad
    mov rsi,rbx
    mov rdi,r14
    mov ecx,NG_BYTES/8
    cld
    rep movsq
    mov rcx,r14
    mov rdx,r12
    mov r8,r13
    call gng_learn_inner
    cmp eax,1
    jne gng_learn_done
    mov rsi,r14
    mov rdi,rbx
    mov ecx,NG_BYTES/8
    cld
    rep movsq
    mov eax,1
    jmp gng_learn_done
gng_learn_bad:
    xor eax,eax
gng_learn_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gng_learn ENDP

PUBLIC gng_next
gng_next PROC FRAME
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
    sub rsp,160
    .allocstack 160
    .endprolog
    mov rbx,rcx
    mov r12,rdx
    mov r13d,r8d
    mov r14,r9
    call gng_ok
    test eax,eax
    jz gng_next_bad
    test r14,r14
    jz gng_next_bad
    cmp r13d,3
    ja gng_next_bad
    test r13d,r13d
    jz gng_next_order
    test r12,r12
    jz gng_next_bad
    xor ecx,ecx
gng_next_check:
    mov eax,DWORD PTR [r12+rcx*4]
    cmp eax,DWORD PTR [rbx+4]
    ja gng_next_bad
    inc ecx
    cmp ecx,r13d
    jb gng_next_check
gng_next_order:
    mov r15d,r13d
gng_next_backoff:
    mov eax,r13d
    sub eax,r15d
    lea rdx,[r12+rax*4]
    mov r8d,r15d
    lea r9,[rsp+48]
    call gng_key
    mov rcx,rbx
    lea rdx,[rsp+48]
    xor r8d,r8d
    call gng_context
    test rax,rax
    jz gng_next_lower
    mov rsi,rax
    mov rdi,QWORD PTR [rsi+24]
    test rdi,rdi
    jnz gng_next_rng
gng_next_lower:
    test r15d,r15d
    jz gng_next_bad
    dec r15d
    jmp gng_next_backoff
gng_next_rng:
    mov rax,QWORD PTR [r14]
    test rax,rax
    jnz gng_next_rng_valid
    mov rax,09E3779B97F4A7C15h
gng_next_rng_valid:
    mov rdx,rax
    shr rdx,12
    xor rax,rdx
    mov rdx,rax
    shl rdx,25
    xor rax,rdx
    mov rdx,rax
    shr rdx,27
    xor rax,rdx
    mov QWORD PTR [r14],rax
    mov rdx,2545F4914F6CDD1Dh
    imul rax,rdx
    xor edx,edx
    div rdi
    mov r13,rdx
    mov r12d,DWORD PTR [rsi+16]
    mov r15d,NG_EMAX
gng_next_pick:
    test r12d,r12d
    jz gng_next_bad
    cmp r12d,DWORD PTR [rbx+12]
    ja gng_next_bad
    lea eax,[r12d-1]
    shl rax,4
    lea rsi,[rbx+rax+NG_EOFF]
    mov rax,QWORD PTR [rsi+8]
    cmp r13,rax
    jb gng_next_found
    sub r13,rax
    mov r12d,DWORD PTR [rsi+4]
    dec r15d
    jnz gng_next_pick
    jmp gng_next_bad
gng_next_found:
    mov eax,DWORD PTR [rsi]
    cmp eax,DWORD PTR [rbx+4]
    ja gng_next_bad
    jmp gng_next_done
gng_next_bad:
    xor eax,eax
gng_next_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gng_next ENDP

PUBLIC gng_generate
gng_generate PROC FRAME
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
    sub rsp,160
    .allocstack 160
    .endprolog
    mov rbx,rcx
    test rbx,rbx
    jz gng_generate_bad
    mov rcx,QWORD PTR [rbx]
    call gng_ok
    test eax,eax
    jz gng_generate_bad
    mov r12,QWORD PTR [rbx+8]
    mov r13,QWORD PTR [rbx+16]
    mov r14,QWORD PTR [rbx+24]
    mov r15,QWORD PTR [rbx+32]
    test r14,r14
    jz gng_generate_bad
    test r15,r15
    jz gng_generate_bad
    cmp r13,NG_DOCMAX
    ja gng_generate_bad
    cmp DWORD PTR [rbx+40],65536
    ja gng_generate_bad
    test r13,r13
    jz gng_generate_init
    test r12,r12
    jz gng_generate_bad
gng_generate_init:
    mov QWORD PTR [rbx+56],0
    mov BYTE PTR [r14],0
    mov DWORD PTR [rsp+60],0
    mov QWORD PTR [rsp+48],0
    mov DWORD PTR [rsp+56],0
    mov DWORD PTR [rsp+80],0
    mov DWORD PTR [rsp+84],0
    mov rsi,r12
    add r13,r12
    jc gng_generate_bad
gng_generate_seed:
    mov rcx,rsi
    mov rdx,r13
    lea r8,[rsp+64]
    call gng_scan
    test rax,rax
    jz gng_generate_loop
    mov rsi,rax
    mov rcx,QWORD PTR [rbx]
    mov rdx,QWORD PTR [rsp+64]
    mov r8d,DWORD PTR [rsp+72]
    call gng_lookup
    mov edx,DWORD PTR [rsp+60]
    cmp edx,3
    jb gng_generate_seed_append
    mov ecx,DWORD PTR [rsp+52]
    mov DWORD PTR [rsp+48],ecx
    mov ecx,DWORD PTR [rsp+56]
    mov DWORD PTR [rsp+52],ecx
    mov DWORD PTR [rsp+56],eax
    jmp gng_generate_seed
gng_generate_seed_append:
    mov DWORD PTR [rsp+rdx*4+48],eax
    inc DWORD PTR [rsp+60]
    jmp gng_generate_seed
gng_generate_loop:
    mov eax,DWORD PTR [rsp+80]
    cmp eax,DWORD PTR [rbx+40]
    jae gng_generate_success
    mov rcx,QWORD PTR [rbx]
    lea rdx,[rsp+48]
    mov r8d,DWORD PTR [rsp+60]
    lea r9,[rbx+48]
    call gng_next
    test eax,eax
    jz gng_generate_success
    mov DWORD PTR [rsp+88],eax
    mov edx,eax
    mov rcx,QWORD PTR [rbx]
    lea r8,[rsp+92]
    call gng_token
    test rax,rax
    jz gng_generate_bad
    mov rsi,rax
    mov DWORD PTR [rsp+96],0
    cmp DWORD PTR [rsp+80],0
    je gng_generate_fit
    ; no space before closing punctuation, no space after opening brackets
    mov al,BYTE PTR [rsi]
    cmp al,46
    je gng_generate_fit
    cmp al,44
    je gng_generate_fit
    cmp al,33
    je gng_generate_fit
    cmp al,63
    je gng_generate_fit
    cmp al,58
    je gng_generate_fit
    cmp al,59
    je gng_generate_fit
    cmp al,41
    je gng_generate_fit
    cmp al,93
    je gng_generate_fit
    cmp al,125
    je gng_generate_fit
    cmp DWORD PTR [rsp+84],1
    je gng_generate_fit
    mov DWORD PTR [rsp+96],1
gng_generate_fit:
    mov rax,QWORD PTR [rbx+56]
    mov edx,DWORD PTR [rsp+92]
    add rdx,rax
    jc gng_generate_bad
    mov ecx,DWORD PTR [rsp+96]
    add rdx,rcx
    jc gng_generate_bad
    cmp rdx,r15
    jae gng_generate_success
    lea rdi,[r14+rax]
    test ecx,ecx
    jz gng_generate_write
    mov BYTE PTR [rdi],32
    inc rdi
gng_generate_write:
    mov DWORD PTR [rsp+84],0
    mov al,BYTE PTR [rsi]
    cmp al,40
    je gng_generate_open
    cmp al,91
    je gng_generate_open
    cmp al,123
    jne gng_generate_copy
gng_generate_open:
    mov DWORD PTR [rsp+84],1
gng_generate_copy:
    mov ecx,DWORD PTR [rsp+92]
    cld
    rep movsb
    mov BYTE PTR [rdi],0
    sub rdi,r14
    mov QWORD PTR [rbx+56],rdi
    inc DWORD PTR [rsp+80]
    mov eax,DWORD PTR [rsp+88]
    mov edx,DWORD PTR [rsp+60]
    cmp edx,3
    jb gng_generate_append
    mov ecx,DWORD PTR [rsp+52]
    mov DWORD PTR [rsp+48],ecx
    mov ecx,DWORD PTR [rsp+56]
    mov DWORD PTR [rsp+52],ecx
    mov DWORD PTR [rsp+56],eax
    jmp gng_generate_loop
gng_generate_append:
    mov DWORD PTR [rsp+rdx*4+48],eax
    inc DWORD PTR [rsp+60]
    jmp gng_generate_loop
gng_generate_success:
    mov eax,DWORD PTR [rsp+80]
    jmp gng_generate_done
gng_generate_bad:
    mov eax,-1
gng_generate_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gng_generate ENDP

END

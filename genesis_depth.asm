; Genesis Depth 1: bounded, evidence-grounded cognitive extension.
; Windows x64 ABI, no imports, no CRT, no writable globals.
; Caller owns state/workspace/output; buffers must be disjoint and correctly sized.
; IDs 1-based; 0 wildcard/none. ASCII canonical words, max 31 bytes.
OPTION CASEMAP:NONE
GD_MAGIC EQU 31444747h
GD_VERSION EQU 1
GD_NC EQU 128
GD_NF EQU 256
GD_NR EQU 64
GD_NW EQU 512
GD_CB EQU 40
GD_FB EQU 24
GD_RB EQU 16
GD_WB EQU 40
GD_CO EQU 64
GD_FO EQU GD_CO+GD_NC*GD_CB
GD_RO EQU GD_FO+GD_NF*GD_FB
GD_STATE EQU GD_RO+GD_NR*GD_RB
GD_SNAP EQU GD_STATE+8
GD_WORK EQU 64+GD_NW*GD_WB
GD_OUT EQU 2048
GD_BUDGET EQU 2000000
; state offsets: magic/version/nconcept/nfact/nrule/focus/focuspred/reserved
; workspace offsets: count,best,alternative,status,flags,operations,query[6],reserved
; fact: s,p,o,confidence,source,reserved
; proof: s,p,o,confidence,source,origin,parentA,parentB,rule,reserved
; query: s,p,o,excluded fact ID,mode (0 wh,1 exact),reserved
.const
s_what db "what",0
s_why db "why",0
s_how db "how",0
s_does db "does",0
s_is db "is",0
s_about db "about",0
s_it db "it",0
s_do db "do",0
s_a db "a",0
s_an db "an",0
s_the db "the",0
s_unknown db "Insufficient learned knowledge.",0
s_invalid db "Invalid reasoning request.",0
s_yes db "Supported: ",0
s_space db " ",0
s_period db ".",0
s_source db " (source: ",0
s_close db ")",0
s_derived db " This follows from ",0
s_and db " and ",0
s_alt db " Another supported result is ",0
s_bound db " Search was bounded; additional evidence may exist.",0
s_depth db " Further supporting premises are not expanded here.",0
.code

PUBLIC gd_sizes

gd_sizes PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    test rcx, rcx
    jz gd_sizes_bad
    mov DWORD PTR [rcx], GD_STATE
    mov DWORD PTR [rcx+4], GD_WORK
    mov DWORD PTR [rcx+8], GD_SNAP
    mov DWORD PTR [rcx+12], GD_OUT
    mov eax, 1
    jmp gd_sizes_done
gd_sizes_bad:
    xor eax, eax

gd_sizes_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_sizes ENDP

PUBLIC gd_init

gd_init PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    test rcx,rcx
    jz gd_init_bad
    cmp edx,GD_STATE
    jb gd_init_bad
    mov rbx,rcx
    mov rdi,rcx
    mov ecx,GD_STATE/8
    xor eax,eax
    cld
    rep stosq
    mov DWORD PTR [rbx],GD_MAGIC
    mov DWORD PTR [rbx+4],GD_VERSION
    mov eax,1
    jmp gd_init_done
gd_init_bad:
    xor eax,eax

gd_init_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_init ENDP

gd_ok PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    xor eax,eax
    test rcx,rcx
    jz gd_ok_done
    cmp DWORD PTR [rcx],GD_MAGIC
    jne gd_ok_done
    cmp DWORD PTR [rcx+4],GD_VERSION
    jne gd_ok_done
    cmp DWORD PTR [rcx+8],GD_NC
    ja gd_ok_done
    cmp DWORD PTR [rcx+12],GD_NF
    ja gd_ok_done
    cmp DWORD PTR [rcx+16],GD_NR
    ja gd_ok_done
    mov eax,1

gd_ok_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_ok ENDP

gd_norm PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    xor eax,eax
    test rcx,rcx
    jz gd_norm_done
    test rdx,rdx
    jz gd_norm_done
    xor r8d,r8d
gd_norm_loop:
    movzx r9d,BYTE PTR [rcx+r8]
    test r9b,r9b
    jz gd_norm_end
    cmp r8d,31
    jae gd_norm_bad
    cmp r9b,65
    jb gd_norm_check
    cmp r9b,90
    ja gd_norm_check
    add r9b,32
gd_norm_check:
    cmp r9b,97
    jb gd_norm_digit
    cmp r9b,122
    jbe gd_norm_put
gd_norm_digit:
    cmp r9b,48
    jb gd_norm_other
    cmp r9b,57
    jbe gd_norm_put
gd_norm_other:
    cmp r9b,95
    je gd_norm_put
    cmp r9b,45
    jne gd_norm_bad
gd_norm_put:
    mov BYTE PTR [rdx+r8],r9b
    inc r8d
    jmp gd_norm_loop
gd_norm_end:
    mov BYTE PTR [rdx+r8],0
    mov eax,r8d
    jmp gd_norm_done
gd_norm_bad:
    xor eax,eax

gd_norm_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_norm ENDP

gd_eq PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    xor eax,eax
gd_eq_loop:
    mov r8b,BYTE PTR [rcx]
    cmp r8b,BYTE PTR [rdx]
    jne gd_eq_done
    test r8b,r8b
    jz gd_eq_yes
    inc rcx
    inc rdx
    jmp gd_eq_loop
gd_eq_yes:
    mov eax,1

gd_eq_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_eq ENDP

PUBLIC gd_lookup

gd_lookup PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rbx,rcx
    mov rsi,rdx
    call gd_ok
    test eax,eax
    jz gd_lookup_bad
    mov rcx,rsi
    lea rdx,[rsp+32]
    call gd_norm
    test eax,eax
    jz gd_lookup_bad
    mov r12d,eax
    xor edi,edi
gd_lookup_loop:
    cmp edi,DWORD PTR [rbx+8]
    jae gd_lookup_bad
    imul r13,rdi,GD_CB
    lea r13,[rbx+r13+GD_CO]
    inc edi
    cmp DWORD PTR [r13+4],r12d
    jne gd_lookup_loop
    lea rcx,[r13+8]
    lea rdx,[rsp+32]
    call gd_eq
    test eax,eax
    jz gd_lookup_loop
    mov eax,DWORD PTR [r13]
    jmp gd_lookup_done
gd_lookup_bad:
    xor eax,eax

gd_lookup_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_lookup ENDP

PUBLIC gd_intern

gd_intern PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rbx,rcx
    mov rsi,rdx
    call gd_ok
    test eax,eax
    jz gd_intern_bad
    mov rcx,rbx
    mov rdx,rsi
    call gd_lookup
    test eax,eax
    jnz gd_intern_done
    mov rcx,rsi
    lea rdx,[rsp+32]
    call gd_norm
    test eax,eax
    jz gd_intern_bad
    mov r12d,eax
    mov edi,DWORD PTR [rbx+8]
    cmp edi,GD_NC
    jae gd_intern_bad
    imul r13,rdi,GD_CB
    lea r13,[rbx+r13+GD_CO]
    inc edi
    mov DWORD PTR [r13],edi
    mov DWORD PTR [r13+4],r12d
    lea rsi,[rsp+32]
    lea rdi,[r13+8]
    lea ecx,[r12+1]
    cld
    rep movsb
    inc DWORD PTR [rbx+8]
    mov eax,DWORD PTR [r13]
    jmp gd_intern_done
gd_intern_bad:
    xor eax,eax

gd_intern_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_intern ENDP

PUBLIC gd_alias

gd_alias PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rbx,rcx
    mov rsi,rdx
    mov r12d,r8d
    call gd_ok
    test eax,eax
    jz gd_alias_bad
    test r12d,r12d
    jz gd_alias_bad
    cmp r12d,DWORD PTR [rbx+8]
    ja gd_alias_bad
    lea eax,[r12-1]
    imul rax,rax,GD_CB
    cmp DWORD PTR [rbx+rax+GD_CO],r12d
    jne gd_alias_bad
    mov rcx,rbx
    mov rdx,rsi
    call gd_lookup
    test eax,eax
    jz gd_alias_new
    cmp eax,r12d
    jne gd_alias_bad
    mov eax,1
    jmp gd_alias_done
gd_alias_new:
    mov rcx,rbx
    mov rdx,rsi
    call gd_intern
    test eax,eax
    jz gd_alias_bad
    dec eax
    imul rax,rax,GD_CB
    mov DWORD PTR [rbx+rax+GD_CO],r12d
    mov eax,1
    jmp gd_alias_done
gd_alias_bad:
    xor eax,eax

gd_alias_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_alias ENDP

gd_canon PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    xor eax,eax
    test edx,edx
    jz gd_canon_done
    cmp edx,DWORD PTR [rcx+8]
    ja gd_canon_done
    lea eax,[rdx-1]
    imul rax,rax,GD_CB
    mov eax,DWORD PTR [rcx+rax+GD_CO]

gd_canon_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_canon ENDP

PUBLIC gd_add_fact

gd_add_fact PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rbx,rcx
    mov rsi,rdx
    call gd_ok
    test eax,eax
    jz gd_add_fact_bad
    test rsi,rsi
    jz gd_add_fact_bad
    xor edi,edi
gd_add_fact_ids:
    mov r12d,DWORD PTR [rsi+rdi*4]
    mov rcx,rbx
    mov edx,r12d
    call gd_canon
    test eax,eax
    jz gd_add_fact_bad
    cmp eax,r12d
    jne gd_add_fact_bad
    inc edi
    cmp edi,3
    jb gd_add_fact_ids
    mov r12d,DWORD PTR [rsi+16]
    mov rcx,rbx
    mov edx,r12d
    call gd_canon
    test eax,eax
    jz gd_add_fact_bad
    cmp eax,r12d
    jne gd_add_fact_bad
    mov eax,DWORD PTR [rsi+12]
    test eax,eax
    jz gd_add_fact_bad
    cmp eax,1000
    ja gd_add_fact_bad
    cmp DWORD PTR [rsi+20],0
    jne gd_add_fact_bad
    xor edi,edi
gd_add_fact_scan:
    cmp edi,DWORD PTR [rbx+12]
    jae gd_add_fact_append
    imul rax,rdi,GD_FB
    lea r13,[rbx+rax+GD_FO]
    inc edi
    mov rax,QWORD PTR [rsi]
    cmp rax,QWORD PTR [r13]
    jne gd_add_fact_scan
    mov rax,QWORD PTR [rsi+8]
    cmp rax,QWORD PTR [r13+8]
    jne gd_add_fact_scan
    mov rax,QWORD PTR [rsi+16]
    cmp rax,QWORD PTR [r13+16]
    jne gd_add_fact_scan
    mov eax,edi
    jmp gd_add_fact_done
gd_add_fact_append:
    cmp edi,GD_NF
    jae gd_add_fact_bad
    imul rax,rdi,GD_FB
    lea r13,[rbx+rax+GD_FO]
    mov rax,QWORD PTR [rsi]
    mov QWORD PTR [r13],rax
    mov rax,QWORD PTR [rsi+8]
    mov QWORD PTR [r13+8],rax
    mov rax,QWORD PTR [rsi+16]
    mov QWORD PTR [r13+16],rax
    inc edi
    mov DWORD PTR [rbx+12],edi
    mov eax,edi
    jmp gd_add_fact_done
gd_add_fact_bad:
    xor eax,eax

gd_add_fact_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_add_fact ENDP

PUBLIC gd_add_rule

gd_add_rule PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rbx,rcx
    mov rsi,rdx
    call gd_ok
    test eax,eax
    jz gd_add_rule_bad
    test rsi,rsi
    jz gd_add_rule_bad
    xor edi,edi
gd_add_rule_ids:
    mov r12d,DWORD PTR [rsi+rdi*4]
    mov rcx,rbx
    mov edx,r12d
    call gd_canon
    test eax,eax
    jz gd_add_rule_bad
    cmp eax,r12d
    jne gd_add_rule_bad
    inc edi
    cmp edi,3
    jb gd_add_rule_ids
    mov eax,DWORD PTR [rsi+12]
    test eax,eax
    jz gd_add_rule_bad
    cmp eax,1000
    ja gd_add_rule_bad
    xor edi,edi
gd_add_rule_scan:
    cmp edi,DWORD PTR [rbx+16]
    jae gd_add_rule_append
    imul rax,rdi,GD_RB
    lea r13,[rbx+rax+GD_RO]
    inc edi
    mov rax,QWORD PTR [rsi]
    cmp rax,QWORD PTR [r13]
    jne gd_add_rule_scan
    mov rax,QWORD PTR [rsi+8]
    cmp rax,QWORD PTR [r13+8]
    jne gd_add_rule_scan
    mov eax,edi
    jmp gd_add_rule_done
gd_add_rule_append:
    cmp edi,GD_NR
    jae gd_add_rule_bad
    imul rax,rdi,GD_RB
    lea r13,[rbx+rax+GD_RO]
    mov rax,QWORD PTR [rsi]
    mov QWORD PTR [r13],rax
    mov rax,QWORD PTR [rsi+8]
    mov QWORD PTR [r13+8],rax
    inc edi
    mov DWORD PTR [rbx+16],edi
    mov eax,edi
    jmp gd_add_rule_done
gd_add_rule_bad:
    xor eax,eax

gd_add_rule_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_add_rule ENDP

gd_append_proof PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rbx,rcx
    mov rsi,rdx
    xor edi,edi
gd_ap_scan:
    cmp edi,DWORD PTR [rbx]
    jae gd_ap_add
    imul rax,rdi,GD_WB
    lea r13,[rbx+rax+64]
    inc edi
    mov rax,QWORD PTR [rsi]
    cmp rax,QWORD PTR [r13]
    jne gd_ap_scan
    mov eax,DWORD PTR [rsi+8]
    cmp eax,DWORD PTR [r13+8]
    jne gd_ap_scan
    mov eax,DWORD PTR [rsi+12]
    cmp DWORD PTR [r13+12],eax
    jae gd_ap_skip
    jmp gd_ap_scan
gd_ap_add:
    cmp edi,GD_NW
    jae gd_ap_full
    imul rax,rdi,GD_WB
    lea rdi,[rbx+rax+64]
    mov ecx,GD_WB/8
    cld
    rep movsq
    inc DWORD PTR [rbx]
    mov eax,1
    jmp gd_append_proof_done
gd_ap_full:
    or DWORD PTR [rbx+16],1
gd_ap_skip:
    xor eax,eax

gd_append_proof_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_append_proof ENDP

gd_record PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    lea eax,[rdx-1]
    imul rax,rax,GD_WB
    lea rax,[rcx+rax+64]

gd_record_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_record ENDP

PUBLIC gd_reason

gd_reason PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rbx,rcx
    mov rsi,rdx
    mov r12,r8
    call gd_ok
    test eax,eax
    jz gd_reason_bad
    test rsi,rsi
    jz gd_reason_bad
    test r12,r12
    jz gd_reason_bad
    ; validate query IDs canonical or wildcard
    xor edi,edi
gd_r_q:
    mov r13d,DWORD PTR [rsi+rdi*4]
    test r13d,r13d
    jz gd_r_qnext
    mov rcx,rbx
    mov edx,r13d
    call gd_canon
    cmp eax,r13d
    jne gd_reason_bad
gd_r_qnext:
    inc edi
    cmp edi,3
    jb gd_r_q
    mov eax,DWORD PTR [rsi+12]
    cmp eax,DWORD PTR [rbx+12]
    ja gd_reason_bad
    cmp DWORD PTR [rsi+16],1
    ja gd_reason_bad
    cmp DWORD PTR [rsi+20],0
    jne gd_reason_bad
    mov rdi,r12
    xor eax,eax
    mov ecx,GD_WORK/8
    cld
    rep stosq
    mov rax,QWORD PTR [rsi]
    mov QWORD PTR [r12+24],rax
    mov rax,QWORD PTR [rsi+8]
    mov QWORD PTR [r12+32],rax
    mov rax,QWORD PTR [rsi+16]
    mov QWORD PTR [r12+40],rax
    ; initialize immutable direct proofs
    xor r13d,r13d
gd_r_direct:
    cmp r13d,DWORD PTR [rbx+12]
    jae gd_r_round
    imul rax,r13,GD_FB
    lea r14,[rbx+rax+GD_FO]
    inc r13d
    cmp r13d,DWORD PTR [r12+36]
    je gd_r_direct
    mov rax,QWORD PTR [r14]
    mov QWORD PTR [rsp+32],rax
    mov rax,QWORD PTR [r14+8]
    mov QWORD PTR [rsp+40],rax
    mov eax,DWORD PTR [r14+16]
    mov DWORD PTR [rsp+48],eax
    mov DWORD PTR [rsp+52],r13d
    mov QWORD PTR [rsp+56],0
    mov QWORD PTR [rsp+64],0
    mov rcx,r12
    lea rdx,[rsp+32]
    call gd_append_proof
    jmp gd_r_direct
gd_r_round:
    mov eax,DWORD PTR [r12]
    mov DWORD PTR [rsp+72],eax
    xor r13d,r13d
gd_r_rules:
    cmp r13d,DWORD PTR [rbx+16]
    jae gd_r_round_end
    imul rax,r13,GD_RB
    lea r14,[rbx+rax+GD_RO]
    mov DWORD PTR [rsp+76],0
gd_r_first:
    mov eax,DWORD PTR [rsp+76]
    cmp eax,DWORD PTR [rsp+72]
    jae gd_r_next_rule
    imul rax,rax,GD_WB
    lea r15,[r12+rax+64]
    mov eax,DWORD PTR [r15+4]
    cmp eax,DWORD PTR [r14]
    jne gd_r_next_first
    xor edi,edi
gd_r_second:
    cmp edi,DWORD PTR [rsp+72]
    jae gd_r_next_first
    inc DWORD PTR [r12+20]
    cmp DWORD PTR [r12+20],GD_BUDGET
    jae gd_r_budget
    imul rax,rdi,GD_WB
    lea rsi,[r12+rax+64]
    mov eax,DWORD PTR [rsi+4]
    cmp eax,DWORD PTR [r14+4]
    jne gd_r_next_second
    mov eax,DWORD PTR [r15+8]
    cmp eax,DWORD PTR [rsi]
    jne gd_r_next_second
    mov eax,DWORD PTR [r15]
    mov DWORD PTR [rsp+32],eax
    mov eax,DWORD PTR [r14+8]
    mov DWORD PTR [rsp+36],eax
    mov eax,DWORD PTR [rsi+8]
    mov DWORD PTR [rsp+40],eax
    mov eax,DWORD PTR [r15+12]
    cmp eax,DWORD PTR [rsi+12]
    cmova eax,DWORD PTR [rsi+12]
    cmp eax,DWORD PTR [r14+12]
    cmova eax,DWORD PTR [r14+12]
    mov DWORD PTR [rsp+44],eax
    mov QWORD PTR [rsp+48],0
    mov eax,DWORD PTR [rsp+76]
    inc eax
    mov DWORD PTR [rsp+56],eax
    lea eax,[rdi+1]
    mov DWORD PTR [rsp+60],eax
    lea eax,[r13+1]
    mov DWORD PTR [rsp+64],eax
    mov DWORD PTR [rsp+68],0
    mov rcx,r12
    lea rdx,[rsp+32]
    call gd_append_proof
    test DWORD PTR [r12+16],1
    jnz gd_r_rank
gd_r_next_second:
    inc edi
    jmp gd_r_second
gd_r_next_first:
    inc DWORD PTR [rsp+76]
    jmp gd_r_first
gd_r_next_rule:
    inc r13d
    jmp gd_r_rules
gd_r_round_end:
    mov eax,DWORD PTR [r12]
    cmp eax,DWORD PTR [rsp+72]
    jne gd_r_round
    jmp gd_r_rank
gd_r_budget:
    or DWORD PTR [r12+16],2
gd_r_rank:
    mov rcx,r12
    call gd_rank
    jmp gd_reason_done
gd_reason_bad:
    mov eax,-1

gd_reason_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_reason ENDP

gd_rank PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rbx,rcx
    mov DWORD PTR [rbx+4],0
    mov DWORD PTR [rbx+8],0
    mov DWORD PTR [rbx+12],0
    xor edi,edi
    xor r12d,r12d
gd_rank_loop:
    cmp edi,DWORD PTR [rbx]
    jae gd_rank_altstart
    imul rax,rdi,GD_WB
    lea rsi,[rbx+rax+64]
    inc edi
    mov eax,DWORD PTR [rbx+24]
    test eax,eax
    jz gd_rank_p
    cmp eax,DWORD PTR [rsi]
    jne gd_rank_loop
gd_rank_p:
    mov eax,DWORD PTR [rbx+28]
    test eax,eax
    jz gd_rank_o
    cmp eax,DWORD PTR [rsi+4]
    jne gd_rank_loop
gd_rank_o:
    mov eax,DWORD PTR [rbx+32]
    test eax,eax
    jz gd_rank_score
    cmp eax,DWORD PTR [rsi+8]
    jne gd_rank_loop
gd_rank_score:
    mov eax,DWORD PTR [rsi+12]
    cmp eax,r12d
    jbe gd_rank_loop
    mov r12d,eax
    mov DWORD PTR [rbx+4],edi
    jmp gd_rank_loop
gd_rank_altstart:
    mov edx,DWORD PTR [rbx+4]
    test edx,edx
    jz gd_rank_none
    mov rcx,rbx
    call gd_record
    mov r13,rax
    xor edi,edi
    xor r12d,r12d
gd_rank_altloop:
    cmp edi,DWORD PTR [rbx]
    jae gd_rank_end
    imul rax,rdi,GD_WB
    lea rsi,[rbx+rax+64]
    inc edi
    mov eax,DWORD PTR [rbx+24]
    test eax,eax
    jz gd_rank_altp
    cmp eax,DWORD PTR [rsi]
    jne gd_rank_altloop
gd_rank_altp:
    mov eax,DWORD PTR [rbx+28]
    test eax,eax
    jz gd_rank_alto
    cmp eax,DWORD PTR [rsi+4]
    jne gd_rank_altloop
gd_rank_alto:
    mov eax,DWORD PTR [rbx+32]
    test eax,eax
    jz gd_rank_altdist
    cmp eax,DWORD PTR [rsi+8]
    jne gd_rank_altloop
gd_rank_altdist:
    mov rax,QWORD PTR [r13]
    cmp rax,QWORD PTR [rsi]
    jne gd_rank_altscore
    mov eax,DWORD PTR [r13+8]
    cmp eax,DWORD PTR [rsi+8]
    je gd_rank_altloop
gd_rank_altscore:
    mov eax,DWORD PTR [rsi+12]
    cmp eax,r12d
    jbe gd_rank_altloop
    mov r12d,eax
    mov DWORD PTR [rbx+8],edi
    jmp gd_rank_altloop
gd_rank_end:
    mov eax,1
    cmp DWORD PTR [rbx+8],0
    je gd_rank_store
    inc eax
gd_rank_store:
    mov DWORD PTR [rbx+12],eax
    jmp gd_rank_done
gd_rank_none:
    xor eax,eax

gd_rank_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_rank ENDP

PUBLIC gd_verify

gd_verify PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rbx,rcx
    mov r12,rdx
    call gd_ok
    test eax,eax
    jz gd_verify_bad
    test r12,r12
    jz gd_verify_bad
    cmp DWORD PTR [r12],GD_NW
    ja gd_verify_bad
    mov eax,DWORD PTR [r12+36]
    cmp eax,DWORD PTR [rbx+12]
    ja gd_verify_bad
    xor edi,edi
gd_v_loop:
    cmp edi,DWORD PTR [r12]
    jae gd_v_rank
    imul rax,rdi,GD_WB
    lea r13,[r12+rax+64]
    inc edi
    cmp DWORD PTR [r13+36],0
    jne gd_verify_bad
    mov eax,DWORD PTR [r13+20]
    test eax,eax
    jz gd_v_derived
    cmp eax,DWORD PTR [rbx+12]
    ja gd_verify_bad
    cmp eax,DWORD PTR [r12+36]
    je gd_verify_bad
    dec eax
    imul rax,rax,GD_FB
    lea r14,[rbx+rax+GD_FO]
    mov rax,QWORD PTR [r13]
    cmp rax,QWORD PTR [r14]
    jne gd_verify_bad
    mov rax,QWORD PTR [r13+8]
    cmp rax,QWORD PTR [r14+8]
    jne gd_verify_bad
    mov eax,DWORD PTR [r13+16]
    cmp eax,DWORD PTR [r14+16]
    jne gd_verify_bad
    cmp QWORD PTR [r13+24],0
    jne gd_verify_bad
    cmp DWORD PTR [r13+32],0
    jne gd_verify_bad
    jmp gd_v_loop
gd_v_derived:
    cmp DWORD PTR [r13+16],0
    jne gd_verify_bad
    mov edx,DWORD PTR [r13+24]
    test edx,edx
    jz gd_verify_bad
    cmp edx,edi
    jae gd_verify_bad
    mov rcx,r12
    call gd_record
    mov r14,rax
    mov edx,DWORD PTR [r13+28]
    test edx,edx
    jz gd_verify_bad
    cmp edx,edi
    jae gd_verify_bad
    mov rcx,r12
    call gd_record
    mov r15,rax
    mov eax,DWORD PTR [r13+32]
    test eax,eax
    jz gd_verify_bad
    cmp eax,DWORD PTR [rbx+16]
    ja gd_verify_bad
    dec eax
    imul rax,rax,GD_RB
    lea rsi,[rbx+rax+GD_RO]
    mov eax,DWORD PTR [r14+4]
    cmp eax,DWORD PTR [rsi]
    jne gd_verify_bad
    mov eax,DWORD PTR [r15+4]
    cmp eax,DWORD PTR [rsi+4]
    jne gd_verify_bad
    mov eax,DWORD PTR [r14+8]
    cmp eax,DWORD PTR [r15]
    jne gd_verify_bad
    mov eax,DWORD PTR [r14]
    cmp eax,DWORD PTR [r13]
    jne gd_verify_bad
    mov eax,DWORD PTR [rsi+8]
    cmp eax,DWORD PTR [r13+4]
    jne gd_verify_bad
    mov eax,DWORD PTR [r15+8]
    cmp eax,DWORD PTR [r13+8]
    jne gd_verify_bad
    mov eax,DWORD PTR [r14+12]
    cmp eax,DWORD PTR [r15+12]
    cmova eax,DWORD PTR [r15+12]
    cmp eax,DWORD PTR [rsi+12]
    cmova eax,DWORD PTR [rsi+12]
    cmp eax,DWORD PTR [r13+12]
    jne gd_verify_bad
    jmp gd_v_loop
gd_v_rank:
    mov r13,QWORD PTR [r12+4]
    mov r14d,DWORD PTR [r12+12]
    mov rcx,r12
    call gd_rank
    cmp r13,QWORD PTR [r12+4]
    jne gd_verify_bad
    cmp r14d,eax
    jne gd_verify_bad
    mov eax,1
    jmp gd_verify_done
gd_verify_bad:
    xor eax,eax

gd_verify_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_verify ENDP

gd_tokenize PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rsi,rcx
    mov rdi,rdx
    xor r12d,r12d
    xor r13d,r13d
    xor r14d,r14d
    test rsi,rsi
    jz gd_tok_bad
    test rdi,rdi
    jz gd_tok_bad
gd_tok_loop:
    cmp r14d,384
    jae gd_tok_bad
    movzx eax,BYTE PTR [rsi+r14]
    inc r14d
    test al,al
    jz gd_tok_end
    cmp al,32
    je gd_tok_sep
    cmp al,9
    je gd_tok_sep
    cmp al,10
    je gd_tok_sep
    cmp al,13
    je gd_tok_sep
    cmp al,63
    je gd_tok_sep
    cmp al,46
    je gd_tok_sep
    cmp al,44
    je gd_tok_sep
    cmp al,33
    je gd_tok_sep
    cmp al,65
    jb gd_tok_char
    cmp al,90
    ja gd_tok_char
    add al,32
gd_tok_char:
    cmp al,97
    jb gd_tok_digit
    cmp al,122
    jbe gd_tok_put
gd_tok_digit:
    cmp al,48
    jb gd_tok_other
    cmp al,57
    jbe gd_tok_put
gd_tok_other:
    cmp al,95
    je gd_tok_put
    cmp al,45
    jne gd_tok_bad
gd_tok_put:
    cmp r12d,12
    jae gd_tok_bad
    cmp r13d,31
    jae gd_tok_bad
    mov edx,r12d
    shl edx,5
    add edx,r13d
    mov BYTE PTR [rdi+rdx],al
    inc r13d
    jmp gd_tok_loop
gd_tok_sep:
    test r13d,r13d
    jz gd_tok_loop
    mov edx,r12d
    shl edx,5
    add edx,r13d
    mov BYTE PTR [rdi+rdx],0
    inc r12d
    xor r13d,r13d
    jmp gd_tok_loop
gd_tok_end:
    test r13d,r13d
    jz gd_tok_ret
    mov edx,r12d
    shl edx,5
    add edx,r13d
    mov BYTE PTR [rdi+rdx],0
    inc r12d
gd_tok_ret:
    mov eax,r12d
    jmp gd_tokenize_done
gd_tok_bad:
    mov eax,-1

gd_tokenize_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_tokenize ENDP

PUBLIC gd_parse

gd_parse PROC FRAME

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

    sub rsp, 480
    .allocstack 480
    .endprolog

    mov rbx,rcx
    mov rsi,rdx
    mov r12,r8
    call gd_ok
    test eax,eax
    jz gd_parse_bad
    test rsi,rsi
    jz gd_parse_bad
    test r12,r12
    jz gd_parse_bad
    mov QWORD PTR [r12],0
    mov QWORD PTR [r12+8],0
    mov QWORD PTR [r12+16],0
    mov rcx,rsi
    lea rdx,[rsp+64]
    call gd_tokenize
    test eax,eax
    js gd_parse_bad
    ; Drop grammar articles before matching the controlled patterns.
    mov r13d,eax
    xor edi,edi
    xor esi,esi
gd_parse_compact:
    cmp edi,r13d
    jae gd_parse_compacted
    mov eax,edi
    shl eax,5
    lea r14,[rsp+rax+64]
    inc edi
    mov rcx,r14
    lea rdx,s_a
    call gd_eq
    test eax,eax
    jnz gd_parse_compact
    mov rcx,r14
    lea rdx,s_an
    call gd_eq
    test eax,eax
    jnz gd_parse_compact
    mov rcx,r14
    lea rdx,s_the
    call gd_eq
    test eax,eax
    jnz gd_parse_compact
    mov eax,esi
    shl eax,5
    lea r15,[rsp+rax+64]
    mov rax,QWORD PTR [r14]
    mov QWORD PTR [r15],rax
    mov rax,QWORD PTR [r14+8]
    mov QWORD PTR [r15+8],rax
    mov rax,QWORD PTR [r14+16]
    mov QWORD PTR [r15+16],rax
    mov rax,QWORD PTR [r14+24]
    mov QWORD PTR [r15+24],rax
    inc esi
    jmp gd_parse_compact
gd_parse_compacted:
    mov eax,esi
    mov r13d,eax
    cmp eax,3
    je gd_parse_three
    cmp eax,4
    je gd_parse_four
    jmp gd_parse_bad
gd_parse_three:
    lea rcx,[rsp+64]
    lea rdx,s_is
    call gd_eq
    test eax,eax
    jnz gd_parse_is_question
    lea rcx,[rsp+64]
    lea rdx,s_what
    call gd_eq
    test eax,eax
    jz gd_parse_bad
    lea rcx,[rsp+96]
    lea rdx,s_is
    call gd_eq
    test eax,eax
    jz gd_parse_about
    lea r14,[rsp+128]
    lea r15,s_is
    jmp gd_parse_resolve
gd_parse_about:
    lea rcx,[rsp+96]
    lea rdx,s_about
    call gd_eq
    test eax,eax
    jz gd_parse_bad
    mov eax,DWORD PTR [rbx+20]
    test eax,eax
    jz gd_parse_bad
    mov eax,DWORD PTR [rbx+24]
    mov DWORD PTR [r12+4],eax
    lea r14,[rsp+128]
    xor r15d,r15d
    jmp gd_parse_resolve
gd_parse_is_question:
    ; Is S O? (articles already removed).
    lea r14,[rsp+96]
    lea r15,s_is
    mov rcx,rbx
    lea rdx,[rsp+128]
    call gd_lookup
    test eax,eax
    jz gd_parse_bad
    mov DWORD PTR [r12+8],eax
    mov DWORD PTR [r12+16],1
    jmp gd_parse_resolve
gd_parse_four:
    lea rcx,[rsp+64]
    lea rdx,s_does
    call gd_eq
    test eax,eax
    jz gd_parse_wh
    ; does S P O
    lea r14,[rsp+96]
    lea r15,[rsp+128]
    mov rcx,rbx
    lea rdx,[rsp+160]
    call gd_lookup
    test eax,eax
    jz gd_parse_bad
    mov DWORD PTR [r12+8],eax
    mov DWORD PTR [r12+16],1
    jmp gd_parse_resolve
gd_parse_wh:
    lea rcx,[rsp+64]
    lea rdx,s_what
    call gd_eq
    test eax,eax
    jnz gd_parse_wh2
    lea rcx,[rsp+64]
    lea rdx,s_why
    call gd_eq
    test eax,eax
    jnz gd_parse_wh2
    lea rcx,[rsp+64]
    lea rdx,s_how
    call gd_eq
    test eax,eax
    jz gd_parse_bad
gd_parse_wh2:
    lea rcx,[rsp+96]
    lea rdx,s_is
    call gd_eq
    test eax,eax
    jnz gd_parse_explain_is
    lea rcx,[rsp+96]
    lea rdx,s_does
    call gd_eq
    test eax,eax
    jz gd_parse_bad
    lea r14,[rsp+128]
    lea r15,[rsp+160]
    mov rcx,r15
    lea rdx,s_do
    call gd_eq
    test eax,eax
    jz gd_parse_resolve
    xor r15d,r15d
    jmp gd_parse_resolve
gd_parse_explain_is:
    ; Why/how/what is S O? exact claim with explanation.
    lea r14,[rsp+128]
    lea r15,s_is
    mov rcx,rbx
    lea rdx,[rsp+160]
    call gd_lookup
    test eax,eax
    jz gd_parse_bad
    mov DWORD PTR [r12+8],eax
    mov DWORD PTR [r12+16],1
    jmp gd_parse_resolve
gd_parse_resolve:
    mov rcx,r14
    lea rdx,s_it
    call gd_eq
    test eax,eax
    jz gd_parse_subject
    mov eax,DWORD PTR [rbx+20]
    jmp gd_parse_subcheck
gd_parse_subject:
    mov rcx,rbx
    mov rdx,r14
    call gd_lookup
gd_parse_subcheck:
    test eax,eax
    jz gd_parse_bad
    mov DWORD PTR [r12],eax
    test r15,r15
    jz gd_parse_yes
    mov rcx,rbx
    mov rdx,r15
    call gd_lookup
    test eax,eax
    jz gd_parse_bad
    mov DWORD PTR [r12+4],eax
gd_parse_yes:
    mov eax,1
    jmp gd_parse_done
gd_parse_bad:
    xor eax,eax

gd_parse_done:
    add rsp, 480

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_parse ENDP

gd_emit PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rbx,rcx
    mov rsi,rdx
    mov rdi,QWORD PTR [rbx]
    mov r12d,DWORD PTR [rbx+8]
    mov r13d,r8d
gd_emit_loop:
    mov al,BYTE PTR [rsi]
    test al,al
    jz gd_emit_end
    cmp r12d,GD_OUT-1
    jae gd_emit_full
    test r13d,r13d
    jz gd_emit_char
    cmp al,95
    jne gd_emit_char
    mov al,32
gd_emit_char:
    mov BYTE PTR [rdi+r12],al
    inc r12d
    inc rsi
    jmp gd_emit_loop
gd_emit_full:
    mov DWORD PTR [rbx+12],1
gd_emit_end:
    mov BYTE PTR [rdi+r12],0
    mov DWORD PTR [rbx+8],r12d
    mov eax,1

gd_emit_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_emit ENDP

gd_emit_name PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rbx,rcx
    mov rsi,r8
    lea eax,[rdx-1]
    imul rax,rax,GD_CB
    lea rdx,[rbx+rax+GD_CO+8]
    mov rcx,rsi
    mov r8d,1
    call gd_emit

gd_emit_name_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_emit_name ENDP

gd_emit_claim PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rbx,rcx
    mov rsi,rdx
    mov r12,r8
    xor edi,edi
gd_claim_loop:
    mov rcx,rbx
    mov edx,DWORD PTR [rsi+rdi*4]
    mov r8,r12
    call gd_emit_name
    inc edi
    cmp edi,3
    jae gd_claim_source
    mov rcx,r12
    lea rdx,s_space
    xor r8d,r8d
    call gd_emit
    jmp gd_claim_loop
gd_claim_source:
    cmp DWORD PTR [rsi+20],0
    je gd_emit_claim_done
    mov rcx,r12
    lea rdx,s_source
    xor r8d,r8d
    call gd_emit
    mov rcx,rbx
    mov edx,DWORD PTR [rsi+16]
    mov r8,r12
    call gd_emit_name
    mov rcx,r12
    lea rdx,s_close
    xor r8d,r8d
    call gd_emit

gd_emit_claim_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_emit_claim ENDP

gd_explain PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rbx,rcx
    mov rsi,rdx
    mov r12,r9
    mov edx,r8d
    mov rcx,rsi
    call gd_record
    mov r13,rax
    cmp DWORD PTR [r13+20],0
    jne gd_explain_done
    cmp DWORD PTR [r12+16],4
    jae gd_explain_limit
    cmp DWORD PTR [r12+20],0
    je gd_explain_limit
    dec DWORD PTR [r12+20]
    inc DWORD PTR [r12+16]
    mov rcx,r12
    lea rdx,s_derived
    xor r8d,r8d
    call gd_emit
    mov rcx,rsi
    mov edx,DWORD PTR [r13+24]
    call gd_record
    mov r14,rax
    mov rcx,rbx
    mov rdx,r14
    mov r8,r12
    call gd_emit_claim
    mov rcx,r12
    lea rdx,s_and
    xor r8d,r8d
    call gd_emit
    mov rcx,rsi
    mov edx,DWORD PTR [r13+28]
    call gd_record
    mov r15,rax
    mov rcx,rbx
    mov rdx,r15
    mov r8,r12
    call gd_emit_claim
    mov rcx,r12
    lea rdx,s_period
    xor r8d,r8d
    call gd_emit
    mov rcx,rbx
    mov rdx,rsi
    mov r8d,DWORD PTR [r13+24]
    mov r9,r12
    call gd_explain
    mov rcx,rbx
    mov rdx,rsi
    mov r8d,DWORD PTR [r13+28]
    mov r9,r12
    call gd_explain
    dec DWORD PTR [r12+16]
    jmp gd_explain_done
gd_explain_limit:
    mov rcx,r12
    lea rdx,s_depth
    xor r8d,r8d
    call gd_emit

gd_explain_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_explain ENDP

PUBLIC gd_render

gd_render PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rbx,rcx
    mov rsi,rdx
    mov r12,r8
    test r12,r12
    jz gd_render_bad
    mov BYTE PTR [r12],0
    mov rcx,rbx
    mov rdx,rsi
    call gd_verify
    test eax,eax
    jz gd_render_bad
    mov QWORD PTR [rsp+32],r12
    mov QWORD PTR [rsp+40],0
    mov DWORD PTR [rsp+48],0
    mov DWORD PTR [rsp+52],8
    lea r13,[rsp+32]
    mov edx,DWORD PTR [rsi+4]
    test edx,edx
    jz gd_render_unknown
    mov rcx,rsi
    call gd_record
    mov r14,rax
    cmp DWORD PTR [rsi+40],1
    jne gd_render_claim
    mov rcx,r13
    lea rdx,s_yes
    xor r8d,r8d
    call gd_emit
gd_render_claim:
    mov rcx,rbx
    mov rdx,r14
    mov r8,r13
    call gd_emit_claim
    mov rcx,r13
    lea rdx,s_period
    xor r8d,r8d
    call gd_emit
    mov rcx,rbx
    mov rdx,rsi
    mov r8d,DWORD PTR [rsi+4]
    mov r9,r13
    call gd_explain
    mov edx,DWORD PTR [rsi+8]
    test edx,edx
    jz gd_render_bound
    mov rcx,rsi
    call gd_record
    mov r14,rax
    mov rcx,r13
    lea rdx,s_alt
    xor r8d,r8d
    call gd_emit
    mov rcx,rbx
    mov rdx,r14
    mov r8,r13
    call gd_emit_claim
    mov rcx,r13
    lea rdx,s_period
    xor r8d,r8d
    call gd_emit
    jmp gd_render_bound
gd_render_unknown:
    mov rcx,r13
    lea rdx,s_unknown
    xor r8d,r8d
    call gd_emit
gd_render_bound:
    cmp DWORD PTR [rsi+16],0
    je gd_render_check
    mov rcx,r13
    lea rdx,s_bound
    xor r8d,r8d
    call gd_emit
gd_render_check:
    cmp DWORD PTR [r13+12],0
    jne gd_render_bad
    mov eax,DWORD PTR [rsi+12]
    jmp gd_render_done
gd_render_bad:
    test r12,r12
    jz gd_render_returnbad
    mov BYTE PTR [r12],0
gd_render_returnbad:
    mov eax,-1

gd_render_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_render ENDP

PUBLIC gd_answer

gd_answer PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rbx,rcx
    mov rsi,rdx
    mov r12,r8
    mov r13,r9
    test r13,r13
    jz gd_answer_bad
    mov BYTE PTR [r13],0
    mov rcx,rbx
    call gd_ok
    test eax,eax
    jz gd_answer_bad
    test r12,r12
    jz gd_answer_bad
    mov rcx,rbx
    mov rdx,rsi
    lea r8,[rsp+32]
    call gd_parse
    test eax,eax
    jz gd_answer_unknown
    mov rcx,rbx
    lea rdx,[rsp+32]
    mov r8,r12
    call gd_reason
    test eax,eax
    js gd_answer_bad
    mov rcx,rbx
    mov rdx,r12
    mov r8,r13
    call gd_render
    test eax,eax
    jle gd_answer_done
    mov r14d,eax
    mov rcx,r12
    mov edx,DWORD PTR [r12+4]
    call gd_record
    mov ecx,DWORD PTR [rax]
    mov DWORD PTR [rbx+20],ecx
    mov ecx,DWORD PTR [rax+4]
    mov DWORD PTR [rbx+24],ecx
    mov eax,r14d
    jmp gd_answer_done
gd_answer_unknown:
    mov rdi,r12
    xor eax,eax
    mov ecx,GD_WORK/8
    cld
    rep stosq
    mov QWORD PTR [rsp+64],r13
    mov QWORD PTR [rsp+72],0
    lea rcx,[rsp+64]
    lea rdx,s_unknown
    xor r8d,r8d
    call gd_emit
    xor eax,eax
    jmp gd_answer_done
gd_answer_bad:
    mov eax,-1

gd_answer_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_answer ENDP

PUBLIC gd_decompose

gd_decompose PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rbx,rcx
    mov rsi,rdx
    mov r12,r8
    test r12,r12
    jz gd_decomp_bad
    call gd_verify
    test eax,eax
    jz gd_decomp_bad
    mov edx,DWORD PTR [rsi+4]
    test edx,edx
    jz gd_decomp_bad
    mov rcx,rsi
    call gd_record
    mov r13,rax
    cmp DWORD PTR [r13+20],0
    jne gd_decomp_bad
    mov rcx,rsi
    mov edx,DWORD PTR [r13+24]
    call gd_record
    mov r14,rax
    mov rcx,rsi
    mov edx,DWORD PTR [r13+28]
    call gd_record
    mov r15,rax
    mov rax,QWORD PTR [r14]
    mov QWORD PTR [r12],rax
    mov eax,DWORD PTR [r14+8]
    mov DWORD PTR [r12+8],eax
    mov eax,DWORD PTR [rsi+36]
    mov DWORD PTR [r12+12],eax
    mov QWORD PTR [r12+16],1
    mov rax,QWORD PTR [r15]
    mov QWORD PTR [r12+24],rax
    mov eax,DWORD PTR [r15+8]
    mov DWORD PTR [r12+32],eax
    mov eax,DWORD PTR [rsi+36]
    mov DWORD PTR [r12+36],eax
    mov QWORD PTR [r12+40],1
    mov eax,1
    jmp gd_decompose_done
gd_decomp_bad:
    xor eax,eax

gd_decompose_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_decompose ENDP

PUBLIC gd_counterfactual

gd_counterfactual PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    test rdx,rdx
    jz gd_cf_bad
    cmp DWORD PTR [rdx+12],0
    je gd_cf_bad
    call gd_reason
    jmp gd_counterfactual_done
gd_cf_bad:
    mov eax,-1

gd_counterfactual_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_counterfactual ENDP

PUBLIC gd_analogize

gd_analogize PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rbx,rcx
    mov rsi,rdx
    mov r12,r8
    call gd_ok
    test eax,eax
    jz gd_analogize_bad
    test rsi,rsi
    jz gd_analogize_bad
    test r12,r12
    jz gd_analogize_bad
    mov QWORD PTR [r12],0
    mov QWORD PTR [r12+8],0
    mov DWORD PTR [r12+16],0
    xor edi,edi
gd_an_ids:
    mov r13d,DWORD PTR [rsi+rdi*4]
    mov rcx,rbx
    mov edx,r13d
    call gd_canon
    test eax,eax
    jz gd_analogize_bad
    cmp eax,r13d
    jne gd_analogize_bad
    inc edi
    cmp edi,3
    jb gd_an_ids
    xor r13d,r13d
gd_an_i:
    cmp r13d,DWORD PTR [rbx+12]
    jae gd_an_end
    imul rax,r13,GD_FB
    lea r14,[rbx+rax+GD_FO]
    inc r13d
    mov eax,DWORD PTR [rsi]
    cmp eax,DWORD PTR [r14]
    jne gd_an_i
    mov eax,DWORD PTR [rsi+4]
    cmp eax,DWORD PTR [r14+4]
    jne gd_an_i
    xor r15d,r15d
gd_an_j:
    cmp r15d,DWORD PTR [rbx+12]
    jae gd_an_i
    imul rax,r15,GD_FB
    lea rdi,[rbx+rax+GD_FO]
    inc r15d
    mov eax,DWORD PTR [r14]
    cmp eax,DWORD PTR [rdi]
    je gd_an_j
    mov eax,DWORD PTR [r14+4]
    cmp eax,DWORD PTR [rdi+4]
    jne gd_an_j
    mov eax,DWORD PTR [r14+8]
    cmp eax,DWORD PTR [rdi+8]
    jne gd_an_j
    xor r10d,r10d
gd_an_k:
    cmp r10d,DWORD PTR [rbx+12]
    jae gd_an_j
    imul rax,r10,GD_FB
    lea r11,[rbx+rax+GD_FO]
    inc r10d
    mov eax,DWORD PTR [rdi]
    cmp eax,DWORD PTR [r11]
    jne gd_an_k
    mov eax,DWORD PTR [rsi+8]
    cmp eax,DWORD PTR [r11+4]
    jne gd_an_k
    mov eax,DWORD PTR [r14+12]
    cmp eax,DWORD PTR [rdi+12]
    cmova eax,DWORD PTR [rdi+12]
    cmp eax,DWORD PTR [r11+12]
    cmova eax,DWORD PTR [r11+12]
    cmp eax,DWORD PTR [r12+16]
    jbe gd_an_k
    mov DWORD PTR [r12+16],eax
    mov eax,DWORD PTR [r14+8]
    mov DWORD PTR [r12],eax
    mov eax,DWORD PTR [rdi]
    mov DWORD PTR [r12+4],eax
    mov eax,DWORD PTR [r11+8]
    mov DWORD PTR [r12+8],eax
    mov DWORD PTR [r12+12],r10d
    jmp gd_an_k
gd_an_end:
    xor eax,eax
    cmp DWORD PTR [r12+16],0
    setne al
    jmp gd_analogize_done
gd_analogize_bad:
    xor eax,eax

gd_analogize_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_analogize ENDP

PUBLIC gd_select

gd_select PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    test rdx,rdx
    jz gd_select_bad
    cmp DWORD PTR [rdx],0
    jne gd_select_bad
    cmp DWORD PTR [rdx+4],0
    je gd_select_bad
    cmp DWORD PTR [rdx+8],0
    je gd_select_bad
    call gd_reason
    jmp gd_select_done
gd_select_bad:
    mov eax,-1

gd_select_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_select ENDP

PUBLIC gd_crc64

gd_crc64 PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    xor eax,eax
    mov r10,42F0E1EBA9EA3693h
    test rdx,rdx
    jz gd_crc64_done
gd_crc_byte:
    movzx r8d,BYTE PTR [rcx]
    shl r8,56
    xor rax,r8
    mov r9d,8
gd_crc_bit:
    shl rax,1
    jnc gd_crc_next
    xor rax,r10
gd_crc_next:
    dec r9d
    jnz gd_crc_bit
    inc rcx
    dec rdx
    jnz gd_crc_byte

gd_crc64_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_crc64 ENDP

PUBLIC gd_validate

gd_validate PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rbx,rcx
    call gd_ok
    test eax,eax
    jz gd_validate_bad
    mov edx,DWORD PTR [rbx+20]
    test edx,edx
    jz gd_val_focuspred
    mov r12d,edx
    mov rcx,rbx
    call gd_canon
    cmp eax,r12d
    jne gd_validate_bad
gd_val_focuspred:
    mov edx,DWORD PTR [rbx+24]
    test edx,edx
    jz gd_val_reserved
    mov r12d,edx
    mov rcx,rbx
    call gd_canon
    cmp eax,r12d
    jne gd_validate_bad
gd_val_reserved:
    mov edi,28
gd_val_resloop:
    cmp edi,64
    jae gd_val_concepts
    cmp DWORD PTR [rbx+rdi],0
    jne gd_validate_bad
    add edi,4
    jmp gd_val_resloop
gd_val_concepts:
    xor edi,edi
gd_val_c_loop:
    cmp edi,DWORD PTR [rbx+8]
    jae gd_val_f_start
    imul rax,rdi,GD_CB
    lea r13,[rbx+rax+GD_CO]
    inc edi
    mov r12d,DWORD PTR [r13]
    mov rcx,rbx
    mov edx,r12d
    call gd_canon
    test eax,eax
    jz gd_validate_bad
    cmp eax,r12d
    jne gd_validate_bad
    cmp r12d,edi
    ja gd_validate_bad
    mov r14d,DWORD PTR [r13+4]
    test r14d,r14d
    jz gd_validate_bad
    cmp r14d,31
    ja gd_validate_bad
    cmp BYTE PTR [r13+r14+8],0
    jne gd_validate_bad
    lea rcx,[r13+8]
    lea rdx,[rsp+32]
    call gd_norm
    cmp eax,r14d
    jne gd_validate_bad
    lea rcx,[r13+8]
    lea rdx,[rsp+32]
    call gd_eq
    test eax,eax
    jz gd_validate_bad
    xor r15d,r15d
gd_val_dup:
    lea eax,[rdi-1]
    cmp r15d,eax
    jae gd_val_c_loop
    imul rax,r15,GD_CB
    lea rcx,[rbx+rax+GD_CO+8]
    lea rdx,[r13+8]
    call gd_eq
    test eax,eax
    jnz gd_validate_bad
    inc r15d
    jmp gd_val_dup
gd_val_f_start:
    xor edi,edi
gd_val_f_loop:
    cmp edi,DWORD PTR [rbx+12]
    jae gd_val_r_start
    imul rax,rdi,GD_FB
    lea r13,[rbx+rax+GD_FO]
    inc edi
    mov eax,DWORD PTR [r13+12]
    test eax,eax
    jz gd_validate_bad
    cmp eax,1000
    ja gd_validate_bad
    cmp DWORD PTR [r13+20],0
    jne gd_validate_bad
    xor r14d,r14d
gd_val_f_ids:
    mov r12d,DWORD PTR [r13+r14*4]
    mov rcx,rbx
    mov edx,r12d
    call gd_canon
    test eax,eax
    jz gd_validate_bad
    cmp eax,r12d
    jne gd_validate_bad
    inc r14d
    cmp r14d,3
    jb gd_val_f_ids
    mov r12d,DWORD PTR [r13+16]
    mov rcx,rbx
    mov edx,r12d
    call gd_canon
    test eax,eax
    jz gd_validate_bad
    cmp eax,r12d
    jne gd_validate_bad
    jmp gd_val_f_loop
gd_val_r_start:
    xor edi,edi
gd_val_r_loop:
    cmp edi,DWORD PTR [rbx+16]
    jae gd_validate_yes
    imul rax,rdi,GD_RB
    lea r13,[rbx+rax+GD_RO]
    inc edi
    mov eax,DWORD PTR [r13+12]
    test eax,eax
    jz gd_validate_bad
    cmp eax,1000
    ja gd_validate_bad
    xor r14d,r14d
gd_val_r_ids:
    mov r12d,DWORD PTR [r13+r14*4]
    mov rcx,rbx
    mov edx,r12d
    call gd_canon
    test eax,eax
    jz gd_validate_bad
    cmp eax,r12d
    jne gd_validate_bad
    inc r14d
    cmp r14d,3
    jb gd_val_r_ids
    jmp gd_val_r_loop
gd_validate_yes:
    mov eax,1
    jmp gd_validate_done
gd_validate_bad:
    xor eax,eax

gd_validate_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_validate ENDP

PUBLIC gd_export

gd_export PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rbx,rcx
    mov r12,rdx
    cmp r8d,GD_SNAP
    jb gd_export_bad
    test r12,r12
    jz gd_export_bad
    call gd_validate
    test eax,eax
    jz gd_export_bad
    mov rsi,rbx
    mov rdi,r12
    mov ecx,GD_STATE/8
    cld
    rep movsq
    mov rcx,r12
    mov edx,GD_STATE
    call gd_crc64
    mov QWORD PTR [r12+GD_STATE],rax
    mov eax,1
    jmp gd_export_done
gd_export_bad:
    xor eax,eax

gd_export_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_export ENDP

PUBLIC gd_import

gd_import PROC FRAME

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

    sub rsp, 96
    .allocstack 96
    .endprolog

    mov rbx,rcx
    mov r12,rdx
    test rbx,rbx
    jz gd_import_bad
    test r12,r12
    jz gd_import_bad
    cmp r8d,GD_SNAP
    jne gd_import_bad
    mov rcx,r12
    mov edx,GD_STATE
    call gd_crc64
    cmp rax,QWORD PTR [r12+GD_STATE]
    jne gd_import_bad
    mov rcx,r12
    call gd_validate
    test eax,eax
    jz gd_import_bad
    mov rsi,r12
    mov rdi,rbx
    mov ecx,GD_STATE/8
    cld
    rep movsq
    mov eax,1
    jmp gd_import_done
gd_import_bad:
    xor eax,eax

gd_import_done:
    add rsp, 96

    pop r15

    pop r14

    pop r13

    pop r12

    pop rdi

    pop rsi

    pop rbx

    ret
gd_import ENDP

PUBLIC gd_generalize
gd_generalize PROC FRAME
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
    sub rsp, 96
    .allocstack 96
    .endprolog
    mov rbx,rcx
    mov rsi,rdx
    mov r12,r8
    mov r13,r9
    test rsi,rsi
    jz gd_gen_bad
    test r12,r12
    jz gd_gen_bad
    test r13,r13
    jz gd_gen_bad
    mov QWORD PTR [r13],0
    mov QWORD PTR [r13+8],0
    call gd_ok
    test eax,eax
    jz gd_gen_bad
    xor edi,edi
gd_gen_ids:
    mov r14d,DWORD PTR [rsi+rdi*4]
    mov rcx,rbx
    mov edx,r14d
    call gd_canon
    test eax,eax
    jz gd_gen_bad
    cmp eax,r14d
    jne gd_gen_bad
    inc edi
    cmp edi,3
    jb gd_gen_ids
    ; Retrieve all class relations and verify their proofs.
    mov DWORD PTR [rsp+32],0
    mov eax,DWORD PTR [rsi+8]
    mov DWORD PTR [rsp+36],eax
    mov QWORD PTR [rsp+40],0
    mov QWORD PTR [rsp+48],0
    mov rcx,rbx
    lea rdx,[rsp+32]
    mov r8,r12
    call gd_reason
    test eax,eax
    js gd_gen_bad
    mov rcx,rbx
    mov rdx,r12
    call gd_verify
    test eax,eax
    jz gd_gen_bad
    xor r14d,r14d
gd_gen_i:
    cmp r14d,DWORD PTR [r12]
    jae gd_gen_end
    imul rax,r14,GD_WB
    lea r15,[r12+rax+64]
    inc r14d
    mov eax,DWORD PTR [rsi]
    cmp eax,DWORD PTR [r15]
    jne gd_gen_i
    mov eax,DWORD PTR [rsi+8]
    cmp eax,DWORD PTR [r15+4]
    jne gd_gen_i
    xor edi,edi
gd_gen_j:
    cmp edi,DWORD PTR [r12]
    jae gd_gen_i
    imul rax,rdi,GD_WB
    lea rdx,[r12+rax+64]
    inc edi
    mov eax,DWORD PTR [rsi+4]
    cmp eax,DWORD PTR [rdx]
    jne gd_gen_j
    mov eax,DWORD PTR [r15+4]
    cmp eax,DWORD PTR [rdx+4]
    jne gd_gen_j
    mov eax,DWORD PTR [r15+8]
    cmp eax,DWORD PTR [rdx+8]
    jne gd_gen_j
    mov eax,DWORD PTR [r15+12]
    cmp eax,DWORD PTR [rdx+12]
    cmova eax,DWORD PTR [rdx+12]
    cmp eax,DWORD PTR [r13+4]
    jbe gd_gen_j
    mov DWORD PTR [r13+4],eax
    mov eax,DWORD PTR [r15+8]
    mov DWORD PTR [r13],eax
    mov DWORD PTR [r13+8],r14d
    mov DWORD PTR [r13+12],edi
    jmp gd_gen_j
gd_gen_end:
    xor eax,eax
    cmp DWORD PTR [r13],0
    setne al
    jmp gd_generalize_done
gd_gen_bad:
    mov eax,-1
gd_generalize_done:
    add rsp,96
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gd_generalize ENDP

END

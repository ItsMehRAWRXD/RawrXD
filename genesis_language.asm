; Genesis Language 1. Native ASCII corpus acquisition, lexical retrieval,
; evidence rendering, contextual prediction, and Depth routing.
; No external runtime imports. Links with genesis_depth.obj.
; Caller owns disjoint state/work/session/output buffers; single writer.
OPTION CASEMAP:NONE
EXTERN gd_answer:PROC
EXTERN gd_crc64:PROC
GLX_MAGIC EQU 31584C47h
GLX_VERSION EQU 1
GLX_MAX EQU 512
GLX_TOK EQU 64
GLX_TEXT EQU 1024
GLX_RB EQU 3088
GLX_RO EQU 64
GLX_STATE EQU GLX_RO+GLX_MAX*GLX_RB
GLX_SNAP EQU GLX_STATE+8
GLX_WORK EQU 8192
GLX_OUT EQU 4096
GLX_QTOK EQU 128
GLX_WEIGHTS EQU 2176
GLX_CAND EQU 2432
GLX_CMAX EQU 128
; record: source,active,length,token count,text[1024],tokens[64][32]
; work: result count, query count, follow flag, flags, four result rows
; result row: record id, score, source id, primary match count
; session: DWORD last record id; remaining 12 bytes reserved (zero)
.const
lx_intro db "Learned passages (retrieval, not verified conclusions): ",0
lx_record db " [record ",0
lx_source db ", source ",0
lx_close db "] ",0
lx_unknown db "Insufficient learned knowledge.",0
.code
glx_ok PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    xor eax,eax
    test rcx,rcx
    jz glx_ok_done
    cmp DWORD PTR [rcx],GLX_MAGIC
    jne glx_ok_done
    cmp DWORD PTR [rcx+4],GLX_VERSION
    jne glx_ok_done
    cmp DWORD PTR [rcx+8],GLX_MAX
    ja glx_ok_done
    mov eax,1
glx_ok_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_ok ENDP
PUBLIC glx_sizes
glx_sizes PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    xor eax,eax
    test rcx,rcx
    jz glx_sizes_done
    mov DWORD PTR [rcx],GLX_STATE
    mov DWORD PTR [rcx+4],GLX_SNAP
    mov DWORD PTR [rcx+8],GLX_WORK
    mov DWORD PTR [rcx+12],GLX_OUT
    mov DWORD PTR [rcx+16],16
    mov DWORD PTR [rcx+20],48
    mov eax,1
glx_sizes_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_sizes ENDP
PUBLIC glx_init
glx_init PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    xor eax,eax
    test rcx,rcx
    jz glx_init_done
    cmp edx,GLX_STATE
    jb glx_init_done
    mov rbx,rcx
    mov rdi,rcx
    mov ecx,GLX_STATE/8
    cld
    rep stosq
    mov DWORD PTR [rbx],GLX_MAGIC
    mov DWORD PTR [rbx+4],GLX_VERSION
    mov eax,1
glx_init_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_init ENDP
glx_record PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    ; Internal: RCX state, EDX one-based id, RAX address. Caller validates id.
    lea eax,[edx-1]
    imul rax,GLX_RB
    lea rax,[rcx+rax+GLX_RO]
glx_record_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_record ENDP
glx_len PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    ; NUL-terminated printable ASCII, <=1023 bytes. Reject non-ASCII/control.
    xor eax,eax
    test rcx,rcx
    jz glx_len_bad
glx_len_loop:
    movzx edx,BYTE PTR [rcx+rax]
    test edx,edx
    jz glx_len_done
    cmp eax,1023
    jae glx_len_bad
    cmp edx,32
    jb glx_len_control
    cmp edx,126
    ja glx_len_bad
    jmp glx_len_next
glx_len_control:
    cmp edx,9
    je glx_len_next
    cmp edx,10
    je glx_len_next
    cmp edx,13
    jne glx_len_bad
glx_len_next:
    inc eax
    jmp glx_len_loop
glx_len_bad:
    mov eax,-1
glx_len_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_len ENDP
glx_tokenize PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    ; RCX text, EDX exact length, R8 2048-byte token array. Returns count/-1.
    mov rsi,rcx
    mov r12d,edx
    mov r13,r8
    mov rdi,r8
    mov ecx,256
    xor eax,eax
    cld
    rep stosq
    xor ebx,ebx
    xor r14d,r14d
    xor r15d,r15d
glx_tok_loop:
    cmp ebx,r12d
    jae glx_tok_end
    movzx eax,BYTE PTR [rsi+rbx]
    inc ebx
    cmp al,65
    jb glx_tok_digit
    cmp al,90
    ja glx_tok_lower
    add al,32
glx_tok_lower:
    cmp al,97
    jb glx_tok_underscore
    cmp al,122
    jbe glx_tok_char
    jmp glx_tok_sep
glx_tok_underscore:
    cmp al,95
    je glx_tok_char
    jmp glx_tok_sep
glx_tok_digit:
    cmp al,48
    jb glx_tok_sep
    cmp al,57
    ja glx_tok_sep
glx_tok_char:
    cmp r14d,GLX_TOK
    jae glx_tok_bad
    cmp r15d,31
    jae glx_tok_bad
    mov edx,r14d
    shl edx,5
    add edx,r15d
    mov BYTE PTR [r13+rdx],al
    inc r15d
    jmp glx_tok_loop
glx_tok_sep:
    test r15d,r15d
    jz glx_tok_loop
    inc r14d
    xor r15d,r15d
    jmp glx_tok_loop
glx_tok_end:
    mov eax,r14d
    test r15d,r15d
    jz glx_tokenize_done
    inc eax
    jmp glx_tokenize_done
glx_tok_bad:
    mov eax,-1
glx_tokenize_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_tokenize ENDP
glx_eq PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    ; RCX/RDX fixed 32-byte canonical token strings.
    xor eax,eax
    mov r8,QWORD PTR [rcx]
    cmp r8,QWORD PTR [rdx]
    jne glx_eq_done
    mov r8,QWORD PTR [rcx+8]
    cmp r8,QWORD PTR [rdx+8]
    jne glx_eq_done
    mov r8,QWORD PTR [rcx+16]
    cmp r8,QWORD PTR [rdx+16]
    jne glx_eq_done
    mov r8,QWORD PTR [rcx+24]
    cmp r8,QWORD PTR [rdx+24]
    jne glx_eq_done
    mov eax,1
glx_eq_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_eq ENDP
glx_class PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    xor eax,eax
    mov rdx,QWORD PTR [rcx+8]
    or rdx,QWORD PTR [rcx+16]
    or rdx,QWORD PTR [rcx+24]
    jnz glx_class_done
    mov rdx,061h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,06E61h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,0656874h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,0666Fh
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,06F74h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,06E69h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,06E6Fh
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,07461h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,0726F66h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,07369h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,0657261h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,0736177h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,065726577h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,06562h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,06E656562h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,074616877h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,06863696877h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,0796877h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,0776F68h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,06E656877h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,06F6877h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,06572656877h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,073656F64h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,06F64h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,0646964h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,06E6163h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,0646C756F63h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,0646C756F77h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,0646C756F6873h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,06C6C6574h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,0656Dh
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,074756F6261h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,0657361656C70h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,0646E61h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,0726Fh
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,0747562h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,06E69616C707865h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,06562697263736564h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,069h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,0756F79h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,072756F79h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,0796Dh
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,068746977h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,06D6F7266h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,07962h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,07361h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,0736168h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,065766168h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,0646168h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,06C6C6977h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,06C6C616873h
    cmp QWORD PTR [rcx],rdx
    je glx_class_stop
    mov rdx,07469h
    cmp QWORD PTR [rcx],rdx
    je glx_class_follow
    mov rdx,0737469h
    cmp QWORD PTR [rcx],rdx
    je glx_class_follow
    mov rdx,079656874h
    cmp QWORD PTR [rcx],rdx
    je glx_class_follow
    mov rdx,06D656874h
    cmp QWORD PTR [rcx],rdx
    je glx_class_follow
    mov rdx,073696874h
    cmp QWORD PTR [rcx],rdx
    je glx_class_follow
    mov rdx,074616874h
    cmp QWORD PTR [rcx],rdx
    je glx_class_follow
    mov rdx,06573656874h
    cmp QWORD PTR [rcx],rdx
    je glx_class_follow
    mov rdx,065736F6874h
    cmp QWORD PTR [rcx],rdx
    je glx_class_follow
    mov rdx,065726F6Dh
    cmp QWORD PTR [rcx],rdx
    je glx_class_follow
    jmp glx_class_done
glx_class_stop:
    mov eax,1
    jmp glx_class_done
glx_class_follow:
    mov eax,2
glx_class_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_class ENDP
glx_has PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    ; RCX record, RDX token. Returns membership in canonical token list.
    mov rbx,rcx
    mov r12,rdx
    mov r13d,DWORD PTR [rbx+12]
    lea rsi,[rbx+1040]
glx_has_loop:
    test r13d,r13d
    jz glx_has_no
    mov rcx,rsi
    mov rdx,r12
    call glx_eq
    test eax,eax
    jnz glx_has_done
    add rsi,32
    dec r13d
    jmp glx_has_loop
glx_has_no:
    xor eax,eax
glx_has_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_has ENDP
PUBLIC glx_learn
glx_learn PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    ; RCX state, RDX text, R8D source id >0, R9 work. Append validated passage.
    mov rbx,rcx
    mov rsi,rdx
    mov r12d,r8d
    mov r13,r9
    call glx_ok
    test eax,eax
    jz glx_learn_bad
    test r13,r13
    jz glx_learn_bad
    test r12d,r12d
    jz glx_learn_bad
    cmp DWORD PTR [rbx+8],GLX_MAX
    jae glx_learn_bad
    mov rcx,rsi
    call glx_len
    test eax,eax
    jle glx_learn_bad
    mov r14d,eax
    mov rcx,rsi
    mov edx,r14d
    lea r8,[r13+GLX_QTOK]
    call glx_tokenize
    test eax,eax
    jle glx_learn_bad
    mov r15d,eax
    mov edx,DWORD PTR [rbx+8]
    inc edx
    mov rcx,rbx
    call glx_record
    mov rdi,rax
    mov QWORD PTR [rsp+32],rax
    mov ecx,GLX_RB/8
    xor eax,eax
    cld
    rep stosq
    mov rdi,QWORD PTR [rsp+32]
    mov DWORD PTR [rdi],r12d
    mov DWORD PTR [rdi+4],1
    mov DWORD PTR [rdi+8],r14d
    mov DWORD PTR [rdi+12],r15d
    add rdi,16
    mov ecx,r14d
    rep movsb
    mov rdi,QWORD PTR [rsp+32]
    add rdi,1040
    lea rsi,[r13+GLX_QTOK]
    mov ecx,256
    rep movsq
    inc DWORD PTR [rbx+8]
    mov eax,DWORD PTR [rbx+8]
    jmp glx_learn_done
glx_learn_bad:
    xor eax,eax
glx_learn_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_learn ENDP
PUBLIC glx_retract
glx_retract PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    mov rbx,rcx
    mov r12d,edx
    call glx_ok
    test eax,eax
    jz glx_retract_done
    xor eax,eax
    test r12d,r12d
    jz glx_retract_done
    cmp r12d,DWORD PTR [rbx+8]
    ja glx_retract_done
    mov rcx,rbx
    mov edx,r12d
    call glx_record
    mov rdx,rax
    xor eax,eax
    cmp DWORD PTR [rdx+4],1
    jne glx_retract_done
    mov DWORD PTR [rdx+4],0
    mov eax,1
glx_retract_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_retract ENDP
glx_context PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    ; RCX candidate record, RDX prior record. Capped lexical overlap boost.
    mov rbx,rcx
    mov r12,rdx
    xor r13d,r13d
    xor r14d,r14d
    lea rsi,[r12+1040]
glx_ctx_loop:
    cmp r13d,DWORD PTR [r12+12]
    jae glx_ctx_end
    cmp r14d,8
    jae glx_ctx_end
    mov rcx,rsi
    call glx_class
    test eax,eax
    jnz glx_ctx_next
    mov rcx,rbx
    mov rdx,rsi
    call glx_has
    add r14d,eax
glx_ctx_next:
    inc r13d
    add rsi,32
    jmp glx_ctx_loop
glx_ctx_end:
    mov eax,r14d
    shl eax,3
glx_context_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_context ENDP
PUBLIC glx_query
glx_query PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    ; RCX state, RDX question, R8 session[16], R9 work. Return 0..4/-1.
    mov rbx,rcx
    mov rsi,rdx
    mov r12,r8
    mov r13,r9
    call glx_ok
    test eax,eax
    jz glx_query_bad
    test r12,r12
    jz glx_query_bad
    test r13,r13
    jz glx_query_bad
    mov rdi,r13
    mov ecx,GLX_WORK/8
    xor eax,eax
    cld
    rep stosq
    mov rcx,rsi
    call glx_len
    test eax,eax
    js glx_query_bad
    mov edx,eax
    mov rcx,rsi
    lea r8,[r13+GLX_QTOK]
    call glx_tokenize
    test eax,eax
    js glx_query_bad
    mov DWORD PTR [r13+4],eax
    mov DWORD PTR [rsp+32],0
    mov DWORD PTR [rsp+36],0
    ; each distinct non-stop token gets a corpus-frequency weight
    xor r14d,r14d
glx_q_weight:
    cmp r14d,DWORD PTR [r13+4]
    jae glx_q_weights_done
    mov eax,r14d
    shl eax,5
    lea r15,[r13+rax+GLX_QTOK]
    mov rcx,r15
    call glx_class
    cmp eax,2
    jne glx_q_not_follow
    mov DWORD PTR [r13+8],1
glx_q_not_follow:
    test eax,eax
    jnz glx_q_weight_next
    xor edi,edi
glx_q_dupe:
    cmp edi,r14d
    jae glx_q_unique
    mov eax,edi
    shl eax,5
    lea rdx,[r13+rax+GLX_QTOK]
    mov rcx,r15
    call glx_eq
    test eax,eax
    jnz glx_q_weight_next
    inc edi
    jmp glx_q_dupe
glx_q_unique:
    inc DWORD PTR [rsp+32]
    mov DWORD PTR [rsp+40],0
    mov edi,1
glx_q_df:
    cmp edi,DWORD PTR [rbx+8]
    ja glx_q_df_done
    mov rcx,rbx
    mov edx,edi
    call glx_record
    cmp DWORD PTR [rax+4],1
    jne glx_q_df_next
    mov rcx,rax
    mov rdx,r15
    call glx_has
    add DWORD PTR [rsp+40],eax
glx_q_df_next:
    inc edi
    jmp glx_q_df
glx_q_df_done:
    cmp DWORD PTR [rsp+40],0
    je glx_q_weight_next
    mov ecx,DWORD PTR [rsp+40]
    inc ecx
    mov eax,512
    xor edx,edx
    div ecx
    inc eax
    mov DWORD PTR [r13+r14*4+GLX_WEIGHTS],eax
    inc DWORD PTR [rsp+36]
glx_q_weight_next:
    inc r14d
    jmp glx_q_weight
glx_q_weights_done:
    mov QWORD PTR [rsp+48],0
    cmp DWORD PTR [r13+8],0
    je glx_q_context_done
    mov edx,DWORD PTR [r12]
    test edx,edx
    jz glx_q_context_done
    cmp edx,DWORD PTR [rbx+8]
    ja glx_q_context_done
    mov rcx,rbx
    call glx_record
    cmp DWORD PTR [rax+4],1
    jne glx_q_context_done
    mov QWORD PTR [rsp+48],rax
glx_q_context_done:
    cmp DWORD PTR [rsp+36],0
    jne glx_q_rank_start
    cmp DWORD PTR [rsp+32],0
    jne glx_q_empty
    mov rax,QWORD PTR [rsp+48]
    test rax,rax
    jz glx_q_empty
    mov DWORD PTR [r13],1
    mov edx,DWORD PTR [r12]
    mov DWORD PTR [r13+16],edx
    mov edx,DWORD PTR [rax]
    mov DWORD PTR [r13+24],edx
    mov eax,1
    jmp glx_query_done
glx_q_rank_start:
    mov r14d,1
glx_q_rank:
    cmp r14d,DWORD PTR [rbx+8]
    ja glx_q_rank_done
    mov rcx,rbx
    mov edx,r14d
    call glx_record
    mov r15,rax
    cmp DWORD PTR [r15+4],1
    jne glx_q_rank_next
    mov DWORD PTR [rsp+56],0
    mov DWORD PTR [rsp+60],0
    xor edi,edi
glx_q_score:
    cmp edi,DWORD PTR [r13+4]
    jae glx_q_score_done
    cmp DWORD PTR [r13+rdi*4+GLX_WEIGHTS],0
    je glx_q_score_next
    mov eax,edi
    shl eax,5
    lea rdx,[r13+rax+GLX_QTOK]
    mov rcx,r15
    call glx_has
    test eax,eax
    jz glx_q_score_next
    inc DWORD PTR [rsp+60]
    mov eax,DWORD PTR [r13+rdi*4+GLX_WEIGHTS]
    add DWORD PTR [rsp+56],eax
glx_q_score_next:
    inc edi
    jmp glx_q_score
glx_q_score_done:
    cmp DWORD PTR [rsp+60],0
    je glx_q_rank_next
    mov rdx,QWORD PTR [rsp+48]
    test rdx,rdx
    jz glx_q_insert
    mov rcx,r15
    call glx_context
    ; Follow-up candidates must share at least one significant word with focus.
    test eax,eax
    jz glx_q_rank_next
    add DWORD PTR [rsp+56],eax
glx_q_insert:
    xor edi,edi
glx_q_find:
    cmp edi,4
    jae glx_q_rank_next
    mov eax,edi
    shl eax,4
    lea rdx,[r13+rax+16]
    cmp DWORD PTR [rdx],0
    je glx_q_place
    mov eax,DWORD PTR [rsp+56]
    cmp eax,DWORD PTR [rdx+4]
    ja glx_q_place
    inc edi
    jmp glx_q_find
glx_q_place:
    mov ecx,3
glx_q_shift:
    cmp ecx,edi
    jbe glx_q_write
    mov eax,ecx
    shl eax,4
    lea r8,[r13+rax+16]
    mov rax,QWORD PTR [r8-16]
    mov QWORD PTR [r8],rax
    mov rax,QWORD PTR [r8-8]
    mov QWORD PTR [r8+8],rax
    dec ecx
    jmp glx_q_shift
glx_q_write:
    mov eax,edi
    shl eax,4
    lea rdx,[r13+rax+16]
    mov DWORD PTR [rdx],r14d
    mov eax,DWORD PTR [rsp+56]
    mov DWORD PTR [rdx+4],eax
    mov eax,DWORD PTR [r15]
    mov DWORD PTR [rdx+8],eax
    mov eax,DWORD PTR [rsp+60]
    mov DWORD PTR [rdx+12],eax
    cmp DWORD PTR [r13],4
    jae glx_q_rank_next
    inc DWORD PTR [r13]
glx_q_rank_next:
    inc r14d
    jmp glx_q_rank
glx_q_rank_done:
    mov eax,DWORD PTR [r13]
    test eax,eax
    jz glx_query_done
    mov edx,DWORD PTR [r13+16]
    mov DWORD PTR [r12],edx
    jmp glx_query_done
glx_q_empty:
    xor eax,eax
    jmp glx_query_done
glx_query_bad:
    mov eax,-1
glx_query_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_query ENDP
PUBLIC glx_predict
glx_predict PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    ; RCX state, RDX prefix, R8 work, R9 prediction[48]. 1/0/-1/-2 (bound).
    mov rbx,rcx
    mov rsi,rdx
    mov r12,r8
    mov r13,r9
    call glx_ok
    test eax,eax
    jz glx_pred_bad
    test r12,r12
    jz glx_pred_bad
    test r13,r13
    jz glx_pred_bad
    mov rdi,r13
    mov ecx,6
    xor eax,eax
    cld
    rep stosq
    mov rdi,r12
    mov ecx,GLX_WORK/8
    rep stosq
    mov rcx,rsi
    call glx_len
    test eax,eax
    js glx_pred_bad
    mov edx,eax
    mov rcx,rsi
    lea r8,[r12+GLX_QTOK]
    call glx_tokenize
    test eax,eax
    js glx_pred_bad
    jz glx_pred_none
    mov DWORD PTR [r12+4],eax
    mov DWORD PTR [rsp+32],0
    mov DWORD PTR [rsp+36],0
    mov DWORD PTR [rsp+40],0
    mov DWORD PTR [rsp+44],0
    mov r14d,1
glx_pred_record:
    cmp r14d,DWORD PTR [rbx+8]
    ja glx_pred_finish
    mov rcx,rbx
    mov edx,r14d
    call glx_record
    mov rsi,rax
    cmp DWORD PTR [rsi+4],1
    jne glx_pred_next_record
    mov r15d,1
glx_pred_position:
    cmp r15d,DWORD PTR [rsi+12]
    jae glx_pred_next_record
    xor edi,edi
glx_pred_match:
    cmp edi,4
    jae glx_pred_matched
    cmp edi,r15d
    jae glx_pred_matched
    cmp edi,DWORD PTR [r12+4]
    jae glx_pred_matched
    mov eax,r15d
    sub eax,edi
    dec eax
    shl eax,5
    lea rcx,[rsi+rax+1040]
    mov eax,DWORD PTR [r12+4]
    sub eax,edi
    dec eax
    shl eax,5
    lea rdx,[r12+rax+GLX_QTOK]
    call glx_eq
    test eax,eax
    jz glx_pred_matched
    inc edi
    jmp glx_pred_match
glx_pred_matched:
    test edi,edi
    jz glx_pred_next_pos
    cmp edi,DWORD PTR [rsp+32]
    jb glx_pred_next_pos
    je glx_pred_vote
    mov DWORD PTR [rsp+32],edi
    mov DWORD PTR [rsp+36],0
    mov DWORD PTR [rsp+40],0
    mov DWORD PTR [rsp+44],0
glx_pred_vote:
    inc DWORD PTR [rsp+40]
    mov eax,r15d
    shl eax,5
    lea rax,[rsi+rax+1040]
    mov QWORD PTR [rsp+48],rax
    xor edi,edi
glx_pred_candidates:
    cmp edi,DWORD PTR [rsp+36]
    jae glx_pred_new
    imul eax,edi,40
    lea rcx,[r12+rax+GLX_CAND]
    mov rdx,QWORD PTR [rsp+48]
    call glx_eq
    test eax,eax
    jnz glx_pred_existing
    inc edi
    jmp glx_pred_candidates
glx_pred_existing:
    imul eax,edi,40
    inc DWORD PTR [r12+rax+GLX_CAND+32]
    jmp glx_pred_next_pos
glx_pred_new:
    cmp edi,GLX_CMAX
    jae glx_pred_bound
    imul eax,edi,40
    lea rcx,[r12+rax+GLX_CAND]
    mov rdx,QWORD PTR [rsp+48]
    mov rax,QWORD PTR [rdx]
    mov QWORD PTR [rcx],rax
    mov rax,QWORD PTR [rdx+8]
    mov QWORD PTR [rcx+8],rax
    mov rax,QWORD PTR [rdx+16]
    mov QWORD PTR [rcx+16],rax
    mov rax,QWORD PTR [rdx+24]
    mov QWORD PTR [rcx+24],rax
    mov DWORD PTR [rcx+32],1
    inc DWORD PTR [rsp+36]
    jmp glx_pred_next_pos
glx_pred_bound:
    mov DWORD PTR [rsp+44],1
glx_pred_next_pos:
    inc r15d
    jmp glx_pred_position
glx_pred_next_record:
    inc r14d
    jmp glx_pred_record
glx_pred_finish:
    cmp DWORD PTR [rsp+44],0
    jne glx_pred_limited
    cmp DWORD PTR [rsp+36],0
    je glx_pred_none
    xor edi,edi
    xor r14d,r14d
    xor r15d,r15d
glx_pred_best:
    cmp edi,DWORD PTR [rsp+36]
    jae glx_pred_copy
    imul eax,edi,40
    mov ecx,DWORD PTR [r12+rax+GLX_CAND+32]
    cmp ecx,r14d
    jbe glx_pred_best_next
    mov r14d,ecx
    mov r15d,edi
glx_pred_best_next:
    inc edi
    jmp glx_pred_best
glx_pred_copy:
    imul eax,r15d,40
    lea rsi,[r12+rax+GLX_CAND]
    mov rdi,r13
    mov ecx,4
    rep movsq
    mov DWORD PTR [r13+32],r14d
    mov eax,DWORD PTR [rsp+32]
    mov DWORD PTR [r13+36],eax
    mov eax,DWORD PTR [rsp+40]
    mov DWORD PTR [r13+40],eax
    mov eax,1
    jmp glx_predict_done
glx_pred_limited:
    mov DWORD PTR [r13+44],1
    mov eax,-2
    jmp glx_predict_done
glx_pred_none:
    xor eax,eax
    jmp glx_predict_done
glx_pred_bad:
    mov eax,-1
glx_predict_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_predict ENDP
PUBLIC glx_validate
glx_validate PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    ; RCX state, RDX work. Re-tokenize every retained record before trusting it.
    mov rbx,rcx
    mov r12,rdx
    call glx_ok
    test eax,eax
    jz glx_validate_done
    test r12,r12
    jz glx_validate_bad
    mov r13d,1
glx_val_loop:
    cmp r13d,DWORD PTR [rbx+8]
    ja glx_val_good
    mov rcx,rbx
    mov edx,r13d
    call glx_record
    mov r14,rax
    cmp DWORD PTR [r14],0
    je glx_validate_bad
    cmp DWORD PTR [r14+4],1
    ja glx_validate_bad
    mov eax,DWORD PTR [r14+8]
    test eax,eax
    jz glx_validate_bad
    cmp eax,1023
    ja glx_validate_bad
    cmp BYTE PTR [r14+rax+16],0
    jne glx_validate_bad
    lea rcx,[r14+16]
    call glx_len
    cmp eax,DWORD PTR [r14+8]
    jne glx_validate_bad
    lea rcx,[r14+16]
    mov edx,eax
    lea r8,[r12+GLX_QTOK]
    call glx_tokenize
    test eax,eax
    jle glx_validate_bad
    cmp eax,DWORD PTR [r14+12]
    jne glx_validate_bad
    lea rsi,[r14+1040]
    lea rdi,[r12+GLX_QTOK]
    mov ecx,256
    cld
    repe cmpsq
    jne glx_validate_bad
    inc r13d
    jmp glx_val_loop
glx_val_good:
    mov eax,1
    jmp glx_validate_done
glx_validate_bad:
    xor eax,eax
glx_validate_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_validate ENDP
PUBLIC glx_export
glx_export PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    ; RCX state, RDX snapshot, R8D capacity, R9 work.
    mov rbx,rcx
    mov r12,rdx
    mov r13d,r8d
    mov rdx,r9
    test r12,r12
    jz glx_export_bad
    cmp r13d,GLX_SNAP
    jb glx_export_bad
    call glx_validate
    test eax,eax
    jz glx_export_done
    mov rcx,rbx
    mov edx,GLX_STATE
    call gd_crc64
    mov r14,rax
    mov rsi,rbx
    mov rdi,r12
    mov ecx,GLX_STATE/8
    cld
    rep movsq
    mov QWORD PTR [rdi],r14
    mov eax,1
    jmp glx_export_done
glx_export_bad:
    xor eax,eax
glx_export_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_export ENDP
PUBLIC glx_import
glx_import PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    ; RCX destination, RDX snapshot, R8D exact size, R9 work. Copy after validation.
    mov rbx,rcx
    mov r12,rdx
    mov r13,r9
    test rbx,rbx
    jz glx_import_bad
    test r12,r12
    jz glx_import_bad
    cmp r8d,GLX_SNAP
    jne glx_import_bad
    mov rcx,r12
    mov edx,GLX_STATE
    call gd_crc64
    cmp rax,QWORD PTR [r12+GLX_STATE]
    jne glx_import_bad
    mov rcx,r12
    mov rdx,r13
    call glx_validate
    test eax,eax
    jz glx_import_done
    mov rsi,r12
    mov rdi,rbx
    mov ecx,GLX_STATE/8
    cld
    rep movsq
    mov eax,1
    jmp glx_import_done
glx_import_bad:
    xor eax,eax
glx_import_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_import ENDP
glx_copyz PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    ; RCX output cursor, RDX source. Internal bounded by render preflight.
    mov rax,rcx
glx_copyz_loop:
    mov r8b,BYTE PTR [rdx]
    mov BYTE PTR [rax],r8b
    test r8b,r8b
    jz glx_copyz_done
    inc rax
    inc rdx
    jmp glx_copyz_loop
glx_copyz_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_copyz ENDP
glx_decimal PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    ; RCX output cursor, EDX unsigned integer. Writes decimal with trailing NUL.
    mov rbx,rcx
    mov eax,edx
    mov ecx,10
    lea rsi,[rsp+64]
    mov BYTE PTR [rsi],0
glx_dec_loop:
    xor edx,edx
    div ecx
    add dl,48
    dec rsi
    mov BYTE PTR [rsi],dl
    test eax,eax
    jnz glx_dec_loop
    mov rcx,rbx
    mov rdx,rsi
    call glx_copyz
glx_decimal_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_decimal ENDP
PUBLIC glx_render
glx_render PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    ; RCX state, RDX work, R8 output[4096]. Only exact source excerpts.
    mov rbx,rcx
    mov r12,rdx
    mov r13,r8
    call glx_ok
    test eax,eax
    jz glx_render_bad
    test r12,r12
    jz glx_render_bad
    test r13,r13
    jz glx_render_bad
    mov BYTE PTR [r13],0
    mov r14d,DWORD PTR [r12]
    cmp r14d,4
    ja glx_render_bad
    test r14d,r14d
    jz glx_render_none
    cmp r14d,3
    jbe glx_render_start
    mov r14d,3
glx_render_start:
    mov rcx,r13
    lea rdx,lx_intro
    call glx_copyz
    mov rdi,rax
    xor r15d,r15d
glx_render_loop:
    cmp r15d,r14d
    jae glx_render_good
    mov eax,r15d
    shl eax,4
    mov edx,DWORD PTR [r12+rax+16]
    test edx,edx
    jz glx_render_bad
    cmp edx,DWORD PTR [rbx+8]
    ja glx_render_bad
    mov DWORD PTR [rsp+32],edx
    mov rcx,rbx
    call glx_record
    mov rsi,rax
    cmp DWORD PTR [rsi+4],1
    jne glx_render_bad
    lea rcx,[rsi+16]
    call glx_len
    cmp eax,DWORD PTR [rsi+8]
    jne glx_render_bad
    mov rcx,rdi
    lea rdx,lx_record
    call glx_copyz
    mov rcx,rax
    mov edx,DWORD PTR [rsp+32]
    call glx_decimal
    mov rcx,rax
    lea rdx,lx_source
    call glx_copyz
    mov rcx,rax
    mov edx,DWORD PTR [rsi]
    call glx_decimal
    mov rcx,rax
    lea rdx,lx_close
    call glx_copyz
    mov rcx,rax
    lea rdx,[rsi+16]
    call glx_copyz
    mov rdi,rax
    inc r15d
    jmp glx_render_loop
glx_render_good:
    mov eax,1
    jmp glx_render_done
glx_render_none:
    mov rcx,r13
    lea rdx,lx_unknown
    call glx_copyz
    xor eax,eax
    jmp glx_render_done
glx_render_bad:
    test r13,r13
    jz glx_render_bad_ret
    mov BYTE PTR [r13],0
glx_render_bad_ret:
    mov eax,-1
glx_render_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_render ENDP
PUBLIC glx_chat
glx_chat PROC FRAME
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
    sub rsp, 160
    .allocstack 160
    .endprolog
    ; RCX request: depth state, depth work, language state, session,
    ; question, language work, output (all QWORD pointers, fixed ABI sizes).
    mov rbx,rcx
    test rbx,rbx
    jz glx_chat_bad
    mov r13,QWORD PTR [rbx+48]
    test r13,r13
    jz glx_chat_bad
    mov BYTE PTR [r13],0
    cmp QWORD PTR [rbx+32],0
    je glx_chat_bad
    mov rcx,QWORD PTR [rbx]
    test rcx,rcx
    jz glx_chat_fallback
    cmp QWORD PTR [rbx+8],0
    je glx_chat_bad
    mov rdx,QWORD PTR [rbx+32]
    mov r8,QWORD PTR [rbx+8]
    mov r9,r13
    call gd_answer
    test eax,eax
    js glx_chat_bad
    jz glx_chat_fallback
    mov eax,1
    jmp glx_chat_done
glx_chat_fallback:
    mov rcx,QWORD PTR [rbx+16]
    mov rdx,QWORD PTR [rbx+32]
    mov r8,QWORD PTR [rbx+24]
    mov r9,QWORD PTR [rbx+40]
    call glx_query
    test eax,eax
    js glx_chat_bad
    mov rcx,QWORD PTR [rbx+16]
    mov rdx,QWORD PTR [rbx+40]
    mov r8,r13
    call glx_render
    test eax,eax
    jle glx_chat_done
    mov eax,2
    jmp glx_chat_done
glx_chat_bad:
    mov eax,-1
glx_chat_done:
    add rsp, 160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
glx_chat ENDP
END

; Genesis Executive v1 -- bounded integration, no imports, Windows x64 ABI.
; State/work buffers are caller-owned, disjoint, aligned to 8 bytes, single writer.
; All request/input/output buffers are disjoint from state/work and each other.
; Do not directly edit arena bytes. State imported only through gx_import.
OPTION CASEMAP:NONE
EXTERN gd_init:PROC
EXTERN gd_validate:PROC
EXTERN gd_intern:PROC
EXTERN gd_lookup:PROC
EXTERN gd_add_fact:PROC
EXTERN gd_add_rule:PROC
EXTERN gd_crc64:PROC
EXTERN glx_init:PROC
EXTERN glx_validate:PROC
EXTERN glx_learn:PROC
EXTERN glx_retract:PROC
EXTERN glx_chat:PROC
EXTERN gng_init:PROC
EXTERN gng_learn:PROC
EXTERN gng_generate:PROC
GX_MAGIC EQU 31584547h
GX_D EQU 64
GX_L EQU 12416
GX_N EQU 1593536
GX_DB EQU 12352
GX_LB EQU 1581120
GX_NB EQU 2687040
GX_STATE EQU 4280576
GX_SNAPSHOT EQU 1593544
GX_NS EQU GX_STATE
GX_DW EQU 6967616
GX_LW EQU 6988160
GX_OUT EQU 6996352
GX_WORK EQU 7000448
.const
gx_creative_label db "Creative continuation (unverified): ",0
.code

PUBLIC gx_sizes
gx_sizes PROC FRAME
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
    jz gx_sizes_done
    mov DWORD PTR [rcx],GX_STATE
    mov DWORD PTR [rcx+4],GX_WORK
    mov DWORD PTR [rcx+8],GX_SNAPSHOT
    mov DWORD PTR [rcx+12],4096
    mov eax,1
gx_sizes_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gx_sizes ENDP

gx_pair PROC FRAME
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
    jz gx_pair_done
    test rdx,rdx
    jz gx_pair_done
    mov r8,rcx
    or r8,rdx
    test r8,7
    jnz gx_pair_done
    mov r8,rcx
    add r8,GX_STATE
    jc gx_pair_done
    mov r9,rdx
    add r9,GX_WORK
    jc gx_pair_done
    cmp rdx,r8
    jae gx_pair_good
    cmp rcx,r9
    jb gx_pair_done
gx_pair_good:
    mov eax,1
gx_pair_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gx_pair ENDP

gx_header PROC FRAME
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
    jz gx_header_done
    cmp DWORD PTR [rcx],GX_MAGIC
    jne gx_header_done
    cmp DWORD PTR [rcx+4],1
    jne gx_header_done
    mov edx,DWORD PTR [rcx+16]
    cmp edx,DWORD PTR [rcx+GX_L+8]
    ja gx_header_done
    mov edx,20
gx_header_loop:
    cmp edx,64
    jae gx_header_good
    cmp DWORD PTR [rcx+rdx],0
    jne gx_header_done
    add edx,4
    jmp gx_header_loop
gx_header_good:
    mov eax,1
gx_header_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gx_header ENDP

PUBLIC gx_init
gx_init PROC FRAME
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
    jz gx_init_done
    cmp rdx,GX_STATE
    jne gx_init_done
    test rcx,7
    jnz gx_init_done
    mov rbx,rcx
    mov rdi,rcx
    mov ecx,GX_STATE/8
    cld
    rep stosq
    lea rcx,[rbx+GX_D]
    mov edx,GX_DB
    call gd_init
    test eax,eax
    jz gx_init_done
    lea rcx,[rbx+GX_L]
    mov edx,GX_LB
    call glx_init
    test eax,eax
    jz gx_init_done
    lea rcx,[rbx+GX_N]
    mov edx,GX_NB
    call gng_init
    test eax,eax
    jz gx_init_done
    mov DWORD PTR [rbx],GX_MAGIC
    mov DWORD PTR [rbx+4],1
    mov eax,1
gx_init_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gx_init ENDP

gx_check PROC FRAME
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
    call gx_header
    test eax,eax
    jz gx_check_done
    lea rcx,[rbx+GX_D]
    call gd_validate
    test eax,eax
    jz gx_check_done
    lea rcx,[rbx+GX_L]
    lea rdx,[r12+GX_LW]
    call glx_validate
gx_check_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gx_check ENDP

gx_rebuild PROC FRAME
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
; RCX staged state, RDX entire work buffer. Only called after validation.
    mov rbx,rcx
    mov r12,rdx
    lea rcx,[rbx+GX_N]
    mov edx,GX_NB
    call gng_init
    test eax,eax
    jz gx_rebuild_done
    xor r13d,r13d
gx_rebuild_loop:
    cmp r13d,DWORD PTR [rbx+GX_L+8]
    jae gx_rebuild_good
    imul rax,r13,3088
    lea r14,[rbx+GX_L+64+rax]
    inc r13d
    cmp DWORD PTR [r14+4],1
    jne gx_rebuild_loop
    lea rcx,[rbx+GX_N]
    lea rdx,[r14+16]
    mov r8d,DWORD PTR [r14+8]
    lea r9,[r12+GX_NS]
    call gng_learn
    cmp eax,1
    je gx_rebuild_loop
    xor eax,eax
    jmp gx_rebuild_done
gx_rebuild_good:
    mov eax,1
gx_rebuild_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gx_rebuild ENDP

PUBLIC gx_learn_batch
gx_learn_batch PROC FRAME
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
; RCX state, RDX array of {text*,source DWORD,reserved DWORD}, R8D count, R9 work.
    ; 1..64 passages. All-or-nothing across both language models. Return count or 0.
    mov rbx,rcx
    mov r12,rdx
    mov r13d,r8d
    mov r14,r9
    mov rdx,r14
    call gx_pair
    test eax,eax
    jz gx_learn_batch_done
    mov rcx,rbx
    call gx_header
    test eax,eax
    jz gx_learn_batch_done
    test r12,r12
    jz gx_learn_batch_bad
    test r13d,r13d
    jz gx_learn_batch_bad
    cmp r13d,64
    ja gx_learn_batch_bad
    cmp QWORD PTR [rbx+8],-1
    je gx_learn_batch_bad
    mov rsi,rbx
    mov rdi,r14
    mov ecx,GX_STATE/8
    cld
    rep movsq
    xor r15d,r15d
gx_learn_batch_loop:
    cmp r15d,r13d
    jae gx_learn_batch_commit
    cmp DWORD PTR [r12+12],0
    jne gx_learn_batch_bad
    lea rcx,[r14+GX_L]
    mov rdx,QWORD PTR [r12]
    mov r8d,DWORD PTR [r12+8]
    lea r9,[r14+GX_LW]
    call glx_learn
    test eax,eax
    jz gx_learn_batch_bad
    dec eax
    imul rax,rax,3088
    lea rsi,[r14+GX_L+64+rax]
    lea rcx,[r14+GX_N]
    lea rdx,[rsi+16]
    mov r8d,DWORD PTR [rsi+8]
    lea r9,[r14+GX_NS]
    call gng_learn
    cmp eax,1
    jne gx_learn_batch_bad
    inc r15d
    add r12,16
    jmp gx_learn_batch_loop
gx_learn_batch_commit:
    inc QWORD PTR [r14+8]
    mov rsi,r14
    mov rdi,rbx
    mov ecx,GX_STATE/8
    cld
    rep movsq
    mov eax,r13d
    jmp gx_learn_batch_done
gx_learn_batch_bad:
    xor eax,eax
gx_learn_batch_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gx_learn_batch ENDP

PUBLIC gx_retract
gx_retract PROC FRAME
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
; RCX state, EDX record id, R8 work. Rebuild derived model before committing.
    mov rbx,rcx
    mov r12d,edx
    mov r13,r8
    mov rdx,r13
    call gx_pair
    test eax,eax
    jz gx_retract_done
    mov rcx,rbx
    call gx_header
    test eax,eax
    jz gx_retract_done
    cmp QWORD PTR [rbx+8],-1
    je gx_retract_bad
    mov rsi,rbx
    mov rdi,r13
    mov ecx,GX_STATE/8
    cld
    rep movsq
    lea rcx,[r13+GX_L]
    mov edx,r12d
    call glx_retract
    test eax,eax
    jz gx_retract_done
    cmp DWORD PTR [r13+16],r12d
    jne gx_retract_build
    mov DWORD PTR [r13+16],0
gx_retract_build:
    mov rcx,r13
    mov rdx,r13
    call gx_rebuild
    test eax,eax
    jz gx_retract_done
    inc QWORD PTR [r13+8]
    mov rsi,r13
    mov rdi,rbx
    mov ecx,GX_STATE/8
    cld
    rep movsq
    mov eax,1
    jmp gx_retract_done
gx_retract_bad:
    xor eax,eax
gx_retract_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gx_retract ENDP

PUBLIC gx_teach
gx_teach PROC FRAME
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
; RCX state, RDX teaching descriptor, R8 work.
    ; kind 1=fact, 2=composition rule. confidence 1..1000.
    ; four string pointers at 8,16,24,32; fourth required for fact provenance.
    mov rbx,rcx
    mov r12,rdx
    mov r13,r8
    mov rdx,r13
    call gx_pair
    test eax,eax
    jz gx_teach_done
    mov rcx,rbx
    call gx_header
    test eax,eax
    jz gx_teach_done
    test r12,r12
    jz gx_teach_bad
    cmp QWORD PTR [rbx+8],-1
    je gx_teach_bad
    mov eax,DWORD PTR [r12]
    cmp eax,1
    jb gx_teach_bad
    cmp eax,2
    ja gx_teach_bad
    mov eax,DWORD PTR [r12+4]
    test eax,eax
    jz gx_teach_bad
    cmp eax,1000
    ja gx_teach_bad
    mov rsi,rbx
    mov rdi,r13
    mov ecx,GX_STATE/8
    cld
    rep movsq
    xor r14d,r14d
gx_teach_names:
    lea rcx,[r13+GX_D]
    mov rdx,QWORD PTR [r12+r14*8+8]
    call gd_intern
    test eax,eax
    jz gx_teach_bad
    mov DWORD PTR [rsp+r14*4+32],eax
    inc r14d
    cmp r14d,3
    jb gx_teach_names
    cmp DWORD PTR [r12],2
    je gx_teach_rule
    lea rcx,[r13+GX_D]
    mov rdx,QWORD PTR [r12+32]
    call gd_intern
    test eax,eax
    jz gx_teach_bad
    mov DWORD PTR [rsp+48],eax
    mov DWORD PTR [rsp+52],0
    mov eax,DWORD PTR [r12+4]
    mov DWORD PTR [rsp+44],eax
    lea rcx,[r13+GX_D]
    lea rdx,[rsp+32]
    call gd_add_fact
    jmp gx_teach_result
gx_teach_rule:
    mov eax,DWORD PTR [r12+4]
    mov DWORD PTR [rsp+44],eax
    lea rcx,[r13+GX_D]
    lea rdx,[rsp+32]
    call gd_add_rule
gx_teach_result:
    test eax,eax
    jz gx_teach_bad
    mov r15d,eax
    inc QWORD PTR [r13+8]
    mov rsi,r13
    mov rdi,rbx
    mov ecx,GX_STATE/8
    cld
    rep movsq
    mov eax,r15d
    jmp gx_teach_done
gx_teach_bad:
    xor eax,eax
gx_teach_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gx_teach ENDP

PUBLIC gx_export
gx_export PROC FRAME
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
; RCX state, RDX snapshot, R8D capacity, R9 work. CRC64 over authoritative bytes only.
    mov rbx,rcx
    mov r12,rdx
    mov r13d,r8d
    mov r14,r9
    mov rdx,r14
    call gx_pair
    test eax,eax
    jz gx_export_done
    test r12,r12
    jz gx_export_bad
    cmp r13d,GX_SNAPSHOT
    jb gx_export_bad
    mov rcx,rbx
    mov rdx,r14
    call gx_check
    test eax,eax
    jz gx_export_done
    mov rcx,rbx
    mov edx,GX_N
    call gd_crc64
    mov r15,rax
    mov rsi,rbx
    mov rdi,r12
    mov ecx,GX_N/8
    cld
    rep movsq
    mov QWORD PTR [rdi],r15
    mov eax,1
    jmp gx_export_done
gx_export_bad:
    xor eax,eax
gx_export_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gx_export ENDP

PUBLIC gx_import
gx_import PROC FRAME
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
; RCX destination, RDX snapshot, R8D exact length, R9 work. No raw ngram bytes trusted.
    mov rbx,rcx
    mov r12,rdx
    mov r13d,r8d
    mov r14,r9
    mov rdx,r14
    call gx_pair
    test eax,eax
    jz gx_import_done
    test r12,r12
    jz gx_import_bad
    cmp r13d,GX_SNAPSHOT
    jne gx_import_bad
    mov rcx,r12
    mov edx,GX_N
    call gd_crc64
    cmp rax,QWORD PTR [r12+GX_N]
    jne gx_import_bad
    mov rsi,r12
    mov rdi,r14
    mov ecx,GX_N/8
    cld
    rep movsq
    mov rcx,r14
    mov rdx,r14
    call gx_check
    test eax,eax
    jz gx_import_done
    mov rcx,r14
    mov rdx,r14
    call gx_rebuild
    test eax,eax
    jz gx_import_done
    mov rsi,r14
    mov rdi,rbx
    mov ecx,GX_STATE/8
    cld
    rep movsq
    mov eax,1
    jmp gx_import_done
gx_import_bad:
    xor eax,eax
gx_import_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gx_import ENDP

PUBLIC gx_calc
gx_calc PROC FRAME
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
    sub rsp,544
    .allocstack 544
    .endprolog
; RCX ASCII NUL string (max 1023), RDX signed QWORD output. 1 success, 0 invalid/overflow.
    mov rsi,rcx
    mov r15,rdx
    test rsi,rsi
    jz gx_calc_bad
    test r15,r15
    jz gx_calc_bad
    xor ecx,ecx
gx_calc_len:
    cmp ecx,1024
    jae gx_calc_bad
    cmp BYTE PTR [rsi+rcx],0
    je gx_calc_start
    inc ecx
    jmp gx_calc_len
gx_calc_start:
    lea r13,[rsi+rcx]
    xor r12d,r12d
gx_calc_loop:
    cmp rsi,r13
    jae gx_calc_end
    movzx ebx,BYTE PTR [rsi]
    cmp ebx,32
    jbe gx_calc_skip
    mov r14,rsi
gx_calc_token:
    inc rsi
    cmp rsi,r13
    jae gx_calc_got
    cmp BYTE PTR [rsi],32
    ja gx_calc_token
gx_calc_got:
    mov rdx,rsi
    sub rdx,r14
    cmp rdx,1
    jne gx_calc_number
    cmp ebx,43
    je gx_calc_op
    cmp ebx,45
    je gx_calc_op
    cmp ebx,42
    je gx_calc_op
    cmp ebx,47
    je gx_calc_op
    cmp ebx,37
    je gx_calc_op
gx_calc_number:
    cmp r12d,64
    jae gx_calc_bad
    xor edi,edi
    cmp BYTE PTR [r14],45
    jne gx_calc_digits
    mov edi,1
    inc r14
gx_calc_digits:
    cmp r14,rsi
    jae gx_calc_bad
    xor eax,eax
gx_calc_digit_loop:
    movzx edx,BYTE PTR [r14]
    sub edx,48
    cmp edx,9
    ja gx_calc_bad
    imul rax,rax,10
    jo gx_calc_bad
    sub rax,rdx
    jo gx_calc_bad
    inc r14
    cmp r14,rsi
    jb gx_calc_digit_loop
    test edi,edi
    jnz gx_calc_push
    neg rax
    jo gx_calc_bad
gx_calc_push:
    mov QWORD PTR [rsp+r12*8+32],rax
    inc r12d
    jmp gx_calc_loop
gx_calc_op:
    cmp r12d,2
    jb gx_calc_bad
    dec r12d
    mov rcx,QWORD PTR [rsp+r12*8+32]
    dec r12d
    mov rax,QWORD PTR [rsp+r12*8+32]
    cmp ebx,43
    je gx_calc_add
    cmp ebx,45
    je gx_calc_sub
    cmp ebx,42
    je gx_calc_mul
    test rcx,rcx
    jz gx_calc_bad
    cmp rcx,-1
    jne gx_calc_div
    mov rdx,8000000000000000h
    cmp rax,rdx
    je gx_calc_bad
gx_calc_div:
    cqo
    idiv rcx
    cmp ebx,37
    jne gx_calc_push
    mov rax,rdx
    jmp gx_calc_push
gx_calc_add:
    add rax,rcx
    jo gx_calc_bad
    jmp gx_calc_push
gx_calc_sub:
    sub rax,rcx
    jo gx_calc_bad
    jmp gx_calc_push
gx_calc_mul:
    imul rax,rcx
    jo gx_calc_bad
    jmp gx_calc_push
gx_calc_skip:
    inc rsi
    jmp gx_calc_loop
gx_calc_end:
    cmp r12d,1
    jne gx_calc_bad
    mov rax,QWORD PTR [rsp+32]
    mov QWORD PTR [r15],rax
    mov eax,1
    jmp gx_calc_done
gx_calc_bad:
    xor eax,eax
gx_calc_done:
    add rsp,544
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gx_calc ENDP

gx_format PROC FRAME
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
; RCX signed int64, RDX destination with >= 32 bytes. Return length.
    mov rdi,rdx
    mov r12,rdx
    mov rax,rcx
    test rax,rax
    jns gx_format_mag
    mov BYTE PTR [rdi],45
    inc rdi
    neg rax
gx_format_mag:
    xor ebx,ebx
    mov ecx,10
gx_format_digits:
    xor edx,edx
    div rcx
    add dl,48
    mov BYTE PTR [rsp+rbx+32],dl
    inc ebx
    test rax,rax
    jnz gx_format_digits
gx_format_reverse:
    dec ebx
    mov al,BYTE PTR [rsp+rbx+32]
    mov BYTE PTR [rdi],al
    inc rdi
    test ebx,ebx
    jnz gx_format_reverse
    mov BYTE PTR [rdi],0
    mov rax,rdi
    sub rax,r12
gx_format_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gx_format ENDP

PUBLIC gx_run
gx_run PROC FRAME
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
    jz gx_run_bad
    mov r12,QWORD PTR [rbx]
    mov r13,QWORD PTR [rbx+8]
    mov r14,QWORD PTR [rbx+16]
    mov r15,QWORD PTR [rbx+24]
    test r14,r14
    jz gx_run_bad
    test r15,r15
    jz gx_run_bad
    cmp QWORD PTR [rbx+32],0
    je gx_run_bad
    cmp DWORD PTR [rbx+52],0
    jne gx_run_bad
    mov rcx,r12
    mov rdx,r13
    call gx_pair
    test eax,eax
    jz gx_run_bad
    mov rcx,r12
    call gx_header
    test eax,eax
    jz gx_run_bad
    mov QWORD PTR [rbx+64],0
    xor ecx,ecx
gx_run_len:
    cmp ecx,1024
    jae gx_run_bad
    cmp BYTE PTR [r14+rcx],0
    je gx_run_mode
    inc ecx
    jmp gx_run_len
gx_run_mode:
    mov DWORD PTR [rsp+104],ecx
    mov eax,DWORD PTR [rbx+44]
    cmp eax,3
    ja gx_run_bad
    test eax,eax
    jnz gx_run_allow
    mov eax,1
    cmp ecx,5
    jb gx_run_allow
    cmp DWORD PTR [r14],636C6163h
    jne gx_run_allow
    cmp BYTE PTR [r14+4],32
    jne gx_run_allow
    add r14,5
    mov eax,2
gx_run_allow:
    mov edx,DWORD PTR [rbx+40]
    test edx,0FFFFFFF8h
    jnz gx_run_bad
    dec eax
    bt edx,eax
    jnc gx_run_blocked
    inc eax
    mov DWORD PTR [rsp+108],eax
    mov rsi,r12
    mov rdi,r13
    mov ecx,GX_STATE/8
    cld
    rep movsq
    cmp DWORD PTR [rsp+108],2
    je gx_run_math
    cmp DWORD PTR [rsp+108],3
    je gx_run_creative
    lea rax,[r13+GX_D]
    mov QWORD PTR [rsp+32],rax
    lea rax,[r13+GX_DW]
    mov QWORD PTR [rsp+40],rax
    lea rax,[r13+GX_L]
    mov QWORD PTR [rsp+48],rax
    lea rax,[r13+16]
    mov QWORD PTR [rsp+56],rax
    mov QWORD PTR [rsp+64],r14
    lea rax,[r13+GX_LW]
    mov QWORD PTR [rsp+72],rax
    lea rax,[r13+GX_OUT]
    mov QWORD PTR [rsp+80],rax
    lea rcx,[rsp+32]
    call glx_chat
    test eax,eax
    js gx_run_bad
    mov DWORD PTR [rsp+112],eax
    jmp gx_run_finish
gx_run_math:
    mov rcx,r14
    lea rdx,[rsp+96]
    call gx_calc
    test eax,eax
    jz gx_run_bad
    mov rcx,QWORD PTR [rsp+96]
    lea rdx,[r13+GX_OUT]
    call gx_format
    mov DWORD PTR [rsp+112],3
    jmp gx_run_finish
gx_run_creative:
    mov eax,DWORD PTR [rbx+48]
    test eax,eax
    jz gx_run_bad
    cmp eax,512
    ja gx_run_bad
    lea rsi,gx_creative_label
    lea rdi,[r13+GX_OUT]
    xor ecx,ecx
gx_run_prefix:
    mov al,BYTE PTR [rsi+rcx]
    test al,al
    jz gx_run_generate
    mov BYTE PTR [rdi+rcx],al
    inc ecx
    jmp gx_run_prefix
gx_run_generate:
    lea rax,[r13+GX_N]
    mov QWORD PTR [rsp+32],rax
    mov QWORD PTR [rsp+40],r14
    mov eax,DWORD PTR [rsp+104]
    mov QWORD PTR [rsp+48],rax
    lea rax,[rdi+rcx]
    mov QWORD PTR [rsp+56],rax
    mov eax,4096
    sub eax,ecx
    mov QWORD PTR [rsp+64],rax
    mov eax,DWORD PTR [rbx+48]
    mov DWORD PTR [rsp+72],eax
    mov DWORD PTR [rsp+76],0
    mov rax,QWORD PTR [rbx+56]
    mov QWORD PTR [rsp+80],rax
    mov QWORD PTR [rsp+88],0
    lea rcx,[rsp+32]
    call gng_generate
    cmp eax,DWORD PTR [rbx+48]
    jne gx_run_capacity
    mov DWORD PTR [rsp+112],4
gx_run_finish:
    lea rsi,[r13+GX_OUT]
    xor ecx,ecx
gx_run_outlen:
    cmp ecx,4096
    jae gx_run_bad
    cmp BYTE PTR [rsi+rcx],0
    je gx_run_copy
    inc ecx
    jmp gx_run_outlen
gx_run_copy:
    mov eax,ecx
    inc ecx
    cmp rcx,QWORD PTR [rbx+32]
    ja gx_run_capacity
    mov QWORD PTR [rbx+64],rax
    mov rdi,r15
    cld
    rep movsb
    cmp DWORD PTR [rsp+108],1
    jne gx_run_result
    ; Commit only conversation context (Depth answer may update focus).
    mov rsi,r13
    mov rdi,r12
    mov ecx,GX_N/8
    rep movsq
gx_run_result:
    mov eax,DWORD PTR [rsp+112]
    jmp gx_run_done
gx_run_blocked:
    mov eax,-3
    jmp gx_run_done
gx_run_capacity:
    mov eax,-2
    jmp gx_run_done
gx_run_bad:
    mov eax,-1
gx_run_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gx_run ENDP

PUBLIC gx_gray
gx_gray PROC FRAME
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
; RCX tightly packed grayscale bytes, EDX width, R8D height, R9 result (32 bytes).
    ; 1..1Mi pixels, output: count,sum (qwords), min,max,mean,bright (dwords).
    test rcx,rcx
    jz gx_gray_bad
    test r9,r9
    jz gx_gray_bad
    test edx,edx
    jz gx_gray_bad
    test r8d,r8d
    jz gx_gray_bad
    mov eax,edx
    mov r8d,r8d
    imul rax,r8
    cmp rax,1048576
    ja gx_gray_bad
    mov r12,rax
    mov rsi,rcx
    mov rdi,r9
    xor r13d,r13d
    mov r14d,255
    xor r15d,r15d
    xor ebx,ebx
    xor ecx,ecx
gx_gray_loop:
    movzx eax,BYTE PTR [rsi+rcx]
    add r13,rax
    cmp eax,r14d
    cmovb r14d,eax
    cmp eax,r15d
    cmova r15d,eax
    cmp eax,128
    jb gx_gray_next
    inc ebx
gx_gray_next:
    inc rcx
    cmp rcx,r12
    jb gx_gray_loop
    mov QWORD PTR [rdi],r12
    mov QWORD PTR [rdi+8],r13
    mov DWORD PTR [rdi+16],r14d
    mov DWORD PTR [rdi+20],r15d
    mov rax,r13
    xor edx,edx
    div r12
    mov DWORD PTR [rdi+24],eax
    mov DWORD PTR [rdi+28],ebx
    mov eax,1
    jmp gx_gray_done
gx_gray_bad:
    xor eax,eax
gx_gray_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gx_gray ENDP

PUBLIC gx_observe
gx_observe PROC FRAME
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
    sub rsp,192
    .allocstack 192
    .endprolog
; RCX state, RDX {statement*, source*, confidence DWORD, reserved DWORD}, R8 work.
    ; Explicitly authorized assertion, exactly three identifiers; no arbitrary text induction.
    mov rbx,rcx
    mov r12,rdx
    mov r13,r8
    test r12,r12
    jz gx_observe_bad
    cmp DWORD PTR [r12+20],0
    jne gx_observe_bad
    mov rsi,QWORD PTR [r12]
    test rsi,rsi
    jz gx_observe_bad
    xor ecx,ecx
gx_observe_length:
    cmp ecx,128
    jae gx_observe_bad
    cmp BYTE PTR [rsi+rcx],0
    je gx_observe_start
    inc ecx
    jmp gx_observe_length
gx_observe_start:
    lea r15,[rsi+rcx]
    mov DWORD PTR [rsp+32],1
    mov eax,DWORD PTR [r12+16]
    mov DWORD PTR [rsp+36],eax
    mov rax,QWORD PTR [r12+8]
    mov QWORD PTR [rsp+64],rax
    xor r14d,r14d
gx_observe_word:
    cmp rsi,r15
    jae gx_observe_bad
    cmp BYTE PTR [rsi],32
    jne gx_observe_word_start
    inc rsi
    jmp gx_observe_word
gx_observe_word_start:
    mov eax,r14d
    shl eax,5
    lea rdi,[rsp+72+rax]
    mov QWORD PTR [rsp+r14*8+40],rdi
    xor ecx,ecx
gx_observe_copy:
    cmp rsi,r15
    jae gx_observe_word_end
    mov al,BYTE PTR [rsi]
    cmp al,32
    je gx_observe_word_end
    cmp al,46
    je gx_observe_word_end
    cmp ecx,31
    jae gx_observe_bad
    mov BYTE PTR [rdi+rcx],al
    inc ecx
    inc rsi
    jmp gx_observe_copy
gx_observe_word_end:
    test ecx,ecx
    jz gx_observe_bad
    mov BYTE PTR [rdi+rcx],0
    inc r14d
    cmp r14d,3
    je gx_observe_tail
    jmp gx_observe_word
gx_observe_tail:
    cmp rsi,r15
    jae gx_observe_teach
    cmp BYTE PTR [rsi],46
    jne gx_observe_space
    inc rsi
gx_observe_space:
    cmp rsi,r15
    jae gx_observe_teach
    cmp BYTE PTR [rsi],32
    jne gx_observe_bad
    inc rsi
    jmp gx_observe_space
gx_observe_teach:
    mov rcx,rbx
    lea rdx,[rsp+32]
    mov r8,r13
    call gx_teach
    jmp gx_observe_done
gx_observe_bad:
    xor eax,eax
gx_observe_done:
    add rsp,192
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gx_observe ENDP
gx_paths PROC FRAME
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
; RCX Depth arena; RDX normalized example {subject,object,expected,reserved};
    ; R8D target predicate to exclude, R9 16384-byte candidate path mask.
    mov rbx,rcx
    mov r12,rdx
    mov r14d,r8d
    mov r13,r9
    mov rdi,r9
    xor eax,eax
    mov ecx,2048
    cld
    rep stosq
    mov r15d,DWORD PTR [rbx+12]
    xor r8d,r8d
gx_paths_first:
    cmp r8d,r15d
    jae gx_paths_done
    imul rax,r8,24
    lea rsi,[rbx+5184+rax]
    inc r8d
    mov eax,DWORD PTR [r12]
    cmp DWORD PTR [rsi],eax
    jne gx_paths_first
    mov r10d,DWORD PTR [rsi+4]
    cmp r10d,r14d
    je gx_paths_first
    mov r11d,DWORD PTR [rsi+8]
    xor r9d,r9d
gx_paths_second:
    cmp r9d,r15d
    jae gx_paths_first
    imul rax,r9,24
    lea rdi,[rbx+5184+rax]
    inc r9d
    cmp DWORD PTR [rdi],r11d
    jne gx_paths_second
    mov eax,DWORD PTR [r12+4]
    cmp DWORD PTR [rdi+8],eax
    jne gx_paths_second
    mov ecx,DWORD PTR [rdi+4]
    cmp ecx,r14d
    je gx_paths_second
    mov eax,r10d
    dec eax
    shl eax,7
    dec ecx
    add eax,ecx
    mov BYTE PTR [r13+rax],1
    jmp gx_paths_second
gx_paths_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gx_paths ENDP
PUBLIC gx_induce
gx_induce PROC FRAME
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
; RCX state, RDX induction descriptor, R8 work.
    ; Infer exactly one two-hop composition rule using disjoint labeled train/test pairs.
    ; Each partition requires positive and negative examples; only training selects rule.
    ; No commit on ambiguity, bad input or validation failure. Candidate count is reported.
    mov rbx,rcx
    mov r12,rdx
    mov r13,r8
    test r12,r12
    jz gx_induce_bad
    mov DWORD PTR [r12+32],0
    mov DWORD PTR [r12+36],0
    mov DWORD PTR [r12+40],0
    mov DWORD PTR [r12+44],0
    mov rdx,r13
    call gx_pair
    test eax,eax
    jz gx_induce_done
    mov rcx,rbx
    mov rdx,r13
    call gx_check
    test eax,eax
    jz gx_induce_done
    cmp QWORD PTR [rbx+8],-1
    je gx_induce_bad
    cmp QWORD PTR [r12],0
    je gx_induce_bad
    cmp QWORD PTR [r12+8],0
    je gx_induce_bad
    cmp DWORD PTR [r12+28],0
    jne gx_induce_bad
    mov eax,DWORD PTR [r12+24]
    test eax,eax
    jz gx_induce_bad
    cmp eax,1000
    ja gx_induce_bad
    mov eax,DWORD PTR [r12+16]
    cmp eax,2
    jb gx_induce_bad
    cmp eax,16
    ja gx_induce_bad
    mov edx,DWORD PTR [r12+20]
    cmp edx,2
    jb gx_induce_bad
    cmp edx,16
    ja gx_induce_bad
    add eax,edx
    cmp eax,16
    ja gx_induce_bad
    mov r15d,eax
    mov rsi,rbx
    mov rdi,r13
    mov ecx,GX_STATE/8
    cld
    rep movsq
    lea rcx,[r13+GX_D]
    mov rdx,QWORD PTR [r12+8]
    call gd_intern
    test eax,eax
    jz gx_induce_bad
    mov DWORD PTR [rsp+40],eax
    mov DWORD PTR [rsp+44],0
    mov DWORD PTR [rsp+48],0
    xor r14d,r14d
gx_induce_norm:
    cmp r14d,r15d
    jae gx_induce_norm_done
    imul rax,r14,24
    add rax,QWORD PTR [r12]
    mov rdi,rax
    mov eax,r14d
    shl eax,4
    lea rsi,[r13+GX_NS+32768+rax]
    cmp DWORD PTR [rdi+20],0
    jne gx_induce_bad
    cmp DWORD PTR [rdi+16],1
    ja gx_induce_bad
    lea rcx,[r13+GX_D]
    mov rdx,QWORD PTR [rdi]
    call gd_lookup
    test eax,eax
    jz gx_induce_bad
    mov DWORD PTR [rsi],eax
    lea rcx,[r13+GX_D]
    mov rdx,QWORD PTR [rdi+8]
    call gd_lookup
    test eax,eax
    jz gx_induce_bad
    mov DWORD PTR [rsi+4],eax
    mov eax,DWORD PTR [rdi+16]
    mov DWORD PTR [rsi+8],eax
    mov DWORD PTR [rsi+12],0
    cmp r14d,DWORD PTR [r12+16]
    jae gx_induce_valid_flag
    bts DWORD PTR [rsp+44],eax
    jmp gx_induce_dup
gx_induce_valid_flag:
    bts DWORD PTR [rsp+48],eax
gx_induce_dup:
    lea rdx,[r13+GX_NS+32768]
    mov rax,QWORD PTR [rsi]
    xor ecx,ecx
gx_induce_dup_loop:
    cmp ecx,r14d
    jae gx_induce_next_norm
    cmp rax,QWORD PTR [rdx]
    je gx_induce_bad
    inc ecx
    add rdx,16
    jmp gx_induce_dup_loop
gx_induce_next_norm:
    inc r14d
    jmp gx_induce_norm
gx_induce_norm_done:
    cmp DWORD PTR [rsp+44],3
    jne gx_induce_bad
    cmp DWORD PTR [rsp+48],3
    jne gx_induce_bad
    lea rdi,[r13+GX_NS]
    mov rax,-1
    mov ecx,2048
    rep stosq
    xor r14d,r14d
gx_induce_train:
    cmp r14d,DWORD PTR [r12+16]
    jae gx_induce_count
    mov eax,r14d
    shl eax,4
    lea rsi,[r13+GX_NS+32768+rax]
    lea rcx,[r13+GX_D]
    mov rdx,rsi
    mov r8d,DWORD PTR [rsp+40]
    lea r9,[r13+GX_NS+16384]
    call gx_paths
    lea rdi,[r13+GX_NS]
    lea rdx,[r13+GX_NS+16384]
    xor ecx,ecx
gx_induce_intersect:
    mov al,BYTE PTR [rdx+rcx]
    cmp DWORD PTR [rsi+8],1
    je gx_induce_and
    not al
gx_induce_and:
    and BYTE PTR [rdi+rcx],al
    inc ecx
    cmp ecx,16384
    jb gx_induce_intersect
    inc r14d
    jmp gx_induce_train
gx_induce_count:
    lea rdi,[r13+GX_NS]
    xor ecx,ecx
    xor edx,edx
    xor eax,eax
gx_induce_count_loop:
    cmp BYTE PTR [rdi+rcx],0
    je gx_induce_count_next
    inc edx
    mov eax,ecx
gx_induce_count_next:
    inc ecx
    cmp ecx,16384
    jb gx_induce_count_loop
    mov DWORD PTR [r12+40],edx
    cmp edx,1
    jne gx_induce_bad
    mov DWORD PTR [rsp+52],eax
gx_induce_test:
    cmp r14d,r15d
    jae gx_induce_commit
    mov eax,r14d
    shl eax,4
    lea rsi,[r13+GX_NS+32768+rax]
    lea rcx,[r13+GX_D]
    mov rdx,rsi
    mov r8d,DWORD PTR [rsp+40]
    lea r9,[r13+GX_NS+16384]
    call gx_paths
    mov eax,DWORD PTR [rsp+52]
    movzx eax,BYTE PTR [r13+GX_NS+16384+rax]
    cmp eax,DWORD PTR [rsi+8]
    jne gx_induce_bad
    inc r14d
    jmp gx_induce_test
gx_induce_commit:
    mov eax,DWORD PTR [rsp+52]
    mov edx,eax
    shr eax,7
    inc eax
    and edx,127
    inc edx
    mov DWORD PTR [rsp+64],eax
    mov DWORD PTR [rsp+68],edx
    mov eax,DWORD PTR [rsp+40]
    mov DWORD PTR [rsp+72],eax
    mov eax,DWORD PTR [r12+24]
    mov DWORD PTR [rsp+76],eax
    lea rcx,[r13+GX_D]
    lea rdx,[rsp+64]
    call gd_add_rule
    test eax,eax
    jz gx_induce_bad
    mov DWORD PTR [r12+44],eax
    mov eax,DWORD PTR [rsp+64]
    mov DWORD PTR [r12+32],eax
    mov eax,DWORD PTR [rsp+68]
    mov DWORD PTR [r12+36],eax
    inc QWORD PTR [r13+8]
    mov rsi,r13
    mov rdi,rbx
    mov ecx,GX_STATE/8
    cld
    rep movsq
    mov eax,DWORD PTR [r12+44]
    jmp gx_induce_done
gx_induce_bad:
    xor eax,eax
gx_induce_done:
    add rsp,160
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gx_induce ENDP
END

option casemap:none
; genesis_dev_codegen.asm - GD04 structural code synthesis
; Converts a gs_fit program descriptor into native MASM source text.

PUBLIC gd_emit_masm
EXTERN gs_eval:PROC

GS_X EQU 0
GS_Y EQU 1
GS_CONST EQU 2
GS_PROGBYTES EQU 64

.const
gem_header db "option casemap:none", 13, 10
    db ".code", 13, 10
    db "PUBLIC genesis_generated", 13, 10
    db "genesis_generated PROC FRAME", 13, 10
    db "    sub rsp, 38h", 13, 10
    db "    .allocstack 38h", 13, 10
    db "    .endprolog", 13, 10
    db "    xor r9d, r9d", 13, 10, 0
gem_x db "    mov rax, rcx", 13, 10, 0
gem_y db "    mov rax, rdx", 13, 10, 0
gem_const db "    mov rax, 0", 0
gem_hexend db "h", 13, 10, 0
gem_binary db "    dec r9d", 13, 10
    db "    mov r10, [rsp+r9*8]", 13, 10
    db "    dec r9d", 13, 10
    db "    mov rax, [rsp+r9*8]", 13, 10, 0
gem_add db "    add rax, r10", 13, 10, 0
gem_sub db "    sub rax, r10", 13, 10, 0
gem_mul db "    imul rax, r10", 13, 10, 0
gem_xor db "    xor rax, r10", 13, 10, 0
gem_and db "    and rax, r10", 13, 10, 0
gem_or db "    or rax, r10", 13, 10, 0
gem_min db "    cmp rax, r10", 13, 10, "    cmova rax, r10", 13, 10, 0
gem_max db "    cmp rax, r10", 13, 10, "    cmovb rax, r10", 13, 10, 0
gem_push db "    mov [rsp+r9*8], rax", 13, 10, "    inc r9d", 13, 10, 0
gem_footer db "    mov rax, [rsp]", 13, 10
    db "    add rsp, 38h", 13, 10
    db "    ret", 13, 10
    db "genesis_generated ENDP", 13, 10
    db "END", 13, 10, 0
gem_digits db "0123456789ABCDEF"
ALIGN 8
gem_ops dq gem_x, gem_y, gem_const, gem_add, gem_sub, gem_mul, gem_xor, gem_and, gem_or, gem_min, gem_max

.code
; gd_emit_masm: RCX = program, EDX = 64, R8 = output, R9D = capacity
; RAX = source bytes excluding the NUL, or 0 on invalid input or short buffer.
gd_emit_masm PROC
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp, 30h
    mov rbx, rcx
    mov rdi, r8
    mov r15, r8
    mov r12d, r9d
    test rdi, rdi
    jz gem_none
    test r12d, r12d
    jz gem_none
    test rbx, rbx
    jz gem_bad
    cmp edx, GS_PROGBYTES
    jne gem_bad
    ; Only bytecode accepted by the evaluator is emitted.
    xor edx, edx
    xor r8d, r8d
    lea r9, [rsp+28h]
    call gs_eval
    test eax, eax
    jz gem_bad
    lea r10, gem_header
    call gem_str
    xor r14d, r14d
gem_loop:
    cmp r14d, [rbx]
    jae gem_end
    mov esi, [rbx+r14*8+8]
    mov r13d, [rbx+r14*8+12]
    cmp esi, GS_CONST
    jbe gem_op
    lea r10, gem_binary
    call gem_str
gem_op:
    lea r10, gem_ops
    mov r10, [r10+rsi*8]
    call gem_str
    cmp esi, GS_CONST
    jne gem_store
    mov ecx, 28
gem_hex:
    mov eax, r13d
    shr eax, cl
    and eax, 0Fh
    lea rdx, gem_digits
    mov al, [rdx+rax]
    cmp r12d, 1
    je gem_bad
    mov [rdi], al
    inc rdi
    dec r12d
    sub ecx, 4
    jns gem_hex
    lea r10, gem_hexend
    call gem_str
gem_store:
    lea r10, gem_push
    call gem_str
    inc r14d
    jmp gem_loop
gem_end:
    lea r10, gem_footer
    call gem_str
    mov byte ptr [rdi], 0
    mov rax, rdi
    sub rax, r15
    jmp gem_done
gem_oom::
    add rsp, 8
gem_bad:
    mov byte ptr [r15], 0
gem_none:
    xor eax, eax
gem_done:
    add rsp, 30h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
gd_emit_masm ENDP

; Appends the string at R10, always leaving room for the NUL.
gem_str PROC
gem_next:
    mov al, [r10]
    test al, al
    jz gem_ret
    cmp r12d, 1
    je gem_oom
    mov [rdi], al
    inc rdi
    inc r10
    dec r12d
    jmp gem_next
gem_ret:
    ret
gem_str ENDP
END

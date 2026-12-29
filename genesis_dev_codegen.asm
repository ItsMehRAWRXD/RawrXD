option casemap:none

; ============================================================
; genesis_dev_codegen.asm — GD04 Structural Code Synthesis
;
; Windows x64 MASM / Zero CRT / No imports
;
; Converts a Genesis gs_fit program descriptor (GS_PROGBYTES) into
; native MASM source text that implements the discovered program.
;
; Public entry point: gd_emit_masm
; ============================================================

; Instruction opcodes (must match genesis_intelligence.asm)

GS_X           EQU 0
GS_Y           EQU 1
GS_CONST       EQU 2
GS_ADD         EQU 3
GS_SUB         EQU 4
GS_MUL         EQU 5
GS_XOR         EQU 6
GS_AND         EQU 7
GS_OR          EQU 8
GS_MIN         EQU 9
GS_MAX         EQU 10

GS_PROGBYTES   EQU 64
GS_MAXCOST     EQU 7

.data

gem_header BYTE "option casemap:none", 13, 10
           BYTE ".code", 13, 10
           BYTE "PUBLIC genesis_generated", 13, 10
           BYTE "genesis_generated PROC FRAME", 13, 10
           BYTE "    sub rsp, 38h", 13, 10
           BYTE "    .allocstack 38h", 13, 10
           BYTE "    .endprolog", 13, 10
           BYTE "    xor r9d, r9d", 13, 10, 0

gem_src_x BYTE "    mov rax, rcx", 13, 10, 0
gem_src_y BYTE "    mov rax, rdx", 13, 10, 0
gem_src_const_prefix BYTE "    mov rax, ", 0
gem_src_newline BYTE 13, 10, 0

gem_src_binary BYTE "    dec r9d", 13, 10
               BYTE "    mov r10, [rsp+r9*8]", 13, 10
               BYTE "    dec r9d", 13, 10
               BYTE "    mov rax, [rsp+r9*8]", 13, 10, 0

gem_src_add BYTE "    add rax, r10", 13, 10, 0
gem_src_sub BYTE "    sub rax, r10", 13, 10, 0
gem_src_mul BYTE "    imul rax, r10", 13, 10, 0
gem_src_xor BYTE "    xor rax, r10", 13, 10, 0
gem_src_and BYTE "    and rax, r10", 13, 10, 0
gem_src_or BYTE "    or rax, r10", 13, 10, 0
gem_src_min BYTE "    cmp rax, r10", 13, 10
            BYTE "    cmova rax, r10", 13, 10, 0
gem_src_max BYTE "    cmp rax, r10", 13, 10
            BYTE "    cmovb rax, r10", 13, 10, 0

gem_src_push BYTE "    mov [rsp+r9*8], rax", 13, 10
             BYTE "    inc r9d", 13, 10, 0

gem_footer_label BYTE "    mov rax, [rsp]", 13, 10
                 BYTE "    add rsp, 38h", 13, 10
                 BYTE "    ret", 13, 10
                 BYTE "genesis_generated ENDP", 13, 10
                 BYTE "END", 13, 10, 0

.code

; ============================================================
; GD_EMIT_MASM
;
; RCX = program pointer (GS_PROGBYTES bytes)
; EDX = program byte count, exactly GS_PROGBYTES
; R8  = output source buffer
; R9D = output capacity
;
; Returns:
;   RAX > 0 : source bytes excluding terminating NUL
;   RAX = 0 : invalid program or insufficient capacity
; ============================================================

gd_emit_masm PROC FRAME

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

    sub rsp, 38h
    .allocstack 38h

    .endprolog

    mov rbx, rcx              ; program pointer
    mov rsi, r8               ; output buffer
    mov r15, r8               ; output start (rsi is also the cursor)
    mov rdi, r8               ; output cursor
    mov r12d, r9d             ; output capacity

    test rsi, rsi
    jz gem_bad

    test r12d, r12d
    jz gem_bad

    mov byte ptr [rsi], 0     ; null-terminate initially

    test rbx, rbx
    jz gem_bad

    cmp edx, GS_PROGBYTES
    jne gem_bad

    ; Read instruction count
    mov r14d, [rbx]
    cmp r14d, 1
    jb gem_bad
    cmp r14d, 7                ; GS_MAXCOST = 7
    ja gem_bad

    ; Offset +8 must be zero (padding)
    cmp dword ptr [rbx+8], 0
    jne gem_bad

    ; Emit header
    lea r10, gem_header
    call gem_emit_string

    ; Emit each instruction
    mov dword ptr [rsp + 20h], 0 ; instruction index

gem_loop:

    cmp dword ptr [rsp + 20h], r14d
    jae gem_footer

    ; opcode = [rbx + 8 + r14*8]
    mov eax, [rsp + 20h]
    mov ecx, [rbx + 8 + rax*8]
    mov dword ptr [rsp + 24h], ecx

    ; operand = [rbx + 12 + r14*8]
    mov r13d, [rbx + 12 + rax*8]

    cmp dword ptr [rsp + 24h], GS_MAX
    ja gem_bad

    ; Emit based on opcode

    cmp dword ptr [rsp + 24h], GS_X
    je gem_emit_x

    cmp dword ptr [rsp + 24h], GS_Y
    je gem_emit_y

    cmp dword ptr [rsp + 24h], GS_CONST
    je gem_emit_constant

    ; Binary operation: consume stack [rsp + r9*8], pop into r10,
    ; rax is first operand, compute rax op r10, push result.

    lea r10, gem_src_binary
    call gem_emit_string

    ; Emit operator-specific fragment
    cmp dword ptr [rsp + 24h], GS_ADD
    je gem_emit_add

    cmp dword ptr [rsp + 24h], GS_SUB
    je gem_emit_sub

    cmp dword ptr [rsp + 24h], GS_MUL
    je gem_emit_mul

    cmp dword ptr [rsp + 24h], GS_XOR
    je gem_emit_xor

    cmp dword ptr [rsp + 24h], GS_AND
    je gem_emit_and

    cmp dword ptr [rsp + 24h], GS_OR
    je gem_emit_or

    cmp dword ptr [rsp + 24h], GS_MIN
    je gem_emit_min

    cmp dword ptr [rsp + 24h], GS_MAX
    je gem_emit_max

    jmp gem_bad

gem_emit_x:

    lea r10, gem_src_x
    call gem_emit_string
    jmp gem_emit_push

gem_emit_y:

    lea r10, gem_src_y
    call gem_emit_string
    jmp gem_emit_push

gem_emit_constant:

    mov eax, r13d             ; operand = immediate value

    ; Emit: mov rax, <imm>
    lea r10, gem_src_const_prefix
    call gem_emit_string

    ; Emit the immediate value as hex
    mov r10d, r13d
    call gem_emit_u64

    lea r10, gem_src_newline
    call gem_emit_string
    jmp gem_emit_push

gem_emit_add:

    lea r10, gem_src_add
    call gem_emit_string
    jmp gem_emit_push

gem_emit_sub:

    lea r10, gem_src_sub
    call gem_emit_string
    jmp gem_emit_push

gem_emit_mul:

    lea r10, gem_src_mul
    call gem_emit_string
    jmp gem_emit_push

gem_emit_xor:

    lea r10, gem_src_xor
    call gem_emit_string
    jmp gem_emit_push

gem_emit_and:

    lea r10, gem_src_and
    call gem_emit_string
    jmp gem_emit_push

gem_emit_or:

    lea r10, gem_src_or
    call gem_emit_string
    jmp gem_emit_push

gem_emit_min:

    lea r10, gem_src_min
    call gem_emit_string
    jmp gem_emit_push

gem_emit_max:

    lea r10, gem_src_max
    call gem_emit_string
    jmp gem_emit_push

gem_emit_push:

    lea r10, gem_src_push
    call gem_emit_string

    inc dword ptr [rsp + 20h]
    jmp gem_loop

gem_footer:

    lea r10, gem_footer_label
    call gem_emit_string

    mov byte ptr [rdi], 0     ; null-terminate

    ; Return emitted length
    mov rax, rdi
    sub rax, r15

    jmp gem_done

gem_bad:

    mov byte ptr [rsi], 0
    xor eax, eax

gem_done:

    add rsp, 38h

    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx

    ret

gd_emit_masm ENDP

; ============================================================
; gem_emit_string — Copy null-terminated string at R10 to [RDI],
;                   advance RDI, decrement R12D capacity.
; ============================================================

gem_emit_string PROC

    push rax
    push rcx

    mov rcx, r10
    mov rax, rdi

gem_str_loop:

    cmp r12d, 1
    je gem_str_oom

    mov al, [rcx]
    test al, al
    je gem_str_done

    mov [rdi], al
    inc rdi
    inc rcx
    dec r12d
    jmp gem_str_loop

gem_str_done:

    pop rcx
    pop rax
    ret

gem_str_oom:

    pop rcx
    pop rax
    xor eax, eax
    ret

gem_emit_string ENDP

; ============================================================
; gem_emit_u64 — Emit R10D as hex digits (uppercase), no prefix.
; ============================================================

gem_emit_u64 PROC

    push rcx
    push rdx

    mov ecx, 16               ; nibble count
    mov edx, r10d

gem_u64_loop:

    dec ecx
    js gem_u64_done

    mov rax, rdx
    shr rax, cl
    and rax, 0Fh

    cmp rax, 9
    jbe gem_u64_digit

    add rax, 7                ; 'A' - 10

gem_u64_digit:

    add rax, '0'

    cmp r12d, 1
    je gem_u64_oom

    mov [rdi], al
    inc rdi
    dec r12d
    jmp gem_u64_loop

gem_u64_done:

    pop rdx
    pop rcx
    ret

gem_u64_oom:

    pop rdx
    pop rcx
    xor eax, eax
    ret

gem_emit_u64 ENDP

END

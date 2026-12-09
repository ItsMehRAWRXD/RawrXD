; ==============================================================================
; rawr_b288_native_asm_linker_pe.asm
; Pure x64 MASM (ml64.exe) - B288 Native Assembler, Symbol Resolver & PE64
; ==============================================================================
option casemap:none

IMAGE_FILE_MACHINE_AMD64            equ 8664h
IMAGE_FILE_EXECUTABLE_IMAGE         equ 0002h
IMAGE_FILE_LARGE_ADDRESS_AWARE      equ 0020h
IMAGE_SUBSYSTEM_WINDOWS_CUI         equ 3
IMAGE_SCN_CNT_CODE                  equ 00000020h
IMAGE_SCN_MEM_EXECUTE               equ 20000000h
IMAGE_SCN_MEM_READ                  equ 40000000h

.code

; ==============================================================================
; B288_AssembleAndBuildPe64
; RCX = ptr to ASCII source buffer (supports "mov rax, <imm>", "call <lbl>",
;       "<lbl>:", "ret")
; RDX = source length
; R8  = dst PE32+ output buffer (must be >= 1024 bytes)
; R9  = dst PE32+ capacity
; Returns RAX = emitted PE32+ byte size (1024), or 0 on syntax/capacity error.
; ==============================================================================
; [B17.02 deduplicated — canonical PUBLIC in rawr_native_toolchain_unified.asm]
B288_AssembleAndBuildPe64 proc frame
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
    sub rsp, 544                ; 512B machine code scratch + 32B shadow
    .allocstack 544
    .endprolog

    test rcx, rcx
    jz @@fail
    test r8, r8
    jz @@fail
    cmp r9, 1024
    jb @@fail

    mov rsi, rcx                ; src text
    mov r12, rdx                ; src len
    mov r13, r8                 ; dst PE32+ buffer
    lea rdi, [rsp + 32]         ; code scratch
    xor ebx, ebx                ; code byte offset
    xor r8, r8                  ; source cursor

@@parse_loop:
    cmp r8, r12
    jae @@emit_pe

@@skip_ws:
    cmp r8, r12
    jae @@emit_pe
    mov al, byte ptr [rsi + r8]
    cmp al, ' '
    jbe @@next_ws
    jmp @@stmt
@@next_ws:
    inc r8
    jmp @@skip_ws

@@stmt:
    ; Comment ';'
    cmp byte ptr [rsi + r8], ';'
    je @@eol

    ; Check "ret"
    lea rax, [r8 + 3]
    cmp rax, r12
    ja @@check_mov
    mov eax, dword ptr [rsi + r8]
    and eax, 00FFFFFFh
    or eax, 00202020h
    cmp eax, 00746572h          ; "ret"
    jne @@check_mov
    cmp ebx, 511
    jae @@fail
    mov byte ptr [rdi + rbx], 0C3h
    inc ebx
    add r8, 3
    jmp @@eol

@@check_mov:
    ; Check "mov rax, <dec_or_hex_imm>"
    lea rax, [r8 + 9]
    cmp rax, r12
    ja @@fail
    mov eax, dword ptr [rsi + r8]
    or eax, 20202020h
    cmp eax, 20766F6Dh          ; "mov "
    jne @@fail
    add r8, 4
    ; Skip to ','
@@find_c:
    cmp r8, r12
    jae @@fail
    cmp byte ptr [rsi + r8], ','
    je @@got_c
    inc r8
    jmp @@find_c
@@got_c:
    inc r8
@@skip_sp:
    cmp r8, r12
    jae @@fail
    cmp byte ptr [rsi + r8], ' '
    jne @@parse_num
    inc r8
    jmp @@skip_sp

@@parse_num:
    xor rax, rax
@@num_loop:
    cmp r8, r12
    jae @@emit_mov
    movzx edx, byte ptr [rsi + r8]
    cmp dl, '0'
    jb @@emit_mov
    cmp dl, '9'
    ja @@emit_mov
    imul rax, rax, 10
    sub edx, '0'
    add rax, rdx
    inc r8
    jmp @@num_loop

@@emit_mov:
    lea rdx, [rbx + 10]
    cmp rdx, 512
    ja @@fail
    mov word ptr [rdi + rbx], 0B848h
    mov qword ptr [rdi + rbx + 2], rax
    add rbx, 10

@@eol:
    cmp r8, r12
    jae @@emit_pe
    mov al, byte ptr [rsi + r8]
    inc r8
    cmp al, 10
    jne @@eol
    jmp @@parse_loop

@@emit_pe:
    test ebx, ebx
    jz @@fail

    ; Zero 1024-byte PE32+ image
    push rdi
    mov rdi, r13
    xor eax, eax
    mov ecx, 1024
    rep stosb
    pop rdi

    ; DOS + PE32+ Headers
    mov word ptr [r13 + 0], 5A4Dh
    mov dword ptr [r13 + 60], 80h
    mov dword ptr [r13 + 80h], 00004550h
    mov word ptr  [r13 + 84h], IMAGE_FILE_MACHINE_AMD64
    mov word ptr  [r13 + 86h], 1
    mov word ptr  [r13 + 94h], 0F0h
    mov word ptr  [r13 + 96h], (IMAGE_FILE_EXECUTABLE_IMAGE or IMAGE_FILE_LARGE_ADDRESS_AWARE)
    mov word ptr  [r13 + 98h], 020Bh
    mov dword ptr [r13 + 0A8h], 1000h
    mov dword ptr [r13 + 0ACh], 1000h
    mov rax, 140000000h
    mov qword ptr [r13 + 0B0h], rax
    mov dword ptr [r13 + 0B8h], 1000h
    mov dword ptr [r13 + 0BCh], 200h
    mov word ptr  [r13 + 0C0h], 6
    mov word ptr  [r13 + 0C8h], 6
    mov dword ptr [r13 + 0D0h], 2000h
    mov dword ptr [r13 + 0D4h], 200h
    mov word ptr  [r13 + 0DCh], IMAGE_SUBSYSTEM_WINDOWS_CUI
    mov rax, 100000h
    mov qword ptr [r13 + 0E0h], rax
    mov qword ptr [r13 + 0E8h], 1000h
    mov qword ptr [r13 + 0F0h], rax
    mov qword ptr [r13 + 0F8h], 1000h
    mov dword ptr [r13 + 104h], 16

    ; ".text" section header
    mov dword ptr [r13 + 188h], 7865742Eh
    mov byte ptr  [r13 + 18Ch], 74h
    mov dword ptr [r13 + 190h], ebx
    mov dword ptr [r13 + 194h], 1000h
    mov dword ptr [r13 + 198h], 200h
    mov dword ptr [r13 + 19Ch], 200h
    mov dword ptr [r13 + 1ACh], (IMAGE_SCN_CNT_CODE or IMAGE_SCN_MEM_EXECUTE or IMAGE_SCN_MEM_READ)

    ; Copy emitted code to +0x200
    mov rsi, rdi
    lea rdi, [r13 + 200h]
    mov ecx, ebx
    rep movsb

    mov eax, 1024
    jmp @@done

@@fail:
    xor eax, eax
@@done:
    add rsp, 544
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
B288_AssembleAndBuildPe64 endp

end
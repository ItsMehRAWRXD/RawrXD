; ==============================================================================
; rawr_native_toolchain_unified.asm
; Pure x64 MASM (ml64.exe) - Authoritative Native x64 Assembler, Linker & PE64
; ==============================================================================
; Zero CRT / Zero External Dependencies / Full Windows x64 SEH Unwind Metadata.
; Consolidates:
;   - REL016: Unified x64 machine-code encoder (bounds-checked)
;   - REL017: AMD64 COFF .obj writer (RawrCoff_BuildMinimalObject)
;   - REL018: Windows x64 PE32+ .exe writer (RawrPe_BuildExe64)
;   - REL019: Strict capacity checks, non-volatile register preservation & SEH
;   - REL022: Native x64 assembly source parser (labels, mov, sub/add rsp, call, ret)
;   - REL023: Two-pass symbol table & REL32 relocation resolver
;   - REL024: Multi-object code section merger & direct PE32+ linker
; ==============================================================================
option casemap:none

; COFF / PE32+ Constants
IMAGE_FILE_MACHINE_AMD64            equ 8664h
IMAGE_FILE_EXECUTABLE_IMAGE         equ 0002h
IMAGE_FILE_LARGE_ADDRESS_AWARE      equ 0020h
IMAGE_SUBSYSTEM_WINDOWS_CUI         equ 3
IMAGE_SCN_CNT_CODE                  equ 00000020h
IMAGE_SCN_MEM_EXECUTE               equ 20000000h
IMAGE_SCN_MEM_READ                  equ 40000000h

; Win32 heap APIs (used by B288_AssembleAndBuildPe64 for scratch buffers)
EXTERN GetProcessHeap : PROC
EXTERN HeapAlloc      : PROC
EXTERN HeapFree       : PROC

MAX_SYMBOLS                         equ 64
MAX_RELOCATIONS                     equ 64
MAX_OBJ_MODULES                     equ 16

SYM_ENTRY struct 8
    NameHash                        dq ?
    CodeOffset                      dd ?
    Defined                         dd ?
SYM_ENTRY ends

RELOC_ENTRY struct 8
    NameHash                        dq ?
    PatchOffset                     dd ?
    NextInstrOffset                 dd ?
RELOC_ENTRY ends

ASM_DIAG struct 8
    StageId          dd 0
    RejectId         dd 0
    LineIndex        dd 0
    LineLength       dd 0
    SourceBase       dq 0
    SourceCursor     dq 0
    SourceEnd        dq 0
    LineStart        dq 0
    LineEnd          dq 0
    OutputBase       dq 0
    OutputOffset     dq 0
    OutputCapacity   dq 0
    ImmediateValue   dq 0
    RegisterId       dd 0
    EncoderReturn    dd 0
ASM_DIAG ends

.data
align 16
g_SymbolTable                       SYM_ENTRY MAX_SYMBOLS dup(<0, 0, 0>)
g_SymbolCount                       dd 0
g_RelocTable                        RELOC_ENTRY MAX_RELOCATIONS dup(<0, 0, 0>)
g_RelocCount                        dd 0

; ==============================================================================
; B17.07: Cross-object relocation support buffers
; ==============================================================================
; Scratch code buffer for per-object assembly (reused for each object)
g_LinkScratchCode                   db 65536 dup(0)

; Per-object saved data (16 objects max)
g_ObjCodeSize                       dq MAX_OBJ_MODULES dup(0)       ; code size per object
g_ObjBaseOffset                     dq MAX_OBJ_MODULES dup(0)       ; merged-buffer base offset per object
g_ObjSymbolCount                    dd MAX_OBJ_MODULES dup(0)       ; symbol count per object
g_ObjRelocCount                     dd MAX_OBJ_MODULES dup(0)       ; relocation count per object
g_ObjSymbolTable                    SYM_ENTRY (MAX_OBJ_MODULES * MAX_SYMBOLS) dup(<0, 0, 0>)  ; 16*64=1024 entries
g_ObjRelocTable                     RELOC_ENTRY (MAX_OBJ_MODULES * MAX_RELOCATIONS) dup(<0, 0, 0>)  ; 16*64=1024 entries

; Global merged symbol table (all objects' defined symbols)
g_GlobalSymbolCount                 dd 0
g_GlobalSymbolTable                 SYM_ENTRY (MAX_OBJ_MODULES * MAX_SYMBOLS) dup(<0, 0, 0>)  ; 1024 entries

; Merged code buffer for linker output (64 KiB)
g_LinkMergedCode                    db 65536 dup(0)

; Linker error code (0 = success, 1 = input validation, 2 = assembly failed,
; 3 = duplicate symbol, 4 = unresolved relocation, 5 = PE generation failed)
g_LinkErrorCode                     dd 0
PUBLIC g_LinkErrorCode

; Linker PE output buffer capacity (saved from 5th stack arg at entry)
g_LinkPeCapacity                    dq 0
PUBLIC g_LinkPeCapacity
align 16
g_AsmDiag                           ASM_DIAG <>
PUBLIC g_AsmDiag

.code

; ==============================================================================
; InternalFnv1a64
; RCX = ptr to ASCII identifier, RDX = byte length
; Returns RAX = 64-bit FNV-1a hash
; ==============================================================================
InternalFnv1a64 proc
    mov rax, 14695981039346656037
    mov r8, 1099511628211
    xor r9, r9
@@loop:
    cmp r9, rdx
    jae @@done
    movzx r10d, byte ptr [rcx + r9]
    xor rax, r10
    imul rax, r8
    inc r9
    jmp @@loop
@@done:
    ret
InternalFnv1a64 endp

; ==============================================================================
; InternalLookupOrAddSymbol
; RCX = NameHash, EDX = isDefinition (1=define at R8D, 0=reference)
; R8D = CodeOffset (when EDX == 1)
; Returns RAX = 1 on success, 0 on duplicate definition or table full
; ==============================================================================
InternalLookupOrAddSymbol proc
    xor eax, eax
    mov r9d, dword ptr [g_SymbolCount]
    lea r10, g_SymbolTable

@@scan:
    cmp eax, r9d
    jae @@not_found
    imul r11, rax, sizeof SYM_ENTRY
    cmp qword ptr [r10 + r11 + SYM_ENTRY.NameHash], rcx
    je @@found
    inc eax
    jmp @@scan

@@found:
    test edx, edx
    jz @@ok
    cmp dword ptr [r10 + r11 + SYM_ENTRY.Defined], 1
    je @@fail
    mov dword ptr [r10 + r11 + SYM_ENTRY.CodeOffset], r8d
    mov dword ptr [r10 + r11 + SYM_ENTRY.Defined], 1
@@ok:
    mov eax, 1
    ret

@@not_found:
    cmp r9d, MAX_SYMBOLS
    jae @@fail
    imul r11, r9, sizeof SYM_ENTRY
    mov qword ptr [r10 + r11 + SYM_ENTRY.NameHash], rcx
    mov dword ptr [r10 + r11 + SYM_ENTRY.CodeOffset], r8d
    mov dword ptr [r10 + r11 + SYM_ENTRY.Defined], edx
    inc dword ptr [g_SymbolCount]
    mov eax, 1
    ret

@@fail:
    xor eax, eax
    ret
InternalLookupOrAddSymbol endp

; ==============================================================================
; RawrEnc_EmitMovRegImm64
; RCX = dst buffer, RDX = capacity, R8 = current offset, R9 = imm64
; [rsp + 40] = regIndex (0=RAX, 1=RCX, 2=RDX, 3=RBX)
; Emits REX.W + (B8 + reg) + imm64 (10 bytes) with strict bounds check.
; Returns RAX = updated byte offset, or -1 on capacity overflow.
; ==============================================================================
public RawrEnc_EmitMovRegImm64
RawrEnc_EmitMovRegImm64 proc frame
    .endprolog
    test rcx, rcx
    jz @@ovf
    lea rax, [r8 + 10]
    cmp rax, rdx
    ja @@ovf

    mov r10d, dword ptr [rsp + 40]
    and r10d, 7
    mov byte ptr [rcx + r8], 48h
    add r10b, 0B8h
    mov byte ptr [rcx + r8 + 1], r10b
    mov qword ptr [rcx + r8 + 2], r9
    ret
@@ovf:
    mov rax, -1
    ret
RawrEnc_EmitMovRegImm64 endp

; ==============================================================================
; RawrEnc_EmitCallRel32
; RCX = dst buffer, RDX = capacity, R8 = current offset, R9D = rel32 displacement
; Emits E8 + rel32 (5 bytes). Returns RAX = updated offset or -1 on overflow.
; ==============================================================================
public RawrEnc_EmitCallRel32
RawrEnc_EmitCallRel32 proc frame
    .endprolog
    test rcx, rcx
    jz @@ovf
    lea rax, [r8 + 5]
    cmp rax, rdx
    ja @@ovf

    mov byte ptr [rcx + r8], 0E8h
    mov dword ptr [rcx + r8 + 1], r9d
    ret
@@ovf:
    mov rax, -1
    ret
RawrEnc_EmitCallRel32 endp

; ==============================================================================
; RawrEnc_EmitRet
; RCX = dst buffer, RDX = capacity, R8 = current offset
; Emits C3 (1 byte). Returns RAX = updated offset or -1 on overflow.
; ==============================================================================
public RawrEnc_EmitRet
RawrEnc_EmitRet proc frame
    .endprolog
    test rcx, rcx
    jz @@ovf
    lea rax, [r8 + 1]
    cmp rax, rdx
    ja @@ovf

    mov byte ptr [rcx + r8], 0C3h
    ret
@@ovf:
    mov rax, -1
    ret
RawrEnc_EmitRet endp

; ==============================================================================
; InternalParseHexOrDecU64
; RCX = token ptr, RDX = token len -> RAX = parsed uint64
; Supports decimal and 0x... / ...h hex literals
; ==============================================================================
InternalParseHexOrDecU64 proc
    xor eax, eax
    test rdx, rdx
    jz @@done

    cmp rdx, 2
    jbe @@check_h_suffix
    cmp byte ptr [rcx], '0'
    jne @@check_h_suffix
    mov r8b, byte ptr [rcx + 1]
    or r8b, 20h
    cmp r8b, 'x'
    jne @@check_h_suffix
    add rcx, 2
    sub rdx, 2
    jmp @@parse_hex

@@check_h_suffix:
    mov r8b, byte ptr [rcx + rdx - 1]
    or r8b, 20h
    cmp r8b, 'h'
    jne @@parse_dec
    dec rdx

@@parse_hex:
    xor r9, r9
@@hex_loop:
    cmp r9, rdx
    jae @@done
    movzx r8d, byte ptr [rcx + r9]
    shl rax, 4
    cmp r8b, '9'
    jbe @@hex_digit
    or r8b, 20h
    sub r8b, ('a' - 10)
    or al, r8b
    inc r9
    jmp @@hex_loop
@@hex_digit:
    sub r8b, '0'
    or al, r8b
    inc r9
    jmp @@hex_loop

@@parse_dec:
    xor r9, r9
@@dec_loop:
    cmp r9, rdx
    jae @@done
    movzx r8d, byte ptr [rcx + r9]
    cmp r8b, '0'
    jb @@done
    cmp r8b, '9'
    ja @@done
    imul rax, rax, 10
    sub r8d, '0'
    add rax, r8
    inc r9
    jmp @@dec_loop

@@done:
    ret
InternalParseHexOrDecU64 endp

; ==============================================================================
; RawrNativeAssembleSourceBuffer
; RCX = ptr to ASCII/UTF-8 assembly source text
; RDX = source byte length
; R8  = dst machine code buffer
; R9  = dst buffer capacity
; Parses line-by-line native x64 assembly:
;   - Labels (`entry:`) -> registered in g_SymbolTable
;   - `mov rax, <imm64>` / `mov rcx, <imm64>` / `mov rdx, <imm64>`
;   - `sub rsp, <imm8>` / `add rsp, <imm8>`
;   - `call <label>` -> records REL32 relocation & resolves in pass 2
;   - `ret` -> emits 0xC3
;   - Comments (`;` or `//`) and blank lines skipped
; Returns RAX = emitted machine code byte count (> 0), or -1 on syntax/reloc error.
; ==============================================================================
public RawrNativeAssembleSourceBuffer
RawrNativeAssembleSourceBuffer proc frame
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
    sub rsp, 64
    .allocstack 64
    .endprolog

    test rcx, rcx
    jz @@asm_fail
    test r8, r8
    jz @@asm_fail

    mov rsi, rcx
    mov r12, rdx
    mov r13, r8
    mov r14, r9
    xor r15, r15
    mov dword ptr [g_AsmDiag.StageId], 1
    mov dword ptr [g_AsmDiag.RejectId], 0
    mov qword ptr [g_AsmDiag.SourceBase], rcx
    mov qword ptr [g_AsmDiag.SourceEnd], rcx
    add qword ptr [g_AsmDiag.SourceEnd], rdx
    mov qword ptr [g_AsmDiag.OutputBase], r8
    mov qword ptr [g_AsmDiag.OutputCapacity], r9

    mov dword ptr [g_SymbolCount], 0
    mov dword ptr [g_RelocCount], 0

    xor rbx, rbx
@@line_loop:
    cmp rbx, r12
    jae @@pass2_resolve

@@skip_ws:
    cmp rbx, r12
    jae @@pass2_resolve
    mov al, byte ptr [rsi + rbx]
    cmp al, ' '
    je @@inc_ws
    cmp al, 9
    je @@inc_ws
    cmp al, 13
    je @@inc_ws
    cmp al, 10
    je @@inc_ws
    jmp @@line_start
@@inc_ws:
    inc rbx
    jmp @@skip_ws

@@line_start:
    mov al, byte ptr [rsi + rbx]
    cmp al, ';'
    je @@skip_to_eol
    cmp al, '#'
    je @@skip_to_eol

    mov rdi, rbx
@@find_eol:
    cmp rbx, r12
    jae @@got_line
    mov al, byte ptr [rsi + rbx]
    cmp al, 13
    je @@got_line
    cmp al, 10
    je @@got_line
    cmp al, ';'
    je @@got_line
    inc rbx
    jmp @@find_eol
@@got_line:
    mov rcx, rbx
    sub rcx, rdi

@@trim_tail:
    test rcx, rcx
    jz @@skip_to_eol
    mov rax, rsi
    add rax, rdi
    add rax, rcx
    dec rax
    mov al, byte ptr [rax]
    cmp al, ' '
    je @@dec_tail
    cmp al, 9
    je @@dec_tail
    jmp @@parse_stmt
@@dec_tail:
    dec rcx
    jmp @@trim_tail

@@parse_stmt:
    mov rax, rsi
    add rax, rdi
    add rax, rcx
    dec rax
    cmp byte ptr [rax], ':'
    jne @@check_mnemonic
    dec rcx
    test rcx, rcx
    jz @@asm_fail
    lea rcx, [rsi + rdi]
    mov rdx, rbx
    sub rdx, rdi
    dec rdx
    call InternalFnv1a64
    mov rcx, rax
    mov edx, 1
    mov r8d, r15d
    call InternalLookupOrAddSymbol
    test eax, eax
    jz @@asm_fail
    jmp @@skip_to_eol

@@check_mnemonic:
    cmp     rcx, 3
    jne     @@check_ret_mnemonic
    mov     eax, dword ptr [rsi + rdi]
    and     eax, 00FFFFFFh
    or      eax, 00202020h
    cmp     eax, 00706F6Eh
    jne     @@check_ret_mnemonic
    lea     rax, [r15 + 1]
    cmp     rax, r14
    ja      @@asm_fail
    mov     byte ptr [r13 + r15], 90h
    mov     r15, rax
    jmp     @@skip_to_eol

@@check_ret_mnemonic:
    cmp rcx, 3
    jne @@check_call
    mov eax, dword ptr [rsi + rdi]
    and eax, 00FFFFFFh
    or eax, 00202020h
    cmp eax, 00746572h
    jne @@check_call
    mov rcx, r13
    mov rdx, r14
    mov r8, r15
    call RawrEnc_EmitRet
    cmp rax, -1
    je @@asm_fail
    mov r15, rax
    jmp @@skip_to_eol

@@check_call:
    cmp rcx, 6
    jb @@check_mov
    mov eax, dword ptr [rsi + rdi]
    or eax, 20202020h
    cmp eax, 6C6C6163h
    jne @@check_mov
    cmp byte ptr [rsi + rdi + 4], ' '
    jne @@check_mov

    lea r8, [rdi + 5]
    mov r9, rdi
    add r9, rcx
@@trim_call_sym:
    cmp r8, r9
    jae @@asm_fail
    cmp byte ptr [rsi + r8], ' '
    jne @@hash_call_sym
    inc r8
    jmp @@trim_call_sym
@@hash_call_sym:
    lea rcx, [rsi + r8]
    mov rdx, r9
    sub rdx, r8
    call InternalFnv1a64

    mov ecx, dword ptr [g_RelocCount]
    cmp ecx, MAX_RELOCATIONS
    jae @@asm_fail
    imul rdx, rcx, sizeof RELOC_ENTRY
    lea r8, g_RelocTable
    mov qword ptr [r8 + rdx + RELOC_ENTRY.NameHash], rax
    lea eax, [r15d + 1]
    mov dword ptr [r8 + rdx + RELOC_ENTRY.PatchOffset], eax
    lea eax, [r15d + 5]
    mov dword ptr [r8 + rdx + RELOC_ENTRY.NextInstrOffset], eax
    inc dword ptr [g_RelocCount]

    mov rcx, r13
    mov rdx, r14
    mov r8, r15
    xor r9d, r9d
    call RawrEnc_EmitCallRel32
    cmp rax, -1
    je @@asm_fail
    mov r15, rax
    jmp @@skip_to_eol

@@check_mov:
    cmp rcx, 9
    jb @@mov_len_fail
    mov eax, dword ptr [rsi + rdi]
    or eax, 20202020h
    cmp eax, 20766F6Dh
    jne @@check_sub_add_rsp

    mov eax, dword ptr [rsi + rdi + 4]
    and eax, 00FFFFFFh
    or eax, 00202020h
    xor r8d, r8d
    cmp eax, 00786172h
    je @@find_comma
    mov r8d, 1
    cmp eax, 00786372h
    je @@find_comma
    mov r8d, 2
    cmp eax, 00786472h
    je @@find_comma
    mov r8d, 3
    cmp eax, 00786272h
    jne @@mov_reg_fail
@@find_comma:
    mov qword ptr [rsp + 48], r8
    lea r8, [rdi + 7]
    mov r9, rdi
    add r9, rcx
@@comma_scan:
    cmp r8, r9
    jae @@mov_comma_fail
    cmp byte ptr [rsi + r8], ','
    je @@after_comma
    inc r8
    jmp @@comma_scan
@@after_comma:
    inc r8
@@skip_imm_ws:
    cmp r8, r9
    jae @@mov_imm_fail
    cmp byte ptr [rsi + r8], ' '
    jne @@parse_mov_imm
    inc r8
    jmp @@skip_imm_ws
@@parse_mov_imm:
    lea rcx, [rsi + r8]
    mov rdx, r9
    sub rdx, r8
    call InternalParseHexOrDecU64
    mov rcx, r13
    mov rdx, r14
    mov r8, r15
    mov r9, rax
    mov rax, qword ptr [rsp + 48]
    mov dword ptr [rsp + 32], eax
    call RawrEnc_EmitMovRegImm64
    mov dword ptr [g_AsmDiag.EncoderReturn], eax
    cmp rax, -1
    je @@mov_encode_fail
    mov r15, rax
    jmp @@skip_to_eol

@@mov_len_fail:
    mov dword ptr [g_AsmDiag.RejectId], 202
    jmp @@asm_fail
@@mov_reg_fail:
    mov dword ptr [g_AsmDiag.RejectId], 302
    jmp @@asm_fail
@@mov_comma_fail:
    mov dword ptr [g_AsmDiag.RejectId], 303
    jmp @@asm_fail
@@mov_imm_fail:
    mov dword ptr [g_AsmDiag.RejectId], 304
    jmp @@asm_fail
@@mov_encode_fail:
    mov dword ptr [g_AsmDiag.RejectId], 402
    jmp @@asm_fail

@@check_sub_add_rsp:
    cmp rcx, 9
    jb @@asm_fail
    mov eax, dword ptr [rsi + rdi]
    or eax, 20202020h
    mov r8b, 0ECh
    cmp eax, 20627573h
    je @@rsp_imm8
    mov r8b, 0C4h
    cmp eax, 20646461h
    jne @@asm_fail
@@rsp_imm8:
    mov byte ptr [rsp + 48], r8b
    lea r8, [rdi + 7]
    mov r9, rdi
    add r9, rcx
@@find_rsp_comma:
    cmp r8, r9
    jae @@asm_fail
    cmp byte ptr [rsi + r8], ','
    je @@got_rsp_comma
    inc r8
    jmp @@find_rsp_comma
@@got_rsp_comma:
    inc r8
@@skip_rsp_ws:
    cmp r8, r9
    jae @@asm_fail
    cmp byte ptr [rsi + r8], ' '
    jne @@parse_rsp_imm
    inc r8
    jmp @@skip_rsp_ws
@@parse_rsp_imm:
    lea rcx, [rsi + r8]
    mov rdx, r9
    sub rdx, r8
    call InternalParseHexOrDecU64
    lea rcx, [r15 + 4]
    cmp rcx, r14
    ja @@asm_fail
    mov byte ptr [r13 + r15 + 0], 48h
    mov byte ptr [r13 + r15 + 1], 83h
    mov cl, byte ptr [rsp + 48]
    mov byte ptr [r13 + r15 + 2], cl
    mov byte ptr [r13 + r15 + 3], al
    add r15, 4

@@skip_to_eol:
    cmp rbx, r12
    jae @@pass2_resolve
    mov al, byte ptr [rsi + rbx]
    inc rbx
    cmp al, 10
    jne @@skip_to_eol
    jmp @@line_loop

@@pass2_resolve:
    xor ecx, ecx
    mov edx, dword ptr [g_RelocCount]
    lea rsi, g_RelocTable
    lea rdi, g_SymbolTable
@@reloc_loop:
    cmp ecx, edx
    jae @@asm_success
    imul r8, rcx, sizeof RELOC_ENTRY
    mov r9, qword ptr [rsi + r8 + RELOC_ENTRY.NameHash]

    xor eax, eax
    mov r10d, dword ptr [g_SymbolCount]
@@sym_find:
    cmp eax, r10d
    jae @@sym_unresolved        ; symbol not in local table → unresolved external
    imul r11, rax, sizeof SYM_ENTRY
    cmp qword ptr [rdi + r11 + SYM_ENTRY.NameHash], r9
    je @@sym_matched
    inc eax
    jmp @@sym_find
@@sym_matched:
    cmp dword ptr [rdi + r11 + SYM_ENTRY.Defined], 1
    jne @@sym_unresolved        ; symbol exists but not defined → unresolved external

    mov eax, dword ptr [rdi + r11 + SYM_ENTRY.CodeOffset]
    sub eax, dword ptr [rsi + r8 + RELOC_ENTRY.NextInstrOffset]
    mov r10d, dword ptr [rsi + r8 + RELOC_ENTRY.PatchOffset]
    mov dword ptr [r13 + r10], eax
    inc ecx
    jmp @@reloc_loop

@@sym_unresolved:
    ; Unresolved external symbol → leave rel32 = 0 as linker placeholder.
    ; The linker will resolve it during multi-object linking.
    inc ecx
    jmp @@reloc_loop

@@asm_success:
    mov rax, r15
    jmp @@asm_exit
@@asm_fail:
    mov rax, -1
@@asm_exit:
    add rsp, 64
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
RawrNativeAssembleSourceBuffer endp

; ==============================================================================
; RawrCoff_BuildMinimalObject
; RCX = dst buffer, RDX = dst capacity, R8 = ptr to code bytes, R9 = code size
; Returns RAX = total COFF .obj byte size, or 0 on invalid/overflow args.
; ==============================================================================
public RawrCoff_BuildMinimalObject
RawrCoff_BuildMinimalObject proc frame
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    .endprolog

    test rcx, rcx
    jz @@coff_fail
    test r8, r8
    jz @@coff_fail
    test r9, r9
    jz @@coff_fail

    lea rax, [r9 + 64]
    cmp rax, rdx
    ja @@coff_fail

    mov r12, rcx                ; R12 = preserved COFF buffer base (nonvolatile, survives rep stosb)
    mov rdi, r12
    mov rsi, r8

    xor eax, eax
    mov ecx, 60
    rep stosb                   ; clobbers rcx (->0) and rdi (->base+60); r12 preserves base

    mov rdi, r12                ; rdi = COFF buffer base (r12 preserved it across rep stosb)
    mov word ptr [rdi + 0], IMAGE_FILE_MACHINE_AMD64
    mov word ptr [rdi + 2], 1
    xor eax, eax
    mov dword ptr [rdi + 8], eax        ; PointerToSymbolTable = 0 (no symbol table)
    mov dword ptr [rdi + 12], eax       ; NumberOfSymbols = 0

    mov dword ptr [rdi + 20], 7865742Eh
    mov byte ptr [rdi + 24], 74h
    mov dword ptr [rdi + 36], r9d
    mov dword ptr [rdi + 40], 60
    mov eax, (IMAGE_SCN_CNT_CODE or IMAGE_SCN_MEM_EXECUTE or IMAGE_SCN_MEM_READ)
    mov dword ptr [rdi + 56], eax

    lea rdi, [rdi + 60]
    mov rcx, r9
    rep movsb

    lea rax, [r9 + 60]
    jmp @@coff_exit

@@coff_fail:
    xor eax, eax
@@coff_exit:
    pop r12
    pop rdi
    pop rsi
    ret
RawrCoff_BuildMinimalObject endp

; ==============================================================================
; RawrPe_BuildExe64
; RCX = dst PE32+ buffer, RDX = dst capacity, R8 = ptr to code bytes, R9 = code size
; Returns RAX = total PE32+ .exe byte size, or 0 on invalid/overflow args.
; ==============================================================================
public RawrPe_BuildExe64
RawrPe_BuildExe64 proc frame
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    .endprolog

    test rcx, rcx
    jz @@pe_fail
    test r8, r8
    jz @@pe_fail
    test r9, r9
    jz @@pe_fail

    lea rbx, [r9 + 511]
    and rbx, -512
    lea rax, [rbx + 512]
    cmp rax, rdx
    ja @@pe_fail

    mov rdi, rcx
    mov rsi, r8

    ; Zero-fill dst buffer. rep stosb modifies rdi; restore it after via sub.
    mov rcx, rax
    xor eax, eax
    rep stosb
    lea rax, [rbx + 512]      ; recompute total size (rax was zeroed by xor)
    sub rdi, rax              ; rdi = output buffer base again

    mov word ptr [rdi + 0], 5A4Dh
    mov dword ptr [rdi + 60], 80h

    mov dword ptr [rdi + 80h], 00004550h
    mov word ptr [rdi + 84h], IMAGE_FILE_MACHINE_AMD64
    mov word ptr [rdi + 86h], 1
    mov word ptr [rdi + 94h], 0F0h
    mov word ptr [rdi + 96h], (IMAGE_FILE_EXECUTABLE_IMAGE or IMAGE_FILE_LARGE_ADDRESS_AWARE)

    mov word ptr [rdi + 98h], 020Bh
    mov dword ptr [rdi + 9Ch], ebx
    mov dword ptr [rdi + 0A8h], 1000h
    mov dword ptr [rdi + 0ACh], 1000h
    mov rax, 140000000h
    mov qword ptr [rdi + 0B0h], rax
    mov dword ptr [rdi + 0B8h], 1000h
    mov dword ptr [rdi + 0BCh], 200h
    mov word ptr [rdi + 0C0h], 6
    mov word ptr [rdi + 0C8h], 6

    lea eax, [r9d + 4095]
    and eax, -4096
    add eax, 1000h
    mov dword ptr [rdi + 0D0h], eax
    mov dword ptr [rdi + 0D4h], 200h
    mov word ptr [rdi + 0DCh], IMAGE_SUBSYSTEM_WINDOWS_CUI

    mov rax, 100000h
    mov qword ptr [rdi + 0E0h], rax
    mov qword ptr [rdi + 0E8h], 1000h
    mov qword ptr [rdi + 0F0h], rax
    mov qword ptr [rdi + 0F8h], 1000h
    mov dword ptr [rdi + 104h], 16

    mov dword ptr [rdi + 188h], 7865742Eh
    mov byte ptr [rdi + 18Ch], 74h
    mov dword ptr [rdi + 190h], r9d
    mov dword ptr [rdi + 194h], 1000h
    mov dword ptr [rdi + 198h], ebx
    mov dword ptr [rdi + 19Ch], 200h
    mov dword ptr [rdi + 1ACh], (IMAGE_SCN_CNT_CODE or IMAGE_SCN_MEM_EXECUTE or IMAGE_SCN_MEM_READ)

    lea rdi, [rdi + 200h]
    mov rcx, r9
    rep movsb

    lea rax, [rbx + 512]
    jmp @@pe_exit

@@pe_fail:
    xor eax, eax
@@pe_exit:
    pop rdi
    pop rsi
    pop rbx
    ret
RawrPe_BuildExe64 endp

; ==============================================================================
; RawrNativeLinkMultiObjectToPe64
; RCX = ptr to array of code-buffer pointers
; RDX = ptr to array of code-buffer byte sizes
; R8D = object count (1..16)
; R9  = dst PE32+ output buffer
; [rsp + 40] = dst PE32+ capacity
; Returns RAX = emitted PE32+ byte size, or 0 on failure.
; ==============================================================================
public RawrNativeLinkMultiObjectToPe64
RawrNativeLinkMultiObjectToPe64 proc frame
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    push    r14
    .pushreg r14
    push    r15
    .pushreg r15
    sub     rsp, 4160                     ; 7 pushes + alignment: (8-56-4160) mod 16 = 0 before CALL
    .allocstack 4160
    .endprolog

    ; ---- Validate inputs ----------------------------------------------------
    test    rcx, rcx
    jz      @@validate_fail_1
    test    rdx, rdx
    jz      @@validate_fail_2
    test    r8d, r8d
    jz      @@validate_fail_3
    cmp     r8d, MAX_OBJ_MODULES
    ja      @@validate_fail_4
    test    r9, r9
    jz      @@validate_fail_5

    ; Save ABI parameters
    mov     r12, rcx                    ; r12 = source text pointer array
    mov     r13, rdx                    ; r13 = source text length array
    mov     r14d, r8d                   ; r14d = object count
    mov     r15, r9                     ; r15 = dst PE buffer
    mov     dword ptr [g_GlobalSymbolCount], 0
    mov     dword ptr [g_RelocCount], 0
    mov     rax, qword ptr [rsp + 4256] ; rax = dst Pe capacity (5th stack arg)
    mov     qword ptr [g_LinkPeCapacity], rax
    mov     dword ptr [g_LinkErrorCode], 0     ; reset error code
    mov     qword ptr [rsp], 0                 ; cumulative merged-code size

    jmp     @@proceed

@@validate_fail_1:
    mov     dword ptr [g_LinkErrorCode], 1
    jmp     @@link_fail
@@validate_fail_2:
    mov     dword ptr [g_LinkErrorCode], 1
    jmp     @@link_fail
@@validate_fail_3:
    mov     dword ptr [g_LinkErrorCode], 1
    jmp     @@link_fail
@@validate_fail_4:
    mov     dword ptr [g_LinkErrorCode], 1
    jmp     @@link_fail
@@validate_fail_5:
    mov     dword ptr [g_LinkErrorCode], 1
    jmp     @@link_fail

@@asm_fail:
    mov     dword ptr [g_LinkErrorCode], 2
    jmp     @@link_fail

@@proceed:

    ; ---- Phase 1: Assemble each object and save symbol/relocation tables ----
    xor     rbx, rbx                    ; rbx = object index
    xor     rsi, rsi                    ; rsi = merged base offset
@@assemble_loop:
    cmp     rbx, r14
    jae     @@build_global_table
    mov     rsi, qword ptr [rsp]       ; restore cumulative offset after copies

    mov     rax, qword ptr [r12 + rbx*8]
    mov     rcx, rax                    ; RCX = source text
    mov     rdx, qword ptr [r13 + rbx*8]  ; RDX = source text length
    lea     r8, g_LinkScratchCode       ; R8 = scratch code buffer
    mov     r9, 65536                   ; R9 = scratch capacity
    call    RawrNativeAssembleSourceBuffer
    test    rax, rax
    jle     @@asm_fail
    ; assembly succeeded; keep invocation error state clear

    lea     r11, g_ObjCodeSize
    mov     qword ptr [r11 + rbx*8], rax    ; save code size
    lea     r11, g_ObjBaseOffset
    mov     qword ptr [r11 + rbx*8], rsi    ; save base offset
    add     rsi, rax                              ; advance merged base offset
    cmp     rsi, 65536
    ja      @@asm_fail
    mov     qword ptr [rsp], rsi

    ; Copy this object's assembled code to merged buffer at correct offset
    mov     rcx, rax                    ; rcx = byte count to copy
    lea     rsi, g_LinkScratchCode      ; rsi = source code
    lea     rdi, g_LinkMergedCode       ; rdi = dest base
    mov     rax, qword ptr [r11 + rbx*8] ; rax = objBaseOffset for this object
    add     rdi, rax                    ; rdi = dest at objBaseOffset
    rep     movsb                       ; copy code to merged buffer

    lea     r11, g_SymbolCount
    mov     eax, dword ptr [r11]
    lea     r11, g_ObjSymbolCount
    mov     dword ptr [r11 + rbx*4], eax   ; save symbol count

    mov     rax, rbx
    imul    rax, 1024
    lea     rsi, g_SymbolTable
    lea     r11, g_ObjSymbolTable
    lea     rdi, [r11 + rax]
    mov     rcx, 1024
    rep     movsb                             ; copy symbol table

    mov     eax, dword ptr [g_RelocCount]
    lea     r11, g_ObjRelocCount
    mov     dword ptr [r11 + rbx*4], eax    ; save relocation count

    mov     rax, rbx
    imul    rax, 1024
    lea     rsi, g_RelocTable
    lea     r11, g_ObjRelocTable
    lea     rdi, [r11 + rax]
    mov     rcx, 1024
    rep     movsb                             ; copy relocation table

    inc     rbx
    jmp     @@assemble_loop

    ; ---- Phase 2: Build global symbol table from all defined symbols --------
@@build_global_table:
    xor     rbx, rbx                    ; rbx = object index
    xor     rsi, rsi                    ; rsi = global symbol count
@@global_scan_obj:
    cmp     rbx, r14
    jae     @@apply_relocations

    lea     r11, g_ObjSymbolCount
    mov     eax, dword ptr [r11 + rbx*4]
    test    eax, eax
    jz      @@global_next_obj
    mov     r13d, eax                   ; r13d = symbol count for this object

    mov     rax, rbx
    imul    rax, 1024
    lea     r11, g_ObjSymbolTable
    lea     r12, [r11 + rax]            ; r12 = this object's symbol table base

    xor     rdi, rdi                    ; rdi = symbol index within object
@@global_scan_sym:
    cmp     rdi, r13
    jae     @@global_next_obj

    mov     rax, rdi
    imul    rax, 16
    add     rax, r12                    ; rax = &this symbol entry
    cmp     dword ptr [rax + 12], 1     ; SYM_ENTRY.Defined (offset 12)
    jne     @@global_sym_skip

    ; Get symbol hash into rcx
    mov     rcx, qword ptr [rax]        ; SYM_ENTRY.NameHash (offset 0)
    mov     r8d, dword ptr [rax + 8]    ; r8d = symbol's CodeOffset within object

    ; Check for duplicate in global table
    xor     r9, r9                      ; r9 = global scan index
    mov     r10d, dword ptr [g_GlobalSymbolCount]
@@global_dup_scan:
    cmp     r9, r10
    jae     @@global_dup_add
    lea     r11, g_GlobalSymbolTable
    mov     rax, r9
    imul    rax, 16
    add     rax, r11
    cmp     qword ptr [rax], rcx
    je      @@global_dup_fail
    inc     r9
    jmp     @@global_dup_scan

@@global_dup_fail:
    mov     dword ptr [g_LinkErrorCode], 3
    jmp     @@link_fail

@@global_dup_add:
    ; Add to global table: NameHash + (objBase + CodeOffset)
    lea     r11, g_GlobalSymbolTable
    mov     rax, rsi
    imul    rax, 16
    add     rax, r11
    mov     qword ptr [rax], rcx        ; NameHash
    lea     r11, g_ObjBaseOffset
    mov     rcx, qword ptr [r11 + rbx*8]
    add     rcx, r8                     ; rcx = objBase + CodeOffset
    mov     dword ptr [rax + 8], ecx    ; CodeOffset
    mov     dword ptr [rax + 12], 1     ; Defined
    inc     rsi                         ; increment global symbol count
    mov     dword ptr [g_GlobalSymbolCount], esi

@@global_sym_skip:
    inc     rdi
    jmp     @@global_scan_sym

@@global_next_obj:
    inc     rbx
    jmp     @@global_scan_obj

    ; ---- Phase 3: Apply all relocations using global symbol table -----------
@@apply_relocations:
    xor     rbx, rbx                    ; rbx = object index
@@reloc_scan_obj:
    cmp     rbx, r14
    jae     @@merge_code

    lea     r11, g_ObjRelocCount
    mov     eax, dword ptr [r11 + rbx*4]
    test    eax, eax
    jz      @@reloc_next_obj
    mov     r13d, eax                   ; r13d = relocation count for this object

    mov     rax, rbx
    imul    rax, 1024
    lea     r11, g_ObjRelocTable
    lea     r12, [r11 + rax]            ; r12 = this object's relocation table base

    xor     rdi, rdi                    ; rdi = relocation index within object
@@reloc_scan_rel:
    cmp     rdi, r13
    jae     @@reloc_next_obj

    mov     rax, rdi
    imul    rax, 16
    add     rax, r12                    ; rax = &this relocation entry

    ; Get symbol hash from relocation entry (offset 0)
    mov     rcx, qword ptr [rax]

    ; Look up symbol in global table
    xor     r9, r9                      ; r9 = global scan index
    mov     r10d, dword ptr [g_GlobalSymbolCount]
@@reloc_lookup_scan:
    cmp     r9, r10
    jae     @@reloc_lookup_fail
    lea     r11, g_GlobalSymbolTable
    mov     rax, r9
    imul    rax, 16
    add     rax, r11
    cmp     qword ptr [rax], rcx
    je      @@reloc_lookup_found
    inc     r9
    jmp     @@reloc_lookup_scan

@@reloc_lookup_found:
    ; rax = &global symbol entry
    ; Get target address = global symbol CodeOffset (offset 8)
    mov     r8d, dword ptr [rax + 8]    ; r8d = target address in merged buffer

    ; Get next instruction address = objBase + relocation.NextInstrOffset (offset 8 in RELOC_ENTRY)
    ; rax was reused for global table lookup. Recompute relocation entry address.
    mov     rax, rdi
    imul    rax, 16
    add     rax, r12                    ; rax = &this relocation entry again
    mov     r9d, dword ptr [rax + 12]   ; r9d = NextInstrOffset (offset 12)
    lea     r11, g_ObjBaseOffset
    mov     rax, qword ptr [r11 + rbx*8]
    add     r9d, eax                    ; r9d = next instruction address in merged buffer

    ; Compute rel32 = target - nextInstr
    mov     eax, r8d
    sub     eax, r9d                    ; eax = rel32 displacement
    mov     r10d, eax                   ; preserve displacement across entry lookup

    ; Get patch offset from relocation entry (offset 4)
    mov     rax, rdi
    imul    rax, 16
    add     rax, r12
    mov     r9d, dword ptr [rax + 8]    ; r9d = PatchOffset (offset 8)

    ; Write rel32 to this object's region in the merged code.
    lea     r11, g_ObjBaseOffset
    mov     rax, qword ptr [r11 + rbx*8]
    add     rax, r9
    lea     r11, g_LinkMergedCode
    mov     dword ptr [r11 + rax], r10d

    inc     rdi
    jmp     @@reloc_scan_rel

@@reloc_lookup_fail:
    mov     dword ptr [g_LinkErrorCode], 4
    jmp     @@link_fail                 ; unresolved symbol reference

@@reloc_next_obj:
    inc     rbx
    jmp     @@reloc_scan_obj

    ; ---- Phase 4: Code already copied to g_LinkMergedCode in Phase 1 --------
@@merge_code:
    jmp     @@build_pe                  ; Phase 1 already placed each object's code

    ; ---- Phase 5: Build PE32+ from merged code ------------------------------
@@build_pe:
    ; Compute total merged code size
    xor     rax, rax
    xor     rdx, rdx
@@sum_loop:
    cmp     rax, r14
    jae     @@call_pe
    lea     r11, g_ObjCodeSize
    add     rdx, qword ptr [r11 + rax*8]
    inc     rax
    jmp     @@sum_loop

@@call_pe:
    mov     rcx, r15                    ; RCX = dst PE buffer
    mov     r10, rdx                    ; R10 = total merged code size (saved from sum loop)
    mov     rdx, qword ptr [g_LinkPeCapacity] ; RDX = caller capacity
    lea     r8, g_LinkMergedCode        ; R8 = merged code buffer
    mov     r9, r10                     ; R9 = total merged code size
    call    RawrPe_BuildExe64
    test    rax, rax
    jz      @@pe_fail
    jmp     @@link_done

@@pe_fail:
    mov     dword ptr [g_LinkErrorCode], 5
    jmp     @@link_fail

@@link_fail:
    xor     eax, eax
@@link_done:
    add     rsp, 4160
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
RawrNativeLinkMultiObjectToPe64 endp

; ==============================================================================
; B288_AssembleAndBuildPe64 - Unified entry point for IDE compiler panel
;   RCX = srcText (pointer to assembly source text)
;   RDX = srcLen  (source byte length)
;   R8  = dstPeBuffer (caller-provided output buffer)
;   R9  = dstPeCapacity (capacity of dst buffer in bytes)
; Returns RAX = total PE32+ byte size (>0 on success), or 0 on failure.
;
; Pipeline: RawrNativeAssembleSourceBuffer -> RawrCoff_BuildMinimalObject ->
;           RawrPe_BuildExe64
; ==============================================================================
PUBLIC B288_AssembleAndBuildPe64
B288_AssembleAndBuildPe64 PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    push    r14
    .pushreg r14
    push    r15
    .pushreg r15
    sub     rsp, 32                   ; 32-byte shadow space (RSP already 16-aligned after the 7 pushes)
    .allocstack 32
    .endprolog

    mov     r12, rcx                  ; R12 = srcText
    mov     r13, rdx                  ; R13 = srcLen
    mov     r14, r8                   ; R14 = dstPeBuffer (preserved)
    mov     r15, r9                   ; R15 = dstPeCapacity (preserved)
    xor     rbx, rbx                  ; hHeap = NULL
    xor     rsi, rsi                  ; pHeapScratch = NULL
    xor     rdi, rdi                  ; return = 0 on failure

    ; Validate arguments
    test    r12, r12
    jz      @B288_cleanup
    test    r13, r13
    jz      @B288_cleanup
    test    r14, r14
    jz      @B288_cleanup
    test    r15, r15
    jz      @B288_cleanup

    ; Allocate 128 KiB heap scratch: [0..65535]=codeBuf, [65536..131071]=coffBuf
    call    GetProcessHeap
    test    rax, rax
    jz      @B288_cleanup
    mov     rbx, rax

    mov     rcx, rbx
    mov     edx, 00000008h            ; HEAP_ZERO_MEMORY
    mov     r8,  131072               ; 128 KiB capacity
    call    HeapAlloc
    test    rax, rax
    jz      @B288_cleanup
    mov     rsi, rax                  ; RSI = pHeapScratch

    ; Step 1: RawrNativeAssembleSourceBuffer(RCX=srcText, RDX=srcLen, R8=codeBuf, R9=65536) -> RAX=codeBytes
    mov     rcx, r12
    mov     rdx, r13
    mov     r8,  rsi
    mov     r9,  65536
    call    RawrNativeAssembleSourceBuffer
    test    rax, rax
    jle     @B288_cleanup
    cmp     rax, 65536
    ja      @B288_cleanup
    mov     r12, rax                  ; R12 = emitted machine code byte count

    ; Step 2: Build COFF .obj from machine code (heap scratch, not stack)
    lea     rcx, [rsi + 65536]        ; RCX = COFF output buffer (heap)
    mov     rdx, 65536                ; RDX = COFF capacity
    mov     r8,  rsi                  ; R8 = code bytes ptr (heap)
    mov     r9,  r12                  ; R9 = code size (codeBytes in r12)
    call    RawrCoff_BuildMinimalObject
    test    rax, rax
    jz      @B288_fail                ; RAX = 0 means failure

    ; Step 3: Build PE32+ .exe from raw machine code (heap codeBuf, not COFF buffer)
    mov     rcx, r14                  ; RCX = dstPeBuffer (preserved)
    mov     rdx, r15                  ; RDX = dstPeCapacity (preserved)
    mov     r8,  rsi                  ; R8 = raw machine code (heap codeBuf)
    mov     r9,  r12                  ; R9 = codeBytes (in r12)
    call    RawrPe_BuildExe64
    test    rax, rax
    jz      @B288_fail                ; RAX = 0 means failure
    mov     rdi, rax                  ; RDI = peBytes
    jmp     @B288_done

@B288_cleanup:
    xor     eax, eax                  ; failure return
    jmp     @B288_done

@B288_fail:
    xor     eax, eax
    jmp     @B288_done

@B288_done:
    test    rsi, rsi
    jz      @B288_ret
    mov     rcx, rbx                  ; hHeap
    xor     edx, edx                  ; dwFlags = 0
    mov     r8,  rsi                  ; lpMem = pHeapScratch
    call    HeapFree

@B288_ret:
    mov     rax, rdi                  ; return PE byte count (rdi=0 on failure, peBytes on success)
    add     rsp, 32                   ; match prologue sub rsp, 32 / .allocstack 32
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
B288_AssembleAndBuildPe64 ENDP

end

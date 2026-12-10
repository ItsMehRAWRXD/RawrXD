; RawrCoff_BuildMinimalObject.asm — Minimal COFF object writer
; x64 MASM / ML64 compatible, no external dependencies
; FIX: Buffer pointer preserved in R12 (no stack read of return address)
; Signature (__fastcall):
;   RCX = dst COFF output buffer
;   RDX = dst buffer capacity (bytes, must be >= code_size + 60)
;   R8  = src machine code ptr
;   R9  = code_size (bytes)
; Returns: RAX = total COFF object size in bytes, or 0 if capacity insufficient

option casemap:none

.code

RawrCoff_BuildMinimalObject PROC
    push    rsi
    push    rdi
    push    r12

    ; Verify dst_capacity >= code_size + 60 (overflow-safe check)
    lea     rax, [r9 + 60]
    cmp     rax, r9                 ; Check unsigned wrap-around
    jb      @@err_cap
    cmp     rdx, rax
    jb      @@err_cap

    mov     r12, rcx                ; R12 = immutable base pointer of COFF buffer
    mov     rsi, r8                 ; RSI = source machine code pointer

    ; Zero-initialize 60-byte header block (20B File Header + 40B Section Header)
    mov     rdi, r12
    xor     eax, eax
    mov     ecx, 15                 ; 15 dwords = 60 bytes
    rep     stosd

    ; Populate IMAGE_FILE_HEADER at [R12 + 0..19]
    mov     word ptr  [r12 + 0], 8664h  ; Machine = IMAGE_FILE_MACHINE_AMD64
    mov     word ptr  [r12 + 2], 1      ; NumberOfSections = 1
    mov     dword ptr [r12 + 8], 0      ; PointerToSymbolTable = 0
    mov     dword ptr [r12 + 12], 0     ; NumberOfSymbols = 0
    mov     word ptr  [r12 + 16], 0     ; SizeOfOptionalHeader = 0
    mov     word ptr  [r12 + 18], 0     ; Characteristics = 0

    ; Populate IMAGE_SECTION_HEADER ".text" at [R12 + 20..59]
    mov     dword ptr [r12 + 20], 7865742Eh ; ".tex"
    mov     byte ptr  [r12 + 24], 74h       ; "t"
    mov     dword ptr [r12 + 36], r9d       ; SizeOfRawData = code_size
    mov     dword ptr [r12 + 40], 60        ; PointerToRawData = 60
    mov     dword ptr [r12 + 56], 60500020h ; CNT_CODE | MEM_EXECUTE | MEM_READ | ALIGN_16BYTES

    ; Copy raw machine code payload to [R12 + 60]
    lea     rdi, [r12 + 60]
    mov     rcx, r9
    rep     movsb

    lea     rax, [r9 + 60]          ; Return total COFF .obj byte size
    jmp     @@done

@@err_cap:
    xor     eax, eax

@@done:
    pop     r12
    pop     rdi
    pop     rsi
    ret
RawrCoff_BuildMinimalObject ENDP

END
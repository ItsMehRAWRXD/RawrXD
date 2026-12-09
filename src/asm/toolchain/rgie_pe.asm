; ==============================================================================
; rgie_pe.asm
; PE32+ executable writer for RawrXD native compiler pipeline
; Emits a valid Windows x64 PE32+ executable image from machine code
; ==============================================================================

OPTION CASEMAP:NONE
OPTION DOTNAME

; [B17.02 deduplicated — canonical PUBLIC in rawr_native_toolchain_unified.asm]

.code

;------------------------------------------------------------------------------
; RawrPe_BuildExe64
; Emits a valid Windows x64 PE32+ executable image (1024-byte aligned)
; RCX = dst PE buffer
; RDX = dst buffer capacity (must be >= 1024 bytes)
; R8  = src machine code ptr
; R9  = code_size (must be 1..512 bytes)
; Returns: RAX = total PE file size (1024 bytes), or 0 on error
;------------------------------------------------------------------------------
RawrPe_BuildExe64 PROC FRAME
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    .endprolog

    ; Validate buffer capacity and code size bounds
    cmp     rdx, 1024
    jb      @@err
    test    r9, r9
    jz      @@err
    cmp     r9, 512
    ja      @@err

    mov     r12, rcx                ; R12 = immutable PE output base pointer
    mov     rsi, r8                 ; RSI = source machine code pointer

    ; Zero-fill 1024 bytes (512B headers + 512B .text file alignment)
    mov     rdi, r12
    xor     eax, eax
    mov     ecx, 256                ; 256 dwords = 1024 bytes
    rep     stosd

    ; 1. DOS Header (offset 0x00)
    mov     word ptr  [r12 + 00h], 5A4Dh        ; "MZ"
    mov     dword ptr [r12 + 3Ch], 80h          ; e_lfanew = 0x80

    ; 2. PE Signature & COFF File Header (offset 0x80)
    mov     dword ptr [r12 + 80h], 00004550h    ; "PE\0\0"
    mov     word ptr  [r12 + 84h], 8664h        ; Machine = AMD64
    mov     word ptr  [r12 + 86h], 1            ; NumberOfSections = 1
    mov     dword ptr [r12 + 88h], 0            ; TimeDateStamp = 0
    mov     dword ptr [r12 + 8Ch], 0            ; PointerToSymbolTable = 0
    mov     dword ptr [r12 + 90h], 0            ; NumberOfSymbols = 0
    mov     word ptr  [r12 + 94h], 0F0h         ; SizeOfOptionalHeader = 240 (0xF0)
    mov     word ptr  [r12 + 96h], 0022h        ; EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    ; 3. Optional Header PE32+ (offset 0x98 .. 0x187)
    mov     word ptr  [r12 + 98h], 020Bh        ; Magic = PE32+ (0x20B)
    mov     byte ptr  [r12 + 9Ah], 1            ; MajorLinkerVersion = 1
    mov     byte ptr  [r12 + 9Bh], 0            ; MinorLinkerVersion = 0
    mov     dword ptr [r12 + 9Ch], r9d          ; SizeOfCode = code_size
    mov     dword ptr [r12 + 0A0h], 0           ; SizeOfInitializedData = 0
    mov     dword ptr [r12 + 0A4h], 0           ; SizeOfUninitializedData = 0
    mov     dword ptr [r12 + 0A8h], 1000h       ; AddressOfEntryPoint = 0x1000
    mov     dword ptr [r12 + 0ACh], 1000h       ; BaseOfCode = 0x1000
    mov     rax, 0140000000h                    ; ImageBase = 0x140000000
    mov     qword ptr [r12 + 0B0h], rax
    mov     dword ptr [r12 + 0B8h], 1000h       ; SectionAlignment = 0x1000
    mov     dword ptr [r12 + 0BCh], 200h        ; FileAlignment = 0x200 (512)
    mov     word ptr  [r12 + 0C0h], 6           ; MajorOperatingSystemVersion = 6
    mov     word ptr  [r12 + 0C2h], 0           ; MinorOperatingSystemVersion = 0
    mov     word ptr  [r12 + 0C4h], 0           ; MajorImageVersion = 0
    mov     word ptr  [r12 + 0C6h], 0           ; MinorImageVersion = 0
    mov     word ptr  [r12 + 0C8h], 6           ; MajorSubsystemVersion = 6
    mov     word ptr  [r12 + 0CAh], 0           ; MinorSubsystemVersion = 0
    mov     dword ptr [r12 + 0CCh], 0           ; Win32VersionValue = 0
    mov     dword ptr [r12 + 0D0h], 2000h       ; SizeOfImage = 0x2000
    mov     dword ptr [r12 + 0D4h], 200h        ; SizeOfHeaders = 0x200
    mov     dword ptr [r12 + 0D8h], 0           ; CheckSum = 0
    mov     word ptr  [r12 + 0DCh], 3           ; Subsystem = IMAGE_SUBSYSTEM_WINDOWS_CUI
    mov     word ptr  [r12 + 0DEh], 8160h       ; DllCharacteristics
    mov     qword ptr [r12 + 0E0h], 100000h     ; SizeOfStackReserve = 0x100000
    mov     qword ptr [r12 + 0E8h], 1000h       ; SizeOfStackCommit = 0x1000
    mov     qword ptr [r12 + 0F0h], 100000h     ; SizeOfHeapReserve = 0x100000
    mov     qword ptr [r12 + 0F8h], 1000h       ; SizeOfHeapCommit = 0x1000
    mov     dword ptr [r12 + 100h], 0           ; LoaderFlags = 0
    mov     dword ptr [r12 + 104h], 10h         ; NumberOfRvaAndSizes = 16
    ; Data directories at 0x108 - already zeroed by rep stosd

    ; 4. Section Header ".text" (offset 0x188 .. 0x1AF)
    mov     dword ptr [r12 + 188h], 7865742Eh   ; ".tex"
    mov     byte ptr  [r12 + 18Ch], 74h         ; "t"
    mov     dword ptr [r12 + 190h], r9d         ; VirtualSize = code_size
    mov     dword ptr [r12 + 194h], 1000h       ; VirtualAddress = 0x1000
    mov     dword ptr [r12 + 198h], 200h        ; SizeOfRawData = 0x200
    mov     dword ptr [r12 + 19Ch], 200h        ; PointerToRawData = 0x200
    mov     dword ptr [r12 + 1A0h], 0           ; PointerToRelocations = 0
    mov     dword ptr [r12 + 1A4h], 0           ; PointerToLinenumbers = 0
    mov     word ptr  [r12 + 1A8h], 0           ; NumberOfRelocations = 0
    mov     word ptr  [r12 + 1AAh], 0           ; NumberOfLinenumbers = 0
    mov     dword ptr [r12 + 1ACh], 60000020h   ; CNT_CODE | MEM_EXECUTE | MEM_READ

    ; 5. Copy machine code at file offset 0x200 (512)
    lea     rdi, [r12 + 200h]
    mov     rcx, r9
    rep     movsb

    mov     rax, 1024
    jmp     @@done

@@err:
    xor     eax, eax

@@done:
    pop     r12
    pop     rdi
    pop     rsi
    ret
RawrPe_BuildExe64 ENDP

END

; ==============================================================================
; genesis_skill_ramf.asm — Persistent skill storage (RAMF-style)
; Pure x64 MASM | Zero-CRT | No imports | Windows x64 ABI
;
; Saves and restores the complete skill registry buffer to/from disk using a
; simple, self-validating container format:
;
;   Offset  Size  Field
;   0       8     Magic: "GENESISK" (8 bytes, no NUL)
;   8       4     Version: 1 (DWORD)
;   12      4     Skill count: number of non-empty entries (DWORD)
;   16      4     Reserved (must be 0)
;   20      4     Entry size: SKILL_ENTRY_SIZE (128)
;   24      4     Max skills: MAX_SKILLS (256)
;   28      4     Reserved padding
;   32      ...   Registry buffer: MAX_SKILLS * SKILL_ENTRY_SIZE bytes
;
; The entire registry buffer is persisted as a fixed-size blob. Empty slots
; are zero-filled. On load, the buffer is overwritten in-place (all-or-nothing).
;
; Convention: SkillSave/SkillLoad expect R10 = pRegistry? No — they take it
; in RCX like all other public APIs here.
; ==============================================================================

OPTION CASEMAP:NONE

PUBLIC SkillSave
PUBLIC SkillLoad

INCLUDE genesis_g19.inc

MAX_SKILLS      EQU 256
SKILL_ENTRY_SIZE EQU 128
SKILL_BUFFER_SIZE EQU (MAX_SKILLS * SKILL_ENTRY_SIZE)
SKILL_HEADER_SIZE EQU 32

; "GENESISK" stored as two DWORDs: low = "GENE"(47454E47h), high = "SISK"(4B534953h)
SKILL_MAGIC_LO  EQU 47454E47h
SKILL_MAGIC_HI  EQU 4B534953h

SKILL_FILE_VERSION EQU 1

.code

; ------------------------------------------------------------------------------
; SkillSave
; RCX = pRegistry (registry buffer, SKILL_BUFFER_SIZE bytes)
; RDX = pPathW (NUL-terminated wide-char output path)
; RAX = 1 saved OK, 0 error
; ------------------------------------------------------------------------------

SkillSave PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    r12
    .pushreg r12
    sub     rsp, 88h
    .allocstack 88h
    .endprolog

    mov     rbx, rcx                 ; rbx = pRegistry
    mov     rsi, rdx                 ; rsi = pPathW
    test    rbx, rbx
    jz      sk_fail
    test    rsi, rsi
    jz      sk_fail

    ; ------------------------------------------------------------------
    ; Count non-empty skills
    ; ------------------------------------------------------------------
    xor     r12d, r12d               ; r12d = skill_count
    xor     r9d, r9d                 ; r9d = index

sk_count:
    cmp     r9d, MAX_SKILLS
    jae     sk_count_done
    mov     rax, r9
    imul    rax, SKILL_ENTRY_SIZE
    add     rax, rbx
    cmp     BYTE PTR [rax], 0
    je      sk_count_next
    inc     r12d
sk_count_next:
    inc     r9d
    jmp     sk_count

sk_count_done:
    mov     DWORD PTR [rsp + 40h], r12d ; save skill_count

    ; ------------------------------------------------------------------
    ; Build header on stack at [rsp+00h..1Fh] (32 bytes, shadow space)
    ;   +00  QWORD magic  ("GENESISK")
    ;   +08  DWORD version
    ;   +0C  DWORD skill_count
    ;   +10  DWORD reserved
    ;   +14  DWORD entry_size
    ;   +18  DWORD max_skills
    ;   +1C  DWORD reserved2
    ; ------------------------------------------------------------------
    mov     eax, SKILL_MAGIC_HI
    shl     rax, 32
    mov     edx, SKILL_MAGIC_LO
    or      rax, rdx
    mov     QWORD PTR [rsp + 50h], rax   ; magic
    mov     DWORD PTR [rsp + 58h], SKILL_FILE_VERSION
    mov     eax, DWORD PTR [rsp + 40h]
    mov     DWORD PTR [rsp + 5Ch], eax   ; skill_count
    mov     DWORD PTR [rsp + 60h], 0     ; reserved
    mov     DWORD PTR [rsp + 64h], SKILL_ENTRY_SIZE
    mov     DWORD PTR [rsp + 68h], MAX_SKILLS
    mov     DWORD PTR [rsp + 6Ch], 0     ; reserved2

    ; ------------------------------------------------------------------
    ; Create output file
    ; ------------------------------------------------------------------
    mov     rcx, rsi                 ; lpFileName
    mov     edx, GENERIC_WRITE
    mov     r8d, FILE_SHARE_READ
    xor     r9d, r9d
    mov     QWORD PTR [rsp + 20h], CREATE_ALWAYS   ; dwCreationDisposition
    mov     QWORD PTR [rsp + 28h], FILE_ATTRIBUTE_NORMAL ; dwFlagsAndAttributes
    mov     QWORD PTR [rsp + 30h], 0               ; hTemplateFile
    call    CreateFileW
    cmp     rax, INVALID_HANDLE_VALUE
    je      sk_fail
    mov     QWORD PTR [rsp + 48h], rax         ; hFile

    ; ------------------------------------------------------------------
    ; Write header (32 bytes)
    ; ------------------------------------------------------------------
    mov     rcx, [rsp + 48h]         ; hFile
    lea     rdx, [rsp + 50h]         ; lpBuffer = header
    mov     r8, SKILL_HEADER_SIZE    ; nNumberOfBytesToWrite
    mov     QWORD PTR [rsp + 20h], 0 ; lpOverlapped = NULL
    lea     r9, [rsp + 70h]          ; lpNumberOfBytesWritten
    mov     QWORD PTR [rsp + 70h], 0 ; storage for bytes written
    call    WriteFile
    test    eax, eax
    jz      sk_close_fail

    ; ------------------------------------------------------------------
    ; Write registry buffer (SKILL_BUFFER_SIZE bytes)
    ; ------------------------------------------------------------------
    mov     rcx, [rsp + 48h]         ; hFile
    mov     rdx, rbx                 ; lpBuffer = pRegistry
    mov     r8, SKILL_BUFFER_SIZE    ; nNumberOfBytesToWrite
    mov     QWORD PTR [rsp + 20h], 0 ; lpOverlapped = NULL
    lea     r9, [rsp + 70h]          ; lpNumberOfBytesWritten
    mov     QWORD PTR [rsp + 70h], 0 ; storage for bytes written
    call    WriteFile
    test    eax, eax
    jz      sk_close_fail

    ; ------------------------------------------------------------------
    ; Flush and close
    ; ------------------------------------------------------------------
    mov     rcx, [rsp + 48h]
    call    FlushFileBuffers
    mov     rcx, [rsp + 48h]
    call    CloseHandle

    mov     eax, 1
    jmp     sk_done

sk_close_fail:
    mov     rcx, [rsp + 48h]
    call    CloseHandle
    jmp     sk_fail

sk_fail:
    xor     eax, eax

sk_done:
    add     rsp, 88h
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
SkillSave ENDP

; ------------------------------------------------------------------------------
; SkillLoad
; RCX = pRegistry (registry buffer, SKILL_BUFFER_SIZE bytes)
; RDX = pPathW (NUL-terminated wide-char input path)
; RAX = 1 loaded OK, 0 error (corrupt, missing, version mismatch)
; ------------------------------------------------------------------------------

SkillLoad PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    sub     rsp, 80h
    .allocstack 80h
    .endprolog

    mov     rbx, rcx                 ; rbx = pRegistry
    mov     rsi, rdx                 ; rsi = pPathW
    test    rbx, rbx
    jz      skl_fail
    test    rsi, rsi
    jz      skl_fail

    ; ------------------------------------------------------------------
    ; Open file for reading
    ; ------------------------------------------------------------------
    mov     rcx, rsi                 ; lpFileName
    mov     edx, GENERIC_READ
    mov     r8d, FILE_SHARE_READ
    xor     r9d, r9d
    mov     QWORD PTR [rsp + 20h], OPEN_EXISTING
    mov     QWORD PTR [rsp + 28h], FILE_ATTRIBUTE_NORMAL
    mov     QWORD PTR [rsp + 30h], 0
    call    CreateFileW
    cmp     rax, INVALID_HANDLE_VALUE
    je      skl_fail
    mov     QWORD PTR [rsp + 48h], rax         ; hFile

    ; ------------------------------------------------------------------
    ; Get file size
    ; ------------------------------------------------------------------
    mov     rcx, [rsp + 48h]         ; hFile
    lea     rdx, [rsp + 40h]         ; lpFileSize
    call    GetFileSizeEx
    test    eax, eax
    jz      skl_close_fail

    mov     rax, QWORD PTR [rsp + 40h]
    cmp     rax, SKILL_HEADER_SIZE + SKILL_BUFFER_SIZE
    jne     skl_close_fail           ; size mismatch

    ; ------------------------------------------------------------------
    ; Read header (32 bytes)
    ; ------------------------------------------------------------------
    mov     rcx, [rsp + 48h]         ; hFile
    lea     rdx, [rsp + 50h]         ; lpBuffer = header
    mov     r8, SKILL_HEADER_SIZE    ; nNumberOfBytesToRead
    lea     r9, [rsp + 70h]          ; lpNumberOfBytesRead
    mov     QWORD PTR [rsp + 20h], 0 ; lpOverlapped
    call    ReadFile
    test    eax, eax
    jz      skl_close_fail

    ; Validate magic
    mov     eax, SKILL_MAGIC_HI
    shl     rax, 32
    mov     edx, SKILL_MAGIC_LO
    or      rax, rdx
    cmp     QWORD PTR [rsp + 50h], rax
    jne     skl_close_fail

    ; Validate version
    cmp     DWORD PTR [rsp + 58h], SKILL_FILE_VERSION
    jne     skl_close_fail

    ; Validate entry size
    cmp     DWORD PTR [rsp + 64h], SKILL_ENTRY_SIZE
    jne     skl_close_fail

    ; Validate max skills
    cmp     DWORD PTR [rsp + 68h], MAX_SKILLS
    jne     skl_close_fail

    ; ------------------------------------------------------------------
    ; Read registry buffer
    ; ------------------------------------------------------------------
    mov     rcx, [rsp + 48h]         ; hFile
    mov     rdx, rbx                 ; lpBuffer = pRegistry
    mov     r8, SKILL_BUFFER_SIZE    ; nNumberOfBytesToRead
    lea     r9, [rsp + 70h]          ; lpNumberOfBytesRead
    mov     QWORD PTR [rsp + 20h], 0 ; lpOverlapped
    call    ReadFile
    test    eax, eax
    jz      skl_close_fail

    ; ------------------------------------------------------------------
    ; Close and succeed
    ; ------------------------------------------------------------------
    mov     rcx, [rsp + 48h]
    call    CloseHandle

    mov     eax, 1
    jmp     skl_done

skl_close_fail:
    mov     rcx, [rsp + 48h]
    call    CloseHandle

skl_fail:
    xor     eax, eax

skl_done:
    add     rsp, 80h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
SkillLoad ENDP

END

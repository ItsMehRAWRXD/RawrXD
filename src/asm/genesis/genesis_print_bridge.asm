; ==============================================================================
; genesis_print_bridge.asm
; In-process Rawr CLI bridge for the B19 Genesis diagnostic/output ABI.
; Preserves RAX exactly because Genesis allocation paths rely on PrintA not
; destroying a just-returned pointer/value.
; ==============================================================================

OPTION CASEMAP:NONE

EXTERN WriteFile:PROC
PUBLIC PrintA

.CODE

; RCX = Win32 HANDLE, RDX = NUL-terminated ASCII string
; RAX preserved. All Windows x64 non-volatiles preserved.
PrintA PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 48h
    .ALLOCSTACK 48h
    .ENDPROLOG

    mov     QWORD PTR [rsp + 30h], rax
    mov     rbx, rcx
    mov     rsi, rdx

    cmp     rbx, -1
    je      pa_exit
    test    rbx, rbx
    jz      pa_exit
    test    rsi, rsi
    jz      pa_exit

    xor     r8d, r8d
pa_length:
    cmp     BYTE PTR [rsi + r8], 0
    je      pa_write
    inc     r8d
    jmp     pa_length

pa_write:
    test    r8d, r8d
    jz      pa_exit

    mov     QWORD PTR [rsp + 20h], 0
    mov     DWORD PTR [rsp + 28h], 0
    mov     rcx, rbx
    mov     rdx, rsi
    lea     r9, [rsp + 28h]
    call    WriteFile

pa_exit:
    mov     rax, QWORD PTR [rsp + 30h]
    add     rsp, 48h
    pop     rsi
    pop     rbx
    ret
PrintA ENDP

END

PrintU32 PROC FRAME

    sub     rsp, 48h
    .allocstack 48h
    .endprolog

    mov     eax, edx
    mov     r10d, 10
    lea     r11, [rsp + 40h]
    xor     r8d, r8d

pu32_convert:
    xor     edx, edx
    div     r10d
    add     dl, '0'

    dec     r11
    mov     BYTE PTR [r11], dl
    inc     r8d

    test    eax, eax
    jnz     pu32_convert

    ; Preserve expected byte count
    mov     DWORD PTR [rsp + 2Ch], r8d

    ; WriteFile arguments
    ; RCX still contains stdout handle
    mov     rdx, r11
    lea     r9, [rsp + 28h]

    mov     DWORD PTR [rsp + 28h], 0
    mov     QWORD PTR [rsp + 20h], 0

    call    WriteFile

    test    eax, eax
    jz      pu32_failed

    mov     eax, DWORD PTR [rsp + 28h]
    cmp     eax, DWORD PTR [rsp + 2Ch]
    jne     pu32_failed

    mov     eax, 1
    jmp     pu32_done

pu32_failed:
    xor     eax, eax

pu32_done:
    add     rsp, 48h
    ret

PrintU32 ENDP

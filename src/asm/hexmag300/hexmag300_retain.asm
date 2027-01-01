; =============================================================================
; hexmag300_retain.asm — retain only independently verified results
; =============================================================================

INCLUDE hexmag300.inc

PUBLIC HexMag300_Retain
PUBLIC HexMag300_RetainLen

EXTERN g_hm3:BYTE
EXTERN HexMag300_Zero:PROC
EXTERN HexMag300_Copy:PROC
EXTERN HexMag300_Verify:PROC

.CODE

HexMag300_RetainLen PROC
    lea     rcx, g_hm3
    mov     eax, DWORD PTR [rcx].HM3_STATE.retained_len
    ret
HexMag300_RetainLen ENDP

HexMag300_Retain PROC FRAME
    push    rbx
    .pushreg rbx
    sub     rsp, 20h
    .allocstack 20h
    .endprolog
    lea     rbx, g_hm3
    cmp     DWORD PTR [rbx].HM3_STATE.initialized, 1
    jne     rt_ni

    lea     rcx, [rbx].HM3_STATE.retained_blob
    mov     edx, HM3_RESULT_BYTES
    call    HexMag300_Zero
    mov     DWORD PTR [rbx].HM3_STATE.retained_len, 0
    mov     DWORD PTR [rbx].HM3_STATE.retained, 0

    ; independent re-verify immediately before retain
    call    HexMag300_Verify
    test    eax, eax
    jnz     rt_fail
    cmp     DWORD PTR [rbx].HM3_STATE.verified, 1
    jne     rt_fail
    cmp     DWORD PTR [rbx].HM3_STATE.result_len, 0
    je      rt_fail

    mov     eax, DWORD PTR [rbx].HM3_STATE.result_len
    cmp     eax, HM3_RESULT_BYTES-1
    jbe     rt_n
    mov     eax, HM3_RESULT_BYTES-1
rt_n:
    mov     DWORD PTR [rbx].HM3_STATE.retained_len, eax
    lea     rcx, [rbx].HM3_STATE.retained_blob
    lea     rdx, [rbx].HM3_STATE.result
    mov     r8d, eax
    call    HexMag300_Copy
    mov     DWORD PTR [rbx].HM3_STATE.retained, 1
    xor     eax, eax
    jmp     rt_done
rt_fail:
    mov     DWORD PTR [rbx].HM3_STATE.retained, 0
    mov     DWORD PTR [rbx].HM3_STATE.retained_len, 0
    mov     eax, HM3_ERR_VERIFY
    jmp     rt_done
rt_ni:
    mov     eax, HM3_ERR_NOT_INIT
rt_done:
    add     rsp, 20h
    pop     rbx
    ret
HexMag300_Retain ENDP

END

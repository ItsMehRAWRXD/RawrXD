; B015 — production wrapper for the recovered creative generator.
; RCX=pCtx, RDX=pPromptW, R8=pSavePathW -> EAX=Genesis_CreativeDraw status.
INCLUDE genesis_g19.inc
OPTION CASEMAP:NONE

EXTERNDEF WStrLenW:PROC
EXTERNDEF Genesis_CreativeDraw:PROC

.CODE
PUBLIC Genesis_B015_CreativeGenerate
Genesis_B015_CreativeGenerate PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    mov     rbx, rcx
    mov     rsi, rdx
    mov     rdi, r8
    test    rbx, rbx
    jz      b015_bad_args
    test    rsi, rsi
    jz      b015_bad_args
    test    rdi, rdi
    jz      b015_bad_args

    ; Compute the UTF-16 length locally so the adapter's length contract is
    ; explicit and independent of caller-clobbered registers.
    xor     eax, eax
b015_len_loop:
    cmp     WORD PTR [rsi + rax*2], 0
    je      b015_len_done
    inc     eax
    jmp     b015_len_loop
b015_len_done:
    mov     rcx, rbx
    mov     rdx, rsi
    mov     r8d, eax
    mov     r9, rdi
    call    Genesis_CreativeDraw
    jmp     b015_done

b015_bad_args:
    mov     eax, 1
b015_done:
    add     rsp, 20h
    pop     rdi
    pop     rsi
    pop     rbx
    ret
Genesis_B015_CreativeGenerate ENDP
END

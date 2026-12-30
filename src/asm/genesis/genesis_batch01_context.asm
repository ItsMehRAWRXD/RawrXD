OPTION CASEMAP:NONE
INCLUDE genesis_g19.inc

; Batch-1 context adapters. These are deliberately thin production wrappers:
; they add no fallback behavior and preserve the underlying Genesis contracts.

EXTERN GB_RestoreV4:PROC
EXTERN Genesis_CreativeDraw:PROC

.data
PUBLIC Genesis_B015_RawReturn
Genesis_B015_RawReturn DQ 0
.code

PUBLIC Genesis_B009_RestoreV4
; RCX = pCtx, RDX = pPathW -> EAX = Genesis_RamfV4Load status
Genesis_B009_RestoreV4 PROC
    jmp GB_RestoreV4
Genesis_B009_RestoreV4 ENDP

PUBLIC Genesis_B015_CreativeGenerate
; RCX = pCtx, RDX = pPromptW, R8 = pSavePathW -> EAX = status
Genesis_B015_CreativeGenerate PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    sub rsp, 20h
    .ALLOCSTACK 20h
    .ENDPROLOG

    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    test rbx, rbx
    jz short b015_bad_args
    test rsi, rsi
    jz short b015_bad_args
    test rdi, rdi
    jz short b015_bad_args

    xor eax, eax
b015_len_loop:
    cmp WORD PTR [rsi + rax*2], 0
    je short b015_len_done
    inc eax
    jmp short b015_len_loop
b015_len_done:
    mov r8d, eax
    mov rcx, rbx
    mov rdx, rsi
    mov r9, rdi
    call Genesis_CreativeDraw
    mov QWORD PTR [Genesis_B015_RawReturn], rax
    jmp short b015_done

b015_bad_args:
    mov eax, 1
b015_done:
    add rsp, 20h
    pop rdi
    pop rsi
    pop rbx
    ret
Genesis_B015_CreativeGenerate ENDP

END

INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
__IMPL_PrintCStr EQU 1
__IMPL_PrintHex64 EQU 1
__IMPL_mainCRTStartup EQU 1
; ==============================================================================
; RGIE ??? End-to-End Demo & Self-Test (`rgie_demo.asm`)
; Pure x64 MASM | Zero Deps | No CRT | Win64 Console Entry Point
; ==============================================================================

OPTION CASEMAP:NONE

EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC

PUBLIC mainCRTStartup

.CONST
STD_OUTPUT_HANDLE       EQU -11
RGIE_MODE_B             EQU 1
WORK_MEM_SIZE           EQU 65536

.DATA
ALIGN 16
szBanner        BYTE "=== RGIE Pure x64 MASM Demo ====", 13, 10, 0
szInitOK        BYTE "[OK] Context initialized", 13, 10, 0
szExecuteOK     BYTE "[OK] Pipeline executed", 13, 10, 0
szResponseHdr   BYTE "Response: ", 0
szConfidence    BYTE "Confidence: 0x", 0
szHexDigits     BYTE "0123456789ABCDEF", 0
szNewLine       BYTE 13, 10, 0
szDone          BYTE "=== Demo Complete ===", 13, 10, 0

; Test input: "What is 6 times 7?"
szPrompt        BYTE "What is 6 times 7?", 0

.CODE

; ------------------------------------------------------------------------------
; PrintCStr(RCX = const char* str)
; ------------------------------------------------------------------------------
PrintCStr PROC FRAME
    push    rbp
    @@PrintCStr_pushreg rbp
    mov     rbp, rsp
    @@PrintCStr_setframe rbp, 0
    push    rsi
    @@PrintCStr_pushreg rsi
    push    rdi
    @@PrintCStr_pushreg rdi
    sub     rsp, 48
    @@PrintCStr_allocstack 48
    @@PrintCStr_endprolog

    mov     rsi, rcx
    xor     edi, edi
@@len_l:
    cmp     BYTE PTR [rsi + rdi], 0
    je      @@do_write
    inc     edi
    jmp     @@len_l

@@do_write:
    test    edi, edi
    jz      @@p_done
    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    mov     rcx, rax
    mov     rdx, rsi
    mov     r8d, edi
    lea     r9,  [rbp - 8]
    mov     QWORD PTR [rsp + 32], 0
    call    WriteFile

@@p_done:
    add     rsp, 48
    pop     rdi
    pop     rsi
    pop     rbp
    ret
PrintCStr ENDP

; ------------------------------------------------------------------------------
; PrintHex64(RCX = uint64_t val)
; ------------------------------------------------------------------------------
PrintHex64 PROC FRAME
    push    rbp
    @@PrintHex64_pushreg rbp
    mov     rbp, rsp
    @@PrintHex64_setframe rbp, 0
    sub     rsp, 64
    @@PrintHex64_allocstack 64
    @@PrintHex64_endprolog

    lea     r8, [szHexDigits]
    lea     r9, [rbp - 32]
    mov     edx, 16
@@hex_l:
    mov     rax, rcx
    and     eax, 0Fh
    mov     al, BYTE PTR [r8 + rax]
    mov     BYTE PTR [r9 + rdx - 1], al
    shr     rcx, 4
    dec     edx
    jnz     @@hex_l

    mov     BYTE PTR [r9 + 16], 13
    mov     BYTE PTR [r9 + 17], 10
    mov     BYTE PTR [r9 + 18], 0
    mov     rcx, r9
    call    PrintCStr

    add     rsp, 64
    pop     rbp
    ret
PrintHex64 ENDP

; ------------------------------------------------------------------------------
; mainCRTStartup - Entry Point
; ------------------------------------------------------------------------------
mainCRTStartup PROC FRAME
    push    rbp
    @@mainCRTStartup_pushreg rbp
    mov     rbp, rsp
    @@mainCRTStartup_setframe rbp, 0
    push    rbx
    @@mainCRTStartup_pushreg rbx
    push    rsi
    @@mainCRTStartup_pushreg rsi
    push    rdi
    @@mainCRTStartup_pushreg rdi
    push    r12
    @@mainCRTStartup_pushreg r12
    push    r13
    @@mainCRTStartup_pushreg r13
    push    r14
    @@mainCRTStartup_pushreg r14
    push    r15
    @@mainCRTStartup_pushreg r15
    sub     rsp, 64
    @@mainCRTStartup_allocstack 64
    @@mainCRTStartup_endprolog

    lea     rcx, [szBanner]
    call    PrintCStr

    ; 1. Allocate work memory
    call    GetProcessHeap
    mov     rbx, rax
    mov     rcx, rbx
    mov     rdx, 0
    mov     r8, WORK_MEM_SIZE
    call    HeapAlloc
    mov     r12, rax                    ; work_mem
    test    rax, rax
    jz      @@fail

    ; 2. Initialize RGIE
    mov     rcx, RGIE_MODE_B
    mov     rdx, r12
    mov     r8, WORK_MEM_SIZE
    call    Rgie_Initialize
    mov     r13, rax                    ; ctx
    test    rax, rax
    jz      @@fail

    lea     rcx, [szInitOK]
    call    PrintCStr

    ; 3. Execute pipeline
    lea     rdx, [szPrompt]
    mov     r8,  18                     ; length
    mov     r9,  8                      ; max_steps
    call    Rgie_Execute
    test    eax, eax
    jz      @@fail

    lea     rcx, [szExecuteOK]
    call    PrintCStr

    ; 4. Get response
    mov     rcx, r13
    lea     rdx, [rbp - 64]             ; local buffer
    mov     r8,  64
    call    Rgie_GetResponse
    test    rax, rax
    jz      @@fail

    lea     rcx, [szResponseHdr]
    call    PrintCStr
    lea     rcx, [rbp - 64]
    call    PrintCStr
    lea     rcx, [szNewLine]
    call    PrintCStr

    ; 5. Get confidence
    mov     rcx, r13
    call    Rgie_GetConfidence
    lea     rcx, [szConfidence]
    call    PrintCStr
    mov     rcx, rax
    call    PrintHex64
    lea     rcx, [szNewLine]
    call    PrintCStr

    ; 6. Shutdown
    mov     rcx, r13
    call    Rgie_Shutdown

    lea     rcx, [szDone]
    call    PrintCStr

    ; Cleanup work memory
    mov     rcx, rbx
    mov     rdx, 0
    mov     r8, r12
    call    HeapFree

    xor     ecx, ecx
    call    ExitProcess

@@fail:
    xor     ecx, ecx
    call    ExitProcess
mainCRTStartup ENDP

END

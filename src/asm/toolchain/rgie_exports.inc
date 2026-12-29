; =============================================================================
; rgie_exports.inc
; Win64 ABI Frame Wrapper & Public Symbol Prototypes (ml64.exe)
; Zero dependencies. Included by every pure MASM x64 RGIE module.
; =============================================================================
IFNDEF RGIE_EXPORTS_INC
RGIE_EXPORTS_INC EQU 1

; -----------------------------------------------------------------------------
; RGIE_ABI_WRAP: Wraps a PROC with full Win64 non-volatile GPR preservation
; and SEH unwind directives (.PUSHREG / .ENDPROLOG) so C++ / RGIE gates never
; observe register clobbers.
; -----------------------------------------------------------------------------
RGIE_ABI_WRAP MACRO ProcName:REQ
    PUBLIC ProcName
    ProcName PROC FRAME
        push    rbx
        .pushreg rbx
        push    rbp
        .pushreg rbp
        push    rdi
        .pushreg rdi
        push    rsi
        .pushreg rsi
        push    r12
        .pushreg r12
        push    r13
        .pushreg r13
        push    r14
        .pushreg r14
        push    r15
        .pushreg r15
        sub     rsp, 028h               ; 32-byte shadow space + 8-byte 16B alignment
        .allocstack 028h
        .endprolog
ENDM

RGIE_ABI_UNWRAP MACRO ProcName:REQ
        add     rsp, 028h
        pop     r15
        pop     r14
        pop     r13
        pop     r12
        pop     rsi
        pop     rdi
        pop     rbp
        pop     rbx
        ret
    ProcName ENDP
ENDM

; External encoder / preprocessor routines
EXTERNDEF RgieHash_Fnv1a:PROC
EXTERNDEF RgiePreproc_NextByte:PROC
EXTERNDEF RgiePreproc_EvalIfdef:PROC
EXTERNDEF RgiePreproc_InvokeMacro:PROC

; Bridge entry points
EXTERNDEF RgieCore_AssembleSlice:PROC
EXTERNDEF RgieEqu_Insert:PROC
EXTERNDEF RgieEqu_Lookup:PROC

ENDIF ; RGIE_EXPORTS_INC

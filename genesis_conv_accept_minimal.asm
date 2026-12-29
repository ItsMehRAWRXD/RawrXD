; ==============================================================================
; genesis_conv_accept.asm - Genesis GC001 Acceptance Test (MINIMAL)
; Pure MASM x64 | Zero-CRT | Kernel32 Only | Windows x64 ABI
;
; Simple test: call Genesis_Create and print result
; ==============================================================================

INCLUDE genesis_g19.inc

; ------------------------------------------------------------------------------
; Imported procedures
; ------------------------------------------------------------------------------
EXTERNDEF Genesis_Create:PROC
EXTERNDEF PrintA:PROC
EXTERNDEF GetStdHandle:PROC
EXTERNDEF AllocConsole:PROC
EXTERNDEF ExitProcess:PROC

; ------------------------------------------------------------------------------
; Constants
; ------------------------------------------------------------------------------
STD_OUTPUT_HANDLE       EQU -11

; ------------------------------------------------------------------------------
; Exported entry point
; ------------------------------------------------------------------------------
PUBLIC mainCRTStartup

.DATA
ALIGN 8

szMsgInit       DB 'Genesis_Create: ', 0
szFail          DB 'FAIL', 13, 10, 0
szFailLen       EQU ($ - szFailMsg)
szPassMsg       DB 'PASS: Genesis_Create OK', 13, 10, 0
szPassMsgLen    EQU ($ - szPassMsg)

.CODE
mainCRTStartup PROC
    push    rbx
    push    rsi
    push    rdi
    push    r12
    push    r13
    sub     rsp, 40h

    ; Allocate console
    call    AllocConsole

    ; Get stdout handle
    mov     ecx, STD_OUTPUT_HANDLE
    call    GetStdHandle
    mov     rbx, rax

    ; Test Genesis_Create
    call    Genesis_Create
    test    eax, eax
    jnz     mcs_fail_ctx

    ; Success
    mov     rcx, rbx
    lea     rdx, szPassMsg
    mov     r8, szPassMsgLen
    call    PrintA
    mov     ecx, 0
    call    ExitProcess

mcs_fail_ctx_init:
    mov     rcx, rbx
    lea     rdx, szFailMsg
    mov     r8, szFailMsgLen
    call    PrintA
    mov     ecx, 1
    call    ExitProcess

mainCRTStartup ENDP

END
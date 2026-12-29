; ramf_load_probe.asm
; Native MASM DLL loading probe - zero CRT, no C compiler dependency
; R09-C02: Isolate DLL loading failure from code vs environment

OPTION CASEMAP:NONE

EXTERN GetEnvironmentVariableW:PROC
EXTERN LoadLibraryW:PROC
EXTERN FreeLibrary:PROC
EXTERN GetLastError:PROC
EXTERN ExitProcess:PROC

INCLUDELIB kernel32.lib

PUBLIC main

.const

EnvName dw 'R','A','M','F','_','D','L','L',0

.data?

ALIGN 16

DllPath dw 32768 dup(?)

.code

main PROC FRAME

    sub rsp,28h
    .allocstack 28h
    .endprolog

    ; Obtain exact DLL path from environment.

    lea rcx,EnvName
    lea rdx,DllPath
    mov r8d,32768

    call GetEnvironmentVariableW

    test eax,eax
    jz capture_error

    cmp eax,32768
    jae invalid_path

    ; Load the exact specified image.

    lea rcx,DllPath

    call LoadLibraryW

    test rax,rax
    jz capture_error

    ; Loading succeeded.
    ; Do not invoke uninitialized RAMF APIs.

    mov rcx,rax
    call FreeLibrary

    test eax,eax
    jz capture_error

    xor ecx,ecx
    call ExitProcess

capture_error:

    call GetLastError

    test eax,eax
    jnz report_error

    mov eax,31

report_error:

    mov ecx,eax
    call ExitProcess

invalid_path:

    mov ecx,87
    call ExitProcess

main ENDP

END
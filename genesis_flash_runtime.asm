; B29 bounded Flash response pipeline: materialize -> synthesize.
INCLUDE genesis_g19.inc
EXTERN GenesisMaterializeHypothesis:PROC
EXTERN GenesisSynthesize:PROC

FLASH_OK EQU 0
FLASH_ERR_ARGS EQU 1
FLASH_ERR_MATERIALIZE EQU 2
FLASH_ERR_SYNTHESIS EQU 3

.CODE
; RCX=context, RDX=hypothesis, R8=destination, R9D=capacity.
PUBLIC GenesisFlashRespond
GenesisFlashRespond PROC FRAME
    push rbx
    .PUSHREG rbx
    push rsi
    .PUSHREG rsi
    push rdi
    .PUSHREG rdi
    push r12
    .PUSHREG r12
    push r13
    .PUSHREG r13
    sub rsp,520h
    .ALLOCSTACK 520h
    .ENDPROLOG
    test rcx,rcx
    jz flash_args
    test rdx,rdx
    jz flash_args
    test r8,r8
    jz flash_args
    mov rbx,rcx
    mov rsi,rdx
    mov rdi,r8
    mov r12d,r9d
    lea r8,[rsp+40h]
    mov r9d,1000h
    mov rcx,rbx
    mov rdx,rsi
    call GenesisMaterializeHypothesis
    test eax,eax
    jnz flash_materialize
    ; Materializer currently returns status; derive bounded source length
    ; from the NUL-terminated local proposition buffer.
    lea r10,[rsp+40h]
    xor r13d,r13d
flash_scan:
    cmp r13d,1000h
    jae flash_materialize
    cmp BYTE PTR [r10+r13],0
    je flash_scan_done
    inc r13d
    jmp flash_scan
flash_scan_done:
    mov rcx,rsi
    mov rdx,r10
    mov r8d,r13d
    mov r9,rdi
    mov DWORD PTR [rsp+20h],r12d
    lea rax,[rsp+1010h]
    mov QWORD PTR [rsp+28h],rax
    call GenesisSynthesize
    test eax,eax
    jnz flash_synthesis
    xor eax,eax
    jmp flash_done
flash_args: mov eax,FLASH_ERR_ARGS
    jmp flash_done
flash_materialize: mov eax,FLASH_ERR_MATERIALIZE
    jmp flash_done
flash_synthesis: mov eax,FLASH_ERR_SYNTHESIS
flash_done:
    add rsp,520h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
GenesisFlashRespond ENDP
END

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
    sub rsp,10A0h
    .ALLOCSTACK 10A0h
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
    lea r10,[rsp+1040h]
    mov r11,rsi
    mov ecx,8
flash_copy_hyp:
    mov rax,QWORD PTR [r11]
    mov QWORD PTR [r10],rax
    add r11,8
    add r10,8
    dec ecx
    jnz flash_copy_hyp
    lea r8,[rsp+40h]
    mov r9d,1000h
    mov rcx,rbx
    mov rdx,rsi
    call GenesisMaterializeHypothesis
    test eax,eax
    jnz flash_materialize
    ; Materializer returns the exact proposition length in EDX.
    ; Reject an empty or out-of-range result before synthesis.
    test edx,edx
    jz flash_materialize
    cmp edx,0FFFh
    ja flash_materialize
    mov r13d,edx
    lea r10,[rsp+40h]
    cmp BYTE PTR [r10+r13],0
    jne flash_materialize
    lea rcx,[rsp+1040h]
    mov rdx,r10
    mov r8d,r13d
    mov r9,rdi
    mov DWORD PTR [rsp+20h],r12d
    lea rax,[rsp+1088h]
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
    add rsp,10A0h
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
GenesisFlashRespond ENDP
END

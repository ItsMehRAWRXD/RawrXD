option casemap:none
externdef GenesisSize:proc
externdef GenesisInit:proc
externdef GenesisIntern:proc
externdef GenesisLearn:proc
externdef GenesisEspScore:proc
externdef GenesisAim:proc
externdef GenesisGenerate:proc
externdef GenesisArithmetic:proc
externdef GenesisPing:proc
externdef GenesisSetTscPerMs:proc
externdef GenesisPlan:proc
externdef GenesisVerify:proc
externdef GenesisTick:proc
externdef GenesisExecute:proc
externdef GenesisLastError:proc
.code

; RCX = GenesisState*, RDX = text ptr, R8 = byte len, R9 = uint32* out_ids (max 256)
; Tokenizes whitespace/punctuation-delimited spans and interns each via GenesisIntern.
; Returns RAX = number of tokens emitted.
public rgie_tokenize_buffer
rgie_tokenize_buffer proc frame
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    push r14
    .pushreg r14
    sub rsp, 40
    .allocstack 40
    .endprolog

    mov r12, rcx                ; GenesisState*
    mov rsi, rdx                ; text ptr
    mov r13, r8                 ; text len
    mov r14, r9                 ; out_ids*
    xor ebx, ebx                ; cursor i
    xor edi, edi                ; token count

@@scan_ws:
    cmp rbx, r13
    jae @@done
    cmp edi, 256
    jae @@done
    mov al, byte ptr [rsi + rbx]
    cmp al, ' '
    jbe @@skip_ws
    mov r8, rbx                 ; token start
@@scan_tok:
    inc rbx
    cmp rbx, r13
    jae @@emit_tok
    mov al, byte ptr [rsi + rbx]
    cmp al, ' '
    ja @@scan_tok

@@emit_tok:
    mov rcx, r12
    lea rdx, [rsi + r8]
    mov r8, rbx
    sub r8, rdx
    add r8, rsi                 ; r8 = token byte len
    call GenesisIntern
    mov dword ptr [r14 + rdi*4], eax
    inc edi
    jmp @@scan_ws

@@skip_ws:
    inc rbx
    jmp @@scan_ws

@@done:
    mov eax, edi
    add rsp, 40
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
rgie_tokenize_buffer endp
end












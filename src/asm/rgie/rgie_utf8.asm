option casemap:none
.code

; RCX = ptr to UTF-8 bytes, RDX = byte length
; Returns RAX = decoded Unicode codepoint count, or -1 on invalid UTF-8 sequence
public rgie_utf8_validate
rgie_utf8_validate proc frame
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    .endprolog

    mov rsi, rcx
    mov rbx, rdx
    xor eax, eax                ; codepoint count
    xor ecx, ecx                ; byte index

@@loop:
    cmp rcx, rbx
    jae @@done
    movzx edx, byte ptr [rsi + rcx]
    test dl, 80h
    jz @@ascii
    mov r8d, edx
    and r8d, 0E0h
    cmp r8d, 0C0h
    jb @@invalid                ; Reject 80h..0BFh (stray trail) and 0C0h..0C1h (overlong 2-byte)
    cmp r8d, 0C0h
    je @@seq2
    mov r8d, edx
    and r8d, 0F0h
    cmp r8d, 0E0h
    je @@seq3
    mov r8d, edx
    and r8d, 0F8h
    cmp r8d, 0F0h
    je @@seq4
    jmp @@invalid

@@ascii:
    inc rcx
    inc rax
    jmp @@loop

@@seq2:
    lea r9, [rcx + 2]
    cmp r9, rbx
    ja @@invalid
    movzx r8d, byte ptr [rsi + rcx + 1]
    and r8d, 0C0h
    cmp r8d, 80h
    jne @@invalid
    add rcx, 2
    inc rax
    jmp @@loop

@@seq3:
    lea r9, [rcx + 3]
    cmp r9, rbx
    ja @@invalid
    movzx r8d, byte ptr [rsi + rcx + 1]
    and r8d, 0C0h
    cmp r8d, 80h
    jne @@invalid
    ; Overlong check: E0 requires 2nd byte >= 0A0h
    mov r8d, edx
    cmp r8d, 0E0h
    jne @@seq3_cont
    movzx r8d, byte ptr [rsi + rcx + 1]
    cmp r8d, 0A0h
    jb @@invalid
@@seq3_cont:
    movzx r8d, byte ptr [rsi + rcx + 2]
    and r8d, 0C0h
    cmp r8d, 80h
    jne @@invalid
    add rcx, 3
    inc rax
    jmp @@loop

@@seq4:
    lea r9, [rcx + 4]
    cmp r9, rbx
    ja @@invalid
    movzx r8d, byte ptr [rsi + rcx + 1]
    and r8d, 0C0h
    cmp r8d, 80h
    jne @@invalid
    ; Overlong check: F0 requires 2nd byte >= 90h
    mov r8d, edx
    cmp r8d, 0F0h
    jne @@seq4_cont
    movzx r8d, byte ptr [rsi + rcx + 1]
    cmp r8d, 090h
    jb @@invalid
@@seq4_cont:
    movzx r8d, byte ptr [rsi + rcx + 2]
    and r8d, 0C0h
    cmp r8d, 80h
    jne @@invalid
    movzx r8d, byte ptr [rsi + rcx + 3]
    and r8d, 0C0h
    cmp r8d, 80h
    jne @@invalid
    add rcx, 4
    inc rax
    jmp @@loop

@@invalid:
    mov rax, -1
@@done:
    pop rsi
    pop rbx
    ret
rgie_utf8_validate endp

; RCX = ptr to single UTF-8 char, RDX = ptr to uint32 out_codepoint
; Returns RAX = bytes consumed (1..4), or 0 on error
public rgie_utf8_decode_one
rgie_utf8_decode_one proc
    movzx eax, byte ptr [rcx]
    test al, 80h
    jz @@one
    mov r8d, eax
    and r8d, 0E0h
    cmp r8d, 0C0h
    je @@two
    mov r8d, eax
    and r8d, 0F0h
    cmp r8d, 0E0h
    je @@three
    xor eax, eax
    ret
@@one:
    mov dword ptr [rdx], eax
    mov eax, 1
    ret
@@two:
    and eax, 1Fh
    shl eax, 6
    movzx r8d, byte ptr [rcx + 1]
    and r8d, 3Fh
    or eax, r8d
    mov dword ptr [rdx], eax
    mov eax, 2
    ret
@@three:
    and eax, 0Fh
    shl eax, 12
    movzx r8d, byte ptr [rcx + 1]
    and r8d, 3Fh
    shl r8d, 6
    or eax, r8d
    movzx r8d, byte ptr [rcx + 2]
    and r8d, 3Fh
    or eax, r8d
    mov dword ptr [rdx], eax
    mov eax, 3
    ret
rgie_utf8_decode_one endp
end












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
    cmp dl, 0C2h                ; C0/C1 leads are always overlong
    jb @@invalid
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
    cmp dl, 0E0h
    jne @@s3_not_e0
    cmp r8b, 0A0h               ; E0 80..9F = overlong
    jb @@invalid
@@s3_not_e0:
    cmp dl, 0EDh
    jne @@s3_cont
    cmp r8b, 9Fh                ; ED A0..BF = UTF-16 surrogate
    ja @@invalid
@@s3_cont:
    and r8d, 0C0h
    cmp r8d, 80h
    jne @@invalid
    movzx r8d, byte ptr [rsi + rcx + 2]
    and r8d, 0C0h
    cmp r8d, 80h
    jne @@invalid
    add rcx, 3
    inc rax
    jmp @@loop

@@seq4:
    cmp dl, 0F4h                ; F5..F7 encode > U+10FFFF
    ja @@invalid
    lea r9, [rcx + 4]
    cmp r9, rbx
    ja @@invalid
    movzx r8d, byte ptr [rsi + rcx + 1]
    cmp dl, 0F0h
    jne @@s4_not_f0
    cmp r8b, 90h                ; F0 80..8F = overlong
    jb @@invalid
@@s4_not_f0:
    cmp dl, 0F4h
    jne @@s4_cont
    cmp r8b, 8Fh                ; F4 90.. = > U+10FFFF
    ja @@invalid
@@s4_cont:
    and r8d, 0C0h
    cmp r8d, 80h
    jne @@invalid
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
    cmp al, 0C2h                ; 80..BF continuation-as-lead, C0/C1 overlong
    jb @@bad
    cmp al, 0E0h
    jb @@two
    cmp al, 0F0h
    jb @@three
    cmp al, 0F4h
    jbe @@four
@@bad:
    xor eax, eax
    ret
@@one:
    mov dword ptr [rdx], eax
    mov eax, 1
    ret
@@two:
    movzx r8d, byte ptr [rcx + 1]
    mov r9d, r8d
    and r9d, 0C0h
    cmp r9d, 80h
    jne @@bad
    and eax, 1Fh
    shl eax, 6
    and r8d, 3Fh
    or eax, r8d
    mov dword ptr [rdx], eax
    mov eax, 2
    ret
@@three:
    movzx r8d, byte ptr [rcx + 1]
    mov r9d, r8d
    and r9d, 0C0h
    cmp r9d, 80h
    jne @@bad
    movzx r9d, byte ptr [rcx + 2]
    mov r10d, r9d
    and r10d, 0C0h
    cmp r10d, 80h
    jne @@bad
    and eax, 0Fh
    shl eax, 12
    and r8d, 3Fh
    shl r8d, 6
    or eax, r8d
    and r9d, 3Fh
    or eax, r9d
    cmp eax, 800h               ; overlong 3-byte form
    jb @@bad
    mov r8d, eax
    and r8d, 0FFFFF800h
    cmp r8d, 0D800h             ; U+D800..DFFF surrogates
    je @@bad
    mov dword ptr [rdx], eax
    mov eax, 3
    ret
@@four:
    movzx r8d, byte ptr [rcx + 1]
    mov r9d, r8d
    and r9d, 0C0h
    cmp r9d, 80h
    jne @@bad
    movzx r9d, byte ptr [rcx + 2]
    mov r10d, r9d
    and r10d, 0C0h
    cmp r10d, 80h
    jne @@bad
    movzx r10d, byte ptr [rcx + 3]
    mov r11d, r10d
    and r11d, 0C0h
    cmp r11d, 80h
    jne @@bad
    and eax, 07h
    shl eax, 18
    and r8d, 3Fh
    shl r8d, 12
    or eax, r8d
    and r9d, 3Fh
    shl r9d, 6
    or eax, r9d
    and r10d, 3Fh
    or eax, r10d
    cmp eax, 10000h             ; overlong 4-byte form
    jb @@bad
    cmp eax, 10FFFFh
    ja @@bad
    mov dword ptr [rdx], eax
    mov eax, 4
    ret
rgie_utf8_decode_one endp
end






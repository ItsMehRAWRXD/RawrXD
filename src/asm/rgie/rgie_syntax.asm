option casemap:none
.code

; RCX = buffer ptr, RDX = byte len
; Validates balanced (), [], {} delimiters across source or prompt text.
; Returns RAX = 1 if balanced, 0 on delimiter mismatch or unclosed nesting.
public rgie_syntax_check_balanced
rgie_syntax_check_balanced proc
    ; (removed a dead pre-loop that executed 'mov cl,[rcx+r10]' and corrupted the
    ;  buffer base before it was copied, and returned 0 for empty input)
    mov rax, rcx                ; buffer base (rcx reused as paren depth)
    xor ecx, ecx                ; paren depth
    xor r8d, r8d                ; bracket depth
    xor r9d, r9d                ; brace depth
    xor r10, r10                ; index
@@scan:
    cmp r10, rdx
    jae @@check_end
    mov r11b, byte ptr [rax + r10]
    cmp r11b, '('
    je @@inc_p
    cmp r11b, ')'
    je @@dec_p
    cmp r11b, '['
    je @@inc_b
    cmp r11b, ']'
    je @@dec_b
    cmp r11b, '{'
    je @@inc_c
    cmp r11b, '}'
    je @@dec_c
    jmp @@next
@@inc_p:
    inc ecx
    jmp @@next
@@dec_p:
    dec ecx
    js @@fail
    jmp @@next
@@inc_b:
    inc r8d
    jmp @@next
@@dec_b:
    dec r8d
    js @@fail
    jmp @@next
@@inc_c:
    inc r9d
    jmp @@next
@@dec_c:
    dec r9d
    js @@fail
@@next:
    inc r10
    jmp @@scan
@@check_end:
    or ecx, r8d
    or ecx, r9d
    jnz @@fail
    mov eax, 1
    ret
@@fail:
    xor eax, eax
    ret
rgie_syntax_check_balanced endp
end






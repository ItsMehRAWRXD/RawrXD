option casemap:none
.code

; RCX = text ptr, RDX = byte len, R8 = uint64* out_entity_hashes (max 64)
; Extracts capitalized/identifier entity spans and hashes each with FNV-1a 64.
; Returns RAX = entity count extracted.
public rgie_extract_entities
rgie_extract_entities proc
    xor rsi, rsi                ; entity count in RSI
    xor r9, r9                  ; index
    mov r10, rcx                ; save text base

@@scan:
    cmp r9, rdx
    jae @@done
    cmp rsi, 64
    jae @@done
    movzx ecx, byte ptr [r10 + r9]
    cmp cl, 'A'
    jb @@next
    cmp cl, 'Z'
    ja @@next

    ; Found capital letter - hash the entity span
    mov r11, 14695981039346656037  ; FNV-1a 64-bit offset basis

@@hash_span:
    cmp r9, rdx
    jae @@store
    movzx ecx, byte ptr [r10 + r9]
    cmp cl, '0'
    jb @@store
    cmp cl, 'z'
    ja @@store
    xor r11, rcx
    mov rax, 1099511628211
    mul r11              ; RAX = low 64 bits of r11 * 1099511628211
    mov r11, rax
    inc r9
    jmp @@hash_span

@@store:
    mov rax, r11
    mov qword ptr [r8 + rsi*8], rax
    inc rsi
    jmp @@scan

@@next:
    inc r9
    jmp @@scan

@@done:
    mov rax, rsi
    ret
rgie_extract_entities endp
end












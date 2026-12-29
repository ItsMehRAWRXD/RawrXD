option casemap:none
.code

; RCX = word ptr, RDX = byte len
; Strips common English inflectional suffixes (-ing, -ed, -es, -s) in-place length.
; Returns RAX = stemmed byte length (minimum 2).
public rgie_morph_stem_len
rgie_morph_stem_len proc
    mov rax, rdx
    cmp rax, 5
    jb @@check_s
    ; Check "ing"
    cmp byte ptr [rcx + rax - 3], 'i'
    jne @@check_ed
    cmp byte ptr [rcx + rax - 2], 'n'
    jne @@check_ed
    cmp byte ptr [rcx + rax - 1], 'g'
    jne @@check_ed
    sub rax, 3
    ret
@@check_ed:
    cmp byte ptr [rcx + rax - 2], 'e'
    jne @@check_s
    cmp byte ptr [rcx + rax - 1], 'd'
    jne @@check_s
    sub rax, 2
    ret
@@check_s:
    cmp rax, 3
    jb @@done
    cmp byte ptr [rcx + rax - 1], 's'
    jne @@done
    dec rax
@@done:
    ret
rgie_morph_stem_len endp
end












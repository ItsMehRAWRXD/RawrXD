option casemap:none
.code

; RCX = uint32* token_ids, RDX = count, R8 = uint32 goal_hash
; Computes semantic resonance score by folding token IDs against goal_hash.
; Returns RAX = 32-bit unsigned resonance score.
public rgie_semantic_score
rgie_semantic_score proc
    mov eax, r8d
    xor r9, r9
@@loop:
    cmp r9, rdx
    jae @@done
    mov r10d, dword ptr [rcx + r9*4]
    xor eax, r10d
    imul eax, eax, 16777619
    rol eax, 5
    inc r9
    jmp @@loop
@@done:
    and eax, 7FFFFFFFh
    ret
rgie_semantic_score endp
end












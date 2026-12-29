option casemap:none
.code
; RCX = uint64* evidence_hashes, RDX = count
; Folds ordered evidence receipts into a single 64-bit FNV-1a chain digest.
public rgie_fold_evidence_chain
rgie_fold_evidence_chain proc
mov rax, 14695981039346656037
mov r8, 1099511628211
xor r9, r9
@@loop:
cmp r9, rdx
jae @@done
xor rax, qword ptr [rcx + r9*8]
imul rax, r8
inc r9
jmp @@loop
@@done:
ret
rgie_fold_evidence_chain endp
end












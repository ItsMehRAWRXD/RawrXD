option casemap:none
.code
; RCX = uint32* ids, RDX = int32* scores, R8 = count
; Performs in-place descending selection sort of (id, score) candidate pairs.
public rgie_rank_candidates_desc
rgie_rank_candidates_desc proc
push rbx
push rsi
cmp r8, 2
jb @@done
xor rax, rax                ; i
@@outer:
lea r9, [r8 - 1]
cmp rax, r9
jae @@done
mov rbx, rax                ; max_idx = i
lea r10, [rax + 1]          ; j = i + 1
@@inner:
cmp r10, r8
jae @@swap
mov r11d, dword ptr [rdx + r10*4]
cmp r11d, dword ptr [rdx + rbx*4]
jle @@next_j
mov rbx, r10
@@next_j:
inc r10
jmp @@inner
@@swap:
cmp rbx, rax
je @@next_i
mov r11d, dword ptr [rdx + rax*4]
mov esi, dword ptr [rdx + rbx*4]
mov dword ptr [rdx + rax*4], esi
mov dword ptr [rdx + rbx*4], r11d
mov r11d, dword ptr [rcx + rax*4]
mov esi, dword ptr [rcx + rbx*4]
mov dword ptr [rcx + rax*4], esi
mov dword ptr [rcx + rbx*4], r11d
@@next_i:
inc rax
jmp @@outer
@@done:
pop rsi
pop rbx
ret
rgie_rank_candidates_desc endp
end












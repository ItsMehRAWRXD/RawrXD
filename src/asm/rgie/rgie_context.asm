option casemap:none
.data
align 16
g_ContextRing   dd 1024 dup(0)
g_ContextCursor dq 0
.code
; ECX = token_id to push into 1024-entry lock-free context ring
; Returns RAX = new monotonic context position
public rgie_context_push_token
rgie_context_push_token proc
mov rax, 1
lock xadd qword ptr [g_ContextCursor], rax
mov rdx, rax
and rdx, 1023
lea r8, g_ContextRing
mov dword ptr [r8 + rdx*4], ecx
inc rax
ret
rgie_context_push_token endp
; RCX = lookback offset (0 = most recent)
; Returns EAX = token_id at lookback offset
public rgie_context_peek_token
rgie_context_peek_token proc
mov rax, qword ptr [g_ContextCursor]
test rax, rax
jz @@empty
dec rax
sub rax, rcx
and rax, 1023
lea r8, g_ContextRing
mov eax, dword ptr [r8 + rax*4]
ret
@@empty:
xor eax, eax
ret
rgie_context_peek_token endp
end












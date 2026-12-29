option casemap:none
.code
; RCX = uint32* token_ids, RDX = count, R8 = callback(uint32 id, void* user), R9 = user_ctx
; Streams generated tokens sequentially through callback until count reached or callback returns 0.
public rgie_stream_tokens
rgie_stream_tokens proc frame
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
sub rsp, 40
.allocstack 40
.endprolog
mov rsi, rcx
mov rbx, rdx
mov r12, r8
mov r13, r9
xor edi, edi
test r12, r12
jz @@done
@@loop:
cmp rdi, rbx
jae @@done
mov ecx, dword ptr [rsi + rdi*4]
mov rdx, r13
call r12
test eax, eax
jz @@done
inc rdi
jmp @@loop
@@done:
mov rax, rdi
add rsp, 40
pop r13
pop r12
pop rdi
pop rsi
pop rbx
ret
rgie_stream_tokens endp
end












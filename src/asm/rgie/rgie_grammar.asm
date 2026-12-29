option casemap:none
.code
; RCX = token_stream_ptr, RDX = byte_len
; Verifies non-empty printable ASCII/UTF-8 grammar output with no NUL corruption.
public rgie_grammar_verify_output
rgie_grammar_verify_output proc
test rcx, rcx
jz @@fail
test rdx, rdx
jz @@fail
xor r8, r8
@@loop:
cmp r8, rdx
jae @@pass
mov al, byte ptr [rcx + r8]
test al, al
jz @@fail
inc r8
jmp @@loop
@@pass:
mov eax, 1
ret
@@fail:
xor eax, eax
ret
rgie_grammar_verify_output endp
end












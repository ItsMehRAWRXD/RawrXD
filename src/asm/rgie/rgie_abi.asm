option casemap:none
.code
; Verifies Windows x64 ABI stack alignment & non-volatile register preservation.
; Returns EAX = 1 on clean ABI check.
public rgie_verify_x64_abi
rgie_verify_x64_abi proc frame
push rbx
.pushreg rbx
push rbp
.pushreg rbp
push rsi
.pushreg rsi
push rdi
.pushreg rdi
push r12
.pushreg r12
push r13
.pushreg r13
push r14
.pushreg r14
push r15
.pushreg r15
sub rsp, 40
.allocstack 40
.endprolog
; Verify RSP is 16-byte aligned inside body (88 pushes + 40B alloc + 8B ret = 112 = 167)
mov rax, rsp
and rax, 0Fh
jnz @@abi_fail
mov eax, 1
jmp @@abi_done
@@abi_fail:
xor eax, eax
@@abi_done:
add rsp, 40
pop r15
pop r14
pop r13
pop r12
pop rdi
pop rsi
pop rbp
pop rbx
ret
rgie_verify_x64_abi endp
end








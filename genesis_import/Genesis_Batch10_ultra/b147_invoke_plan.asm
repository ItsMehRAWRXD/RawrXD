OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B147_invoke_plan
Genesis_B147_invoke_plan PROC
push rbx
push rsi
push rdi
push r12
sub rsp,28h
mov rbx,rcx
mov rsi,rdx
mov rdi,r8
xor r12d,r12d
scan:
cmp r12,rsi
jae done
mov rax,[rbx+r12*8]
test rax,rax
jz done
mov rcx,rdi
call rax
test eax,eax
jz done
inc r12
jmp scan
done:
mov rax,r12
add rsp,28h
pop r12
pop rdi
pop rsi
pop rbx
ret
Genesis_B147_invoke_plan ENDP
END

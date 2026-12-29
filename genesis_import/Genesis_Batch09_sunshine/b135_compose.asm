; Two trusted callbacks: RCX=first, RDX=second, R8=context; each receives context, returns nonzero on success; EAX=final status.
OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B135_compose
Genesis_B135_compose PROC
sub rsp,38h
mov [rsp+20h],rdx
mov [rsp+28h],r8
mov rax,rcx
test rax,rax
jz fail
test rdx,rdx
jz fail
mov rcx,r8
call rax
test eax,eax
jz done
mov rcx,[rsp+28h]
call QWORD PTR [rsp+20h]
jmp done
fail: xor eax,eax
done: add rsp,38h
ret
Genesis_B135_compose ENDP
END

; Trusted callback invocation: RCX=callback, RDX=context, R8=request, R9=result; callback receives context/request/result; EAX=status, zero on null.
OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B134_invoke
Genesis_B134_invoke PROC
mov rax,rcx
test rax,rax
jz done
mov rcx,rdx
mov rdx,r8
mov r8,r9
jmp rax
done: ret
Genesis_B134_invoke ENDP
END

; RCX=first unary callback, RDX=second unary callback, R8=input. Returns second(first(input)); null callback returns 0. Callbacks use Win64 ABI.
option casemap:none
.code
PUBLIC G3_ComposeUnary
G3_ComposeUnary PROC FRAME
 sub rsp,38h
 .allocstack 38h
 .endprolog
 test rcx,rcx
 jz invalid
 test rdx,rdx
 jz invalid
 mov [rsp+20h],rdx
 mov rax,rcx
 mov rcx,r8
 call rax
 mov rcx,rax
 call qword ptr [rsp+20h]
 jmp done
invalid:
 xor eax,eax
done:
 add rsp,38h
 ret
G3_ComposeUnary ENDP
END

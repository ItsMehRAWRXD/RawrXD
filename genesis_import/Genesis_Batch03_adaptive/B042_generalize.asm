; RCX=QWORD examples, RDX=count, R8=pointer to QWORD common value, R9=pointer to QWORD invariant mask. Returns 1 or 0 if empty.
option casemap:none
.code
PUBLIC G3_CommonMask
G3_CommonMask PROC
 xor eax,eax
 test rdx,rdx
 jz done
 mov r10,[rcx]
 mov r11,-1
 mov rax,1
scan:
 cmp rax,rdx
 jae store
 movq xmm0,r10
 xor r10,[rcx+rax*8]
 not r10
 and r11,r10
 movq r10,xmm0
 inc rax
 jmp scan
store:
 and r10,r11
 mov [r8],r10
 mov [r9],r11
 mov eax,1
done:
 ret
G3_CommonMask ENDP
END

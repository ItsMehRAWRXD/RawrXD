; RCX bytes, RDX length -> RAX LF count
; Windows x64 ABI; caller owns valid buffers and synchronization.
option casemap:none
.code
PUBLIC GwsLineCount
GwsLineCount PROC
xor eax,eax
L1: test rdx,rdx
jz L3
cmp byte ptr [rcx],10
jne L2
inc rax
L2: inc rcx
dec rdx
jmp L1
L3: ret
GwsLineCount ENDP
END

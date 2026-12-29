; RCX bytes, RDX length, R8B needle -> RAX offset or -1
; Windows x64 ABI; caller owns valid buffers and synchronization.
option casemap:none
.code
PUBLIC GwsFindByte
GwsFindByte PROC
xor eax,eax
L1: cmp rax,rdx
jae L2
cmp [rcx+rax],r8b
je L3
inc rax
jmp L1
L2: mov rax,-1
L3: ret
GwsFindByte ENDP
END

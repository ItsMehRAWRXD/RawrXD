; RCX byte statuses, RDX count -> RAX number not equal 1
; Windows x64 ABI; caller owns valid buffers and synchronization.
option casemap:none
.code
PUBLIC GwsCountFailures
GwsCountFailures PROC
xor eax,eax
L1: test rdx,rdx
jz L3
cmp byte ptr [rcx],1
je L2
inc rax
L2: inc rcx
dec rdx
jmp L1
L3: ret
GwsCountFailures ENDP
END

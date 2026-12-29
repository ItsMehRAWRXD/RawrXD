; RCX byte statuses, RDX count -> EAX 1 iff nonempty and all equal 1
; Windows x64 ABI; caller owns valid buffers and synchronization.
option casemap:none
.code
PUBLIC GwsAllPassed
GwsAllPassed PROC
xor eax,eax
test rdx,rdx
jz L2
L1: cmp byte ptr [rcx],1
jne L2
inc rcx
dec rdx
jnz L1
mov eax,1
L2: ret
GwsAllPassed ENDP
END

; RCX expected, RDX actual, R8 count -> RAX first mismatch or count
; Windows x64 ABI; caller owns valid buffers and synchronization.
option casemap:none
.code
PUBLIC GwsMismatchQword
GwsMismatchQword PROC
xor eax,eax
L1: cmp rax,r8
jae L2
mov r9,[rcx+rax*8]
cmp r9,[rdx+rax*8]
jne L2
inc rax
jmp L1
L2: ret
GwsMismatchQword ENDP
END

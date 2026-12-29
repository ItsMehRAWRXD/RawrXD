; RCX old, RDX new, R8 length -> RAX first differing offset or length
; Windows x64 ABI; caller owns valid buffers and synchronization.
option casemap:none
.code
PUBLIC GwsFirstDifference
GwsFirstDifference PROC
xor eax,eax
L1: cmp rax,r8
jae L2
mov r9b,[rcx+rax]
cmp r9b,[rdx+rax]
jne L2
inc rax
jmp L1
L2: ret
GwsFirstDifference ENDP
END

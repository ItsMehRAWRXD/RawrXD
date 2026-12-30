; RCX array of QWORD IDs, RDX count, R8 ID -> RAX index or -1
; Windows x64 ABI; caller owns valid buffers and synchronization.
option casemap:none
.code
PUBLIC GwsFindSkill
GwsFindSkill PROC
xor eax,eax
L1: cmp rax,rdx
jae L2
cmp [rcx+rax*8],r8
je L3
inc rax
jmp L1
L2: mov rax,-1
L3: ret
GwsFindSkill ENDP
END

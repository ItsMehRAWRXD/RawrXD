; RCX bytes, RDX length -> RAX FNV-1a
; Windows x64 ABI; caller owns valid buffers and synchronization.
option casemap:none
.code
PUBLIC GwsHashBytes
GwsHashBytes PROC
mov rax,0CBF29CE484222325h
mov r9,100000001B3h
L1: test rdx,rdx
jz L2
movzx r8d,byte ptr [rcx]
xor rax,r8
imul rax,r9
inc rcx
dec rdx
jmp L1
L2: ret
GwsHashBytes ENDP
END

; RCX context, EDX id -> RAX record or zero
; Windows x64 ABI; caller owns valid buffers and synchronization.
option casemap:none
.code
PUBLIC GwsConcept
GwsConcept PROC
xor eax,eax
cmp edx,[rcx+60h]
jae L1
mov eax,edx
shl rax,5
add rax,[rcx]
L1: ret
GwsConcept ENDP
END

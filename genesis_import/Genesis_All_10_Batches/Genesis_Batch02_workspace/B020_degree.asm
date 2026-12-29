; RCX clean CSR context, EDX id -> EAX degree or -1
; Windows x64 ABI; caller owns valid buffers and synchronization.
option casemap:none
.code
PUBLIC GwsDegree
GwsDegree PROC
mov eax,-1
cmp dword ptr [rcx+74h],0
jne L1
cmp edx,[rcx+60h]
jae L1
mov r8,[rcx+8]
mov eax,[r8+rdx*4+4]
sub eax,[r8+rdx*4]
L1: ret
GwsDegree ENDP
END

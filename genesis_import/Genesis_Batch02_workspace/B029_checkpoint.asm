; RCX dst, RDX src, R8 length, R9 capacity; nonoverlap -> EAX success
; Windows x64 ABI; caller owns valid buffers and synchronization.
option casemap:none
.code
PUBLIC GwsCopyCheckpoint
GwsCopyCheckpoint PROC
xor eax,eax
cmp r8,r9
ja L2
xor r10d,r10d
L1: cmp r10,r8
jae L3
mov al,[rdx+r10]
mov [rcx+r10],al
inc r10
jmp L1
L3: mov eax,1
L2: ret
GwsCopyCheckpoint ENDP
END

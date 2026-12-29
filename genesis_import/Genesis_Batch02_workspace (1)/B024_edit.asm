; RCX destination, RDX expected, R8 replacement, R9 length; nonoverlapping buffers -> EAX 1 or 0
; Windows x64 ABI; caller owns valid buffers and synchronization.
option casemap:none
.code
PUBLIC GwsApplyEqualEdit
GwsApplyEqualEdit PROC
xor r10d,r10d
L1: cmp r10,r9
jae L2
mov al,[rcx+r10]
cmp al,[rdx+r10]
jne L4
inc r10
jmp L1
L2: xor r10d,r10d
L3: cmp r10,r9
jae L5
mov al,[r8+r10]
mov [rcx+r10],al
inc r10
jmp L3
L4: xor eax,eax
ret
L5: mov eax,1
ret
GwsApplyEqualEdit ENDP
END

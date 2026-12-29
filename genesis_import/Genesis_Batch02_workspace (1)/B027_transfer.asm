; RCX unique QWORD IDs, RDX count, R8 unique IDs, R9 count -> RAX intersection size
; Windows x64 ABI; caller owns valid buffers and synchronization.
option casemap:none
.code
PUBLIC GwsIntersectCount
GwsIntersectCount PROC
push rbx
xor eax,eax
xor r10d,r10d
L1: cmp r10,rdx
jae L4
xor r11d,r11d
mov rbx,[rcx+r10*8]
L2: cmp r11,r9
jae L3
cmp rbx,[r8+r11*8]
je L5
inc r11
jmp L2
L5: inc rax
L3: inc r10
jmp L1
L4: pop rbx
ret
GwsIntersectCount ENDP
END

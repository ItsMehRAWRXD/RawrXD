; RCX context, RDX UTF8 bytes, R8D length -> EAX first exact id or -1
; Windows x64 ABI; caller owns valid buffers and synchronization.
option casemap:none
.code
PUBLIC GwsFindSymbol
GwsFindSymbol PROC
push rbx
push rsi
push rdi
mov rbx,[rcx]
mov rsi,[rcx+20h]
mov r10d,[rcx+60h]
xor r11d,r11d
L1: cmp r11d,r10d
jae L5
movzx eax,word ptr [rbx+0Ch]
cmp eax,r8d
jne L4
mov eax,[rbx+8]
lea rdi,[rsi+rax]
xor r9d,r9d
L2: cmp r9d,r8d
jae L3
mov al,[rdi+r9]
cmp al,[rdx+r9]
jne L4
inc r9d
jmp L2
L3: mov eax,r11d
jmp L6
L4: add rbx,32
inc r11d
jmp L1
L5: mov eax,-1
L6: pop rdi
pop rsi
pop rbx
ret
GwsFindSymbol ENDP
END

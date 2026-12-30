; RCX buffer A, RDX buffer B, R8 length; EAX boolean
option casemap:none
.code
PUBLIC GreedEqual
GreedEqual PROC
 xor eax,eax
 test r8,r8
 jz yes
loop1: mov r9b,[rcx]
 cmp r9b,[rdx]
 jne done
 inc rcx
 inc rdx
 dec r8
 jnz loop1
yes: mov eax,1
done: ret
GreedEqual ENDP
END

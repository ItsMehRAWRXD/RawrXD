; RCX, RDX unsigned values; RAX saturated sum
option casemap:none
.code
PUBLIC GreedSatAdd
GreedSatAdd PROC
 mov rax,rcx
 add rax,rdx
 jnc done
 mov rax,-1
done: ret
GreedSatAdd ENDP
END

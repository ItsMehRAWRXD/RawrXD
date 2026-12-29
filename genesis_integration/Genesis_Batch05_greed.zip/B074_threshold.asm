; RCX passed, RDX total, R8 minimum passed; EAX boolean; empty invalid
option casemap:none
.code
PUBLIC GreedThreshold
GreedThreshold PROC
 xor eax,eax
 test rdx,rdx
 jz done
 cmp rcx,rdx
 ja done
 cmp rcx,r8
 setae al
done: ret
GreedThreshold ENDP
END

; RCX observed gate bitmask, RDX required mask; EAX all required present (nonempty mask); not deletion authorization
option casemap:none
.code
PUBLIC GreedRetirementGate
GreedRetirementGate PROC
 xor eax,eax
 test rdx,rdx
 jz done
 and rcx,rdx
 cmp rcx,rdx
 sete al
done: ret
GreedRetirementGate ENDP
END

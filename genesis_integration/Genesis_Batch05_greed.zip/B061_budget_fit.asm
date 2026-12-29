; RCX used, RDX requested, R8 budget; EAX boolean
option casemap:none
.code
PUBLIC GreedBudgetFit
GreedBudgetFit PROC
 xor eax,eax
 cmp rcx,r8
 ja done
 sub r8,rcx
 cmp rdx,r8
 seta al
 xor al,1
done: ret
GreedBudgetFit ENDP
END

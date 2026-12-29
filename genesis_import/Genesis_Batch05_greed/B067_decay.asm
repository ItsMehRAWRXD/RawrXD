; RCX score, EDX shift; RAX score shifted, zero if shift >=64
option casemap:none
.code
PUBLIC GreedDecay
GreedDecay PROC
 xor eax,eax
 cmp edx,64
 jae done
 mov rax,rcx
 mov ecx,edx
 shr rax,cl
done: ret
GreedDecay ENDP
END

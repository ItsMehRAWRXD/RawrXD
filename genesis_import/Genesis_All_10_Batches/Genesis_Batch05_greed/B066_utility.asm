; ECX successes, EDX failures; EAX confidence per mille, zero if no evidence
option casemap:none
.code
PUBLIC GreedUtility
GreedUtility PROC
 mov eax,ecx
 mov r8d,edx
 add r8,rax
 jz done
 imul rax,rax,1000
 xor edx,edx
 div r8
done: ret
GreedUtility ENDP
END

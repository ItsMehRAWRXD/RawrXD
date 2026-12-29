; RCX best SAD, RDX runner-up SAD, R8 max SAD, R9 min margin -> EAX 1 accept else 0
.code
PUBLIC B120_MatchGate
B120_MatchGate PROC
xor eax,eax
cmp rcx,r8
ja done
cmp rdx,rcx
jb done
sub rdx,rcx
cmp rdx,r9
setae al
done:
ret
B120_MatchGate ENDP
END

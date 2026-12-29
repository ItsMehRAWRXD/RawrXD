; ECX and EDX unsigned byte values (0..255) -> EAX absolute difference
.code
PUBLIC B111_AbsDifference
B111_AbsDifference PROC
mov eax,ecx
sub eax,edx
mov r8d,eax
neg r8d
test eax,eax
cmovs eax,r8d
ret
B111_AbsDifference ENDP
END

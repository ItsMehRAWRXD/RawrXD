OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA044_retry_budget
; RCX attempts used, RDX maximum attempts, R8 last result (0 success); EAX retry boolean
Genesis_GA044_retry_budget PROC
xor eax,eax
test r8,r8
jz done
cmp rcx,rdx
setb al
done:
ret
Genesis_GA044_retry_budget ENDP
END

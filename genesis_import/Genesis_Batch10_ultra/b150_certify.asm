OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B150_certify
Genesis_B150_certify PROC
xor eax,eax
test rcx,rcx
jz done
test rcx,r8
jnz done
and rdx,rcx
cmp rdx,rcx
sete al
done:
ret
Genesis_B150_certify ENDP
END

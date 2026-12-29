OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B138_plan_next
Genesis_B138_plan_next PROC
xor eax,eax
cmp rdx,64
ja missing
scan:
cmp rax,rdx
jae missing
bt r8,rax
jc skip
mov r9,[rcx+rax*8]
mov r10,r8
and r10,r9
cmp r10,r9
je done
skip:
inc rax
jmp scan
missing:
mov rax,-1
done:
ret
Genesis_B138_plan_next ENDP
END

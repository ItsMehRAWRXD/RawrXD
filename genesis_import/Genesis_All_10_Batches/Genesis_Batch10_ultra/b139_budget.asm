OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B139_budget
Genesis_B139_budget PROC
mov rax,rcx
sub rax,rdx
jnc done
mov rax,-1
done:
ret
Genesis_B139_budget ENDP
END
